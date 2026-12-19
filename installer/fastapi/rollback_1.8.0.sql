-- ============================================================================
-- ServerGuard Central 1.8.0 -> 1.7.0. Apply with: migrate.py --rollback
-- It first saves the plans to a file, because their tables are removed. The
-- protected operations that started updates stay in the history.
-- ============================================================================

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM protected_operations WHERE object_type = 'update_plan' AND status IN ('PENDING_APPROVAL', 'WAITING')) THEN
        RAISE EXCEPTION 'An operation for an update is still open. Cancel it first.';
    END IF;
END $$;

CREATE OR REPLACE FUNCTION sg_operation_scope(p_type TEXT, p_id BIGINT)
RETURNS TABLE (kind TEXT, id BIGINT, public_id UUID, name TEXT, facts TEXT)
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp AS $$
    WITH dc AS (
        SELECT d.* FROM data_centers d WHERE p_type = 'data_center' AND d.id = p_id AND d.deleted_at IS NULL
    ), z AS (
        SELECT n.* FROM network_zones n WHERE n.deleted_at IS NULL
          AND ((p_type = 'network_zone' AND n.id = p_id) OR n.data_center_id IN (SELECT dc.id FROM dc))
    ), g AS (
        SELECT s.* FROM server_groups s WHERE s.deleted_at IS NULL
          AND ((p_type = 'server_group' AND s.id = p_id) OR s.network_zone_id IN (SELECT z.id FROM z)
               OR s.data_center_id IN (SELECT dc.id FROM dc))
    ), s AS (
        SELECT v.* FROM servers v WHERE v.deleted_at IS NULL
          AND ((p_type = 'server' AND v.id = p_id) OR v.server_group_id IN (SELECT g.id FROM g)
               OR v.network_zone_id IN (SELECT z.id FROM z) OR v.data_center_id IN (SELECT dc.id FROM dc))
    )
    SELECT 'data_center', dc.id, dc.public_id, dc.name::text, concat_ws('|', dc.organization_id) FROM dc
    UNION ALL SELECT 'network_zone', z.id, z.public_id, z.name::text, concat_ws('|', z.organization_id, z.data_center_id) FROM z
    UNION ALL SELECT 'server_group', g.id, g.public_id, g.name::text,
                     concat_ws('|', g.organization_id, g.data_center_id, g.network_zone_id) FROM g
    UNION ALL SELECT 'server', s.id, s.public_id, s.name::text,
                     concat_ws('|', s.organization_id, s.data_center_id, s.network_zone_id,
                               COALESCE(s.server_group_id, 0), COALESCE(host(s.management_ip), '')) FROM s
    UNION ALL SELECT 'agent', a.id, a.public_id, s.name::text, a.server_id::text
              FROM server_agents a JOIN s ON s.id = a.server_id
    UNION ALL SELECT 'subnet', n.id, NULL::uuid, n.name::text, n.network_zone_id::text
              FROM network_subnets n JOIN z ON z.id = n.network_zone_id
    UNION ALL SELECT 'gateway', w.id, NULL::uuid, w.name::text, w.network_zone_id::text
              FROM network_gateways w JOIN z ON z.id = w.network_zone_id
    UNION ALL SELECT 'vpn_network', v.id, v.public_id, v.name::text, concat_ws('|', v.network_zone_id, v.status)
              FROM vpn_networks v JOIN z ON z.id = v.network_zone_id
    UNION ALL SELECT 'administrator', u.id, u.public_id, u.username::text,
                     concat_ws('|', u.is_super_admin, u.is_active, u.status, u.must_change_password)
              FROM users u WHERE p_type = 'administrator' AND u.id = p_id AND u.deleted_at IS NULL
$$;

CREATE OR REPLACE FUNCTION sg_operation_preview(p_session UUID, p_action TEXT, p_type TEXT, p_object UUID) RETURNS JSONB
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    actor BIGINT := sg_session_user(p_session);
    settings protected_settings;
    rule operation_policies;
    rule_name TEXT := p_action;
    target BIGINT;
    target_name TEXT;
    organization BIGINT;
    target_super BOOLEAN;
    target_ready BOOLEAN;
    objects INTEGER;
    recent INTEGER;
    counts JSONB;
    items JSONB;
    blockers JSONB := '[]'::jsonb;
BEGIN
    PERFORM sg_need_super(actor);
    SELECT * INTO settings FROM protected_settings;
    SELECT * INTO rule FROM operation_policies WHERE action = p_action;
    IF rule.action IS NULL OR NOT rule.implemented OR p_action NOT IN ('infrastructure.archive',
            'administrator.delete', 'administrator.grant_global', 'administrator.promote_super') THEN
        PERFORM sg_refuse('unknown_action', 'This action is not available.');
    END IF;

    IF p_action = 'infrastructure.archive' THEN
        IF p_type = 'data_center' THEN
            SELECT id, name, organization_id INTO target, target_name, organization FROM data_centers WHERE public_id = p_object AND deleted_at IS NULL;
        ELSIF p_type = 'network_zone' THEN
            SELECT id, name, organization_id INTO target, target_name, organization FROM network_zones WHERE public_id = p_object AND deleted_at IS NULL;
        ELSIF p_type = 'server_group' THEN
            SELECT id, name, organization_id INTO target, target_name, organization FROM server_groups WHERE public_id = p_object AND deleted_at IS NULL;
        ELSIF p_type = 'server' THEN
            SELECT id, name, organization_id INTO target, target_name, organization FROM servers WHERE public_id = p_object AND deleted_at IS NULL;
        END IF;
    ELSIF p_type = 'administrator' THEN
        SELECT id, username, is_super_admin, is_active AND status = 'active' AND NOT must_change_password, sg_main_organization()
        INTO target, target_name, target_super, target_ready, organization
        FROM users WHERE public_id = p_object AND deleted_at IS NULL;
    END IF;
    -- A foreign object looks as if it did not exist.
    IF target IS NULL OR NOT sg_may_request(actor, organization) THEN
        PERFORM sg_refuse('not_found', 'The object was not found.');
    END IF;

    IF p_type = 'administrator' THEN
        IF target = actor THEN
            PERFORM sg_refuse('own_account', 'You cannot do this with your own account.');
        END IF;
        IF p_action = 'administrator.delete' AND target_super THEN
            rule_name := 'administrator.delete_super';
        ELSIF p_action <> 'administrator.delete' AND (target_super OR NOT target_ready) THEN
            PERFORM sg_refuse('not_applicable', 'The administrator is not active, has not registered yet or is already a Super Administrator.');
        END IF;
    END IF;

    SELECT COUNT(*) FILTER (WHERE kind IN ('data_center', 'network_zone', 'server_group', 'server', 'administrator')),
           (SELECT jsonb_object_agg(k.kind, k.total) FROM (
                SELECT kind, COUNT(*) AS total FROM sg_operation_scope(p_type, target) GROUP BY kind) k)
    INTO objects, counts FROM sg_operation_scope(p_type, target);
    SELECT jsonb_agg(jsonb_build_object('type', kind, 'id', public_id, 'name', name)) INTO items
    FROM (SELECT * FROM sg_operation_scope(p_type, target)
          ORDER BY array_position(ARRAY['administrator', 'data_center', 'network_zone', 'server_group', 'server'], kind) NULLS LAST,
                   kind, name, id LIMIT 500) shown;

    IF p_action = 'infrastructure.archive' THEN
        -- Many small requests are a mass deletion as well.
        SELECT COALESCE(SUM(object_count), 0) INTO recent FROM protected_operations
        WHERE initiator_id = actor AND action = p_action AND created_at > NOW() - INTERVAL '24 hours'
          AND status IN ('PENDING_APPROVAL', 'WAITING', 'EXECUTED');
        IF objects + recent > settings.mass_limit THEN
            rule_name := 'infrastructure.archive_mass';
        END IF;
        IF EXISTS (SELECT 1 FROM sg_operation_scope(p_type, target) e JOIN vpn_networks v ON v.id = e.id
                   WHERE e.kind = 'vpn_network' AND v.status = 'active') THEN
            blockers := blockers || '["active_vpn_network"]'::jsonb;
        END IF;
        counts := counts || (
            SELECT jsonb_build_object(
                'controllers', COUNT(*) FILTER (WHERE EXISTS (SELECT 1 FROM servers below WHERE below.deleted_at IS NULL
                    AND below.metadata->'connection'->>'parent' = s.id::text)),
                'servers_losing_controller', (SELECT COUNT(*) FROM servers below WHERE below.deleted_at IS NULL
                    AND below.metadata->'connection'->>'parent' IN (SELECT e.id::text FROM sg_operation_scope(p_type, target) e WHERE e.kind = 'server')
                    AND below.id NOT IN (SELECT e.id FROM sg_operation_scope(p_type, target) e WHERE e.kind = 'server')),
                'online_servers', COUNT(*) FILTER (WHERE s.status = 'online'),
                'pending_agent_changes', COUNT(*) FILTER (WHERE a.metadata->'changes' IS NOT NULL AND a.metadata->'changes' <> '{}'::jsonb),
                'open_enrollments', (SELECT COUNT(*) FROM server_agent_enrollment_tokens t
                    WHERE t.server_id IN (SELECT e.id FROM sg_operation_scope(p_type, target) e WHERE e.kind = 'server')
                      AND t.used_at IS NULL AND t.revoked_at IS NULL AND t.expires_at > NOW()))
            FROM sg_operation_scope(p_type, target) e JOIN servers s ON s.id = e.id
            LEFT JOIN server_agents a ON a.server_id = s.id WHERE e.kind = 'server');
    END IF;

    SELECT * INTO rule FROM operation_policies WHERE action = rule_name;
    IF rule.needs_second AND NOT sg_second_exists(actor, p_type, target, organization) THEN
        blockers := blockers || '["no_second_super_admin"]'::jsonb;
    END IF;
    RETURN jsonb_build_object('actor', actor, 'target', target, 'organization', organization,
        'object_name', target_name, 'policy', rule.action, 'level', rule.level,
        'needs_password', rule.needs_password, 'needs_key', sg_key_needed(rule.action), 'needs_second', rule.needs_second,
        'wait_seconds', rule.wait_seconds, 'approval_seconds', rule.approval_seconds,
        'object_count', objects, 'has_children', objects > 1, 'counts', counts, 'items', COALESCE(items, '[]'::jsonb),
        'blockers', blockers, 'snapshot_hash', sg_snapshot_hash(p_type, target),
        'execution_enabled', settings.execution_enabled);
END $$;

CREATE OR REPLACE FUNCTION sg_operation_create(p_session UUID, p_action TEXT, p_type TEXT, p_object UUID, p_reason TEXT,
                                    p_include_children BOOLEAN, p_snapshot TEXT) RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    actor BIGINT := sg_session_user(p_session);
    plan JSONB;
    op protected_operations;
BEGIN
    -- Parallel requests of one person must not slip below the mass limit.
    PERFORM pg_advisory_xact_lock(hashtext('serverguard.operation_create'), actor::int);
    plan := sg_operation_preview(p_session, p_action, p_type, p_object);
    IF length(btrim(COALESCE(p_reason, ''))) < 5 THEN
        PERFORM sg_refuse('reason_required', 'Give a reason for this operation.');
    END IF;
    IF p_snapshot IS DISTINCT FROM plan->>'snapshot_hash' THEN
        PERFORM sg_refuse('object_changed', 'The object has changed. Check the consequences again.');
    END IF;
    IF plan->'blockers' ? 'no_second_super_admin' THEN
        PERFORM sg_refuse('no_second_super_admin', 'This operation needs a second Super Administrator, and there is none.');
    ELSIF jsonb_array_length(plan->'blockers') > 0 THEN
        PERFORM sg_refuse('blocked', 'An active VPN network depends on this object.');
    END IF;
    IF (plan->>'has_children')::boolean AND NOT COALESCE(p_include_children, FALSE) THEN
        PERFORM sg_refuse('has_children', 'The object contains other objects. They have to be confirmed explicitly.');
    END IF;
    IF (SELECT COUNT(*) FROM protected_operations WHERE initiator_id = actor AND status IN ('PENDING_APPROVAL', 'WAITING')) >= 10 THEN
        PERFORM sg_refuse('too_many_operations', 'Too many open operations. Finish or cancel some of them.');
    END IF;
    BEGIN
        INSERT INTO protected_operations (organization_id, action, policy, level, object_type, object_id, object_public_id,
            object_name, object_count, include_children, consequences, snapshot_hash, reason, initiator_id, approve_before)
        VALUES ((plan->>'organization')::bigint, p_action, plan->>'policy', plan->>'level', p_type, (plan->>'target')::bigint,
            p_object, plan->>'object_name', (plan->>'object_count')::int, COALESCE(p_include_children, FALSE),
            jsonb_build_object('counts', plan->'counts', 'items', plan->'items'), plan->>'snapshot_hash', btrim(p_reason),
            actor, NOW() + make_interval(secs => (plan->>'approval_seconds')::int))
        RETURNING * INTO op;
    EXCEPTION WHEN unique_violation THEN
        PERFORM sg_refuse('operation_exists', 'There is already an open operation for this object.');
    END;
    PERFORM sg_operation_log(op, 'created', actor, NULL, jsonb_build_object('reason', op.reason));
    RETURN op.public_id;
END $$;

CREATE OR REPLACE FUNCTION sg_operation_execute(p_operation UUID) RETURNS TEXT
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    op protected_operations;
    rule operation_policies;
    approval operation_approvals;
    needed TEXT;
    outcome JSONB;
    code TEXT;
    state TEXT;
BEGIN
    -- One at a time: two Super Administrators must not delete each other.
    PERFORM pg_advisory_xact_lock(hashtext('serverguard.operation_execute'));
    SELECT * INTO op FROM protected_operations WHERE public_id = p_operation FOR UPDATE;
    IF op.id IS NULL THEN
        PERFORM sg_refuse('not_found', 'The operation was not found.');
    END IF;
    IF op.status <> 'WAITING' THEN
        RETURN op.status;
    END IF;
    IF NOT (SELECT execution_enabled FROM protected_settings) THEN
        PERFORM sg_refuse('execution_disabled', 'Protected operations are switched off on Central.');
    END IF;
    IF op.execute_after > NOW() THEN
        PERFORM sg_refuse('waiting', 'The waiting period is not over.');
    END IF;
    IF op.execute_before <= NOW() THEN
        UPDATE protected_operations SET status = 'EXPIRED', finished_at = NOW() WHERE id = op.id RETURNING * INTO op;
        PERFORM sg_operation_log(op, 'expired', NULL, NULL);
        RETURN op.status;
    END IF;

    BEGIN  -- an error below undoes all changes of this block
        SELECT * INTO rule FROM operation_policies WHERE action = op.policy;
        IF NOT rule.implemented OR rule.level <> op.level THEN
            PERFORM sg_refuse('policy_changed', 'The security policy changed.');
        END IF;
        FOREACH needed IN ARRAY CASE WHEN rule.needs_second THEN ARRAY['initiator', 'second'] ELSE ARRAY['initiator'] END LOOP
            SELECT * INTO approval FROM operation_approvals WHERE operation_id = op.id AND part = needed;
            IF approval.id IS NULL OR approval.operation_hash <> sg_operation_hash(op)
               OR op.execute_after < approval.approved_at + make_interval(secs => rule.wait_seconds) THEN
                PERFORM sg_refuse('approval_invalid', 'An approval is missing or belongs to another content.');
            END IF;
            PERFORM sg_check_approver(op, needed, approval.user_id, approval.key_id);
        END LOOP;

        IF op.action = 'infrastructure.archive' THEN
            outcome := sg_archive_objects(op);
        ELSIF op.action IN ('administrator.delete', 'administrator.grant_global', 'administrator.promote_super') THEN
            outcome := sg_change_administrator(op);
        ELSE
            PERFORM sg_refuse('unknown_action', 'This action is not available.');
        END IF;
        UPDATE protected_operations SET status = 'EXECUTED', finished_at = NOW(), attempts = attempts + 1,
            last_error = NULL, result = outcome WHERE id = op.id RETURNING * INTO op;
        PERFORM sg_operation_log(op, 'executed', NULL, NULL, outcome - 'previous_roles');
    EXCEPTION
        WHEN SQLSTATE 'SG001' THEN  -- a rule speaks against it: final
            GET STACKED DIAGNOSTICS code = MESSAGE_TEXT;
            UPDATE protected_operations SET status = 'FAILED', finished_at = NOW(), attempts = attempts + 1,
                last_error = code WHERE id = op.id RETURNING * INTO op;
            PERFORM sg_operation_log(op, 'failed', NULL, NULL, jsonb_build_object('error', code));
        WHEN OTHERS THEN  -- for example a deadlock: tried again until execute_before
            GET STACKED DIAGNOSTICS state = RETURNED_SQLSTATE;
            UPDATE protected_operations SET attempts = attempts + 1, last_error = 'SQLSTATE ' || state
            WHERE id = op.id RETURNING * INTO op;
    END;
    RETURN op.status;
END $$;

DROP FUNCTION sg_update_plan_activate(protected_operations);
DO $$
DECLARE
    item RECORD;
BEGIN
    FOR item IN SELECT p.oid::regprocedure AS signature FROM pg_proc p WHERE p.pronamespace = 'public'::regnamespace
                AND (p.proname LIKE 'sg\_update\_%' OR p.proname = 'sg_audit_update_job') LOOP
        EXECUTE format('DROP FUNCTION %s', item.signature);
    END LOOP;
END $$;
DROP TABLE update_job_events, update_jobs, update_plan_releases, update_plans, update_releases, update_settings;
-- Closed operations point to these rules, so they stay, but can no longer be used.
UPDATE operation_policies SET implemented = FALSE WHERE action LIKE 'update.%';
DELETE FROM operation_policies p WHERE p.action LIKE 'update.%' AND NOT EXISTS (SELECT 1 FROM protected_operations o WHERE o.policy = p.action);
DELETE FROM schema_versions WHERE version = '1.8.0';
