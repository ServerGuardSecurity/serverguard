-- ============================================================================
-- ServerGuard Central 1.9.0 -> 1.10.0: roles, permissions and the work of each role
--
-- Apply with migrate.py (it checks first and makes a backup). It only adds:
-- no row of an existing table is removed, the tables of roles and permissions
-- get the rows the API reads from now on.
-- No BEGIN/COMMIT here: migrate.py runs everything in one transaction.
--
-- What changes:
--   * permissions / role_permissions: the permissions of the eight system roles.
--     The API reads them from here; nobody but a migration changes them.
--   * roles.infrastructure_domain: the OT Administrator works in OT networks
--     only, the Infrastructure Administrator in all the others.
--   * user_roles: start, end, reason and revocation of every assignment. A row
--     is never deleted: it is the history of who had which role when.
--   * users: blocking and unblocking, by a Super Administrator, never the last one.
--   * security incidents, maintenance tasks and security policies, each with an
--     unchangeable history.
--   * sg_audit_request: the audit record with address, client and request id.
-- ============================================================================

-- ============================================================================
-- Roles: the eight of them, their place and their part of the infrastructure
-- ============================================================================

INSERT INTO roles (organization_id, name, code, description, is_system)
VALUES
    (NULL, 'Super Administrator', 'super_admin', 'Full platform access and administrator management.', TRUE),
    (NULL, 'Infrastructure Administrator', 'infrastructure_admin',
     'Servers, data centers, networks and infrastructure maintenance.', TRUE),
    (NULL, 'Security Administrator', 'security_admin', 'Security events, policies and incident response.', TRUE),
    (NULL, 'OT Administrator', 'ot_admin', 'Administration of OT infrastructure in assigned technology zones.', TRUE),
    (NULL, 'Operator', 'operator', 'Operational monitoring and permitted day-to-day actions.', TRUE),
    (NULL, 'Viewer', 'viewer', 'Read-only access to permitted dashboards and telemetry.', TRUE),
    (NULL, 'Auditor', 'auditor', 'Read-only access to audit and security information.', TRUE),
    (NULL, 'Maintenance / Support', 'maintenance_support',
     'Temporary access for approved maintenance, diagnostics and support.', TRUE)
ON CONFLICT (code) WHERE organization_id IS NULL DO NOTHING;

ALTER TABLE roles
    ADD COLUMN infrastructure_domain VARCHAR(8) NOT NULL DEFAULT 'all',
    ADD COLUMN workspace_rank SMALLINT NOT NULL DEFAULT 100,
    ADD COLUMN max_days SMALLINT,
    ADD CONSTRAINT roles_domain_check CHECK (infrastructure_domain IN ('all', 'it', 'ot')),
    ADD CONSTRAINT roles_max_days_check CHECK (max_days IS NULL OR max_days BETWEEN 1 AND 365);
COMMENT ON COLUMN roles.infrastructure_domain IS
    'Networks the permissions of the role apply to: all, it (every network that is not OT) or ot (OT networks only).';
COMMENT ON COLUMN roles.workspace_rank IS 'Lower first: the workspace an administrator with several roles opens with.';
COMMENT ON COLUMN roles.max_days IS 'If set, every assignment of the role must end within this many days.';

UPDATE roles SET infrastructure_domain = 'it' WHERE code = 'infrastructure_admin' AND organization_id IS NULL;
UPDATE roles SET infrastructure_domain = 'ot' WHERE code = 'ot_admin' AND organization_id IS NULL;
UPDATE roles SET max_days = 30 WHERE code = 'maintenance_support' AND organization_id IS NULL;
UPDATE roles r SET workspace_rank = v.rank
FROM (VALUES ('super_admin', 10), ('security_admin', 20), ('infrastructure_admin', 30), ('ot_admin', 40),
             ('operator', 50), ('maintenance_support', 60), ('auditor', 70), ('viewer', 80)) AS v(code, rank)
WHERE r.code = v.code AND r.organization_id IS NULL;

-- ============================================================================
-- Permissions. "scoped": the permission applies only to objects inside the
-- administrator's access (admin_access_grants) and the domain of the role.
-- ============================================================================

ALTER TABLE permissions ADD COLUMN scoped BOOLEAN NOT NULL DEFAULT TRUE;
COMMENT ON COLUMN permissions.scoped IS
    'TRUE: valid only for objects inside the access grants and the infrastructure domain of the role.';

INSERT INTO permissions (code, name, resource, action, scoped, description) VALUES
    ('infrastructure.view', 'View infrastructure', 'infrastructure', 'view', TRUE,
     'Data centers, networks, groups, servers, map and telemetry inside the access.'),
    ('infrastructure.connection.view', 'View connection details', 'infrastructure', 'view', TRUE,
     'SSH address, port and user of servers.'),
    ('infrastructure.sites.create', 'Create data centers', 'infrastructure', 'create', FALSE,
     'Create a data center (site).'),
    ('infrastructure.networks.create', 'Create networks', 'infrastructure', 'create', TRUE,
     'Create a network in an accessible data center, of a type of the role''s domain.'),
    ('infrastructure.groups.create', 'Create server groups', 'infrastructure', 'create', TRUE,
     'Create a server group in an accessible network.'),
    ('infrastructure.servers.create', 'Register servers', 'infrastructure', 'create', TRUE,
     'Register a server in an accessible network or group.'),
    ('infrastructure.update', 'Edit infrastructure', 'infrastructure', 'update', TRUE,
     'Change names, descriptions and parameters of accessible objects.'),
    ('infrastructure.archive', 'Archive infrastructure', 'infrastructure', 'delete', TRUE,
     'Ask for the protected operation that archives an object.'),
    ('map.configure', 'Configure the map', 'map', 'update', FALSE, 'Controller hierarchy settings of the map.'),
    ('agents.view', 'View agents', 'agents', 'view', TRUE, 'Agent state, version and modules.'),
    ('agents.enroll', 'Enroll agents', 'agents', 'enroll', TRUE, 'Create a new enrollment token for a server.'),
    ('agents.configure', 'Configure agents', 'agents', 'update', TRUE, 'Switch agent modules, change intervals.'),
    ('agents.revoke', 'Revoke agents', 'agents', 'delete', TRUE, 'End the trust in an agent at once.'),
    ('security.events.view', 'View security events', 'security', 'view', TRUE, 'Security events of accessible servers.'),
    ('security.ports.view', 'View open ports', 'security', 'view', TRUE, 'Open ports and connections of servers.'),
    ('security.incidents.view', 'View incidents', 'security', 'view', TRUE, 'Incidents and their history.'),
    ('security.incidents.create', 'Register incidents', 'security', 'create', TRUE, 'Register an incident.'),
    ('security.incidents.update', 'Investigate incidents', 'security', 'update', TRUE,
     'Change status and fields, comment, record investigation and recommendations.'),
    ('security.incidents.assign', 'Assign incidents', 'security', 'assign', TRUE, 'Name who is responsible.'),
    ('security.incidents.close', 'Close incidents', 'security', 'close', TRUE, 'Close a resolved incident.'),
    ('security.policies.view', 'View security policies', 'security', 'view', TRUE, 'Policies and their violations.'),
    ('security.policies.manage', 'Manage security policies', 'security', 'update', TRUE,
     'Create, change, switch off and archive policies inside the access.'),
    ('security.reports.view', 'Security reports', 'security', 'view', TRUE, 'Security summary of accessible objects.'),
    ('reports.infrastructure.view', 'Infrastructure reports', 'reports', 'view', TRUE,
     'Availability and agent summary of accessible objects.'),
    ('audit.view', 'View the audit log', 'audit', 'view', FALSE, 'The whole audit log, with filters.'),
    ('audit.export', 'Export the audit log', 'audit', 'export', FALSE, 'Download the audit log as CSV.'),
    ('audit.history.view', 'View object history', 'audit', 'view', TRUE, 'Who changed an accessible object, and when.'),
    ('users.view', 'View administrators', 'users', 'view', FALSE, 'Administrators, their roles and access.'),
    ('users.invite', 'Invite administrators', 'users', 'create', FALSE, 'Create administrators by invitation.'),
    ('users.access.manage', 'Manage access', 'users', 'update', FALSE, 'Change the access grants of administrators.'),
    ('users.roles.manage', 'Manage roles', 'users', 'update', FALSE, 'Assign and revoke roles.'),
    ('users.block', 'Block administrators', 'users', 'update', FALSE, 'Block and unblock administrator accounts.'),
    ('users.sessions.manage', 'End sessions', 'users', 'update', FALSE, 'End sessions of other administrators.'),
    ('users.delete', 'Delete administrators', 'users', 'delete', FALSE, 'Ask for the protected deletion.'),
    ('system.status.view', 'Central status', 'system', 'view', FALSE, 'State of Central, its API and server.'),
    ('system.notifications.manage', 'Notification rules', 'system', 'update', FALSE, 'Global notification rules.'),
    ('system.mail.manage', 'Mail settings', 'system', 'update', FALSE, 'Outgoing mail of the company.'),
    ('notifications.acknowledge', 'Acknowledge alarms', 'notifications', 'update', TRUE,
     'Confirm that a critical notification is being handled.'),
    ('maintenance.view', 'View maintenance', 'maintenance', 'view', TRUE,
     'Maintenance tasks and requests of accessible servers; own tasks always.'),
    ('maintenance.request', 'Request maintenance', 'maintenance', 'create', TRUE, 'Create a maintenance request.'),
    ('maintenance.assign', 'Assign maintenance', 'maintenance', 'assign', TRUE,
     'Turn requests into tasks, assign them, cancel them.'),
    ('maintenance.work', 'Carry out maintenance', 'maintenance', 'update', TRUE,
     'Start, report and finish own assigned tasks.'),
    ('maintenance.comment', 'Comment maintenance', 'maintenance', 'comment', TRUE,
     'Comment tasks and requests one can see.')
ON CONFLICT (code) DO NOTHING;

INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM (VALUES
    -- Infrastructure Administrator: the IT infrastructure, inside the access.
    ('infrastructure_admin', 'infrastructure.view'), ('infrastructure_admin', 'infrastructure.connection.view'),
    ('infrastructure_admin', 'infrastructure.sites.create'), ('infrastructure_admin', 'infrastructure.networks.create'),
    ('infrastructure_admin', 'infrastructure.groups.create'), ('infrastructure_admin', 'infrastructure.servers.create'),
    ('infrastructure_admin', 'infrastructure.update'), ('infrastructure_admin', 'map.configure'),
    ('infrastructure_admin', 'agents.view'), ('infrastructure_admin', 'agents.enroll'),
    ('infrastructure_admin', 'agents.configure'), ('infrastructure_admin', 'security.events.view'),
    ('infrastructure_admin', 'security.ports.view'), ('infrastructure_admin', 'reports.infrastructure.view'),
    ('infrastructure_admin', 'audit.history.view'), ('infrastructure_admin', 'system.status.view'),
    ('infrastructure_admin', 'notifications.acknowledge'), ('infrastructure_admin', 'maintenance.view'),
    ('infrastructure_admin', 'maintenance.request'), ('infrastructure_admin', 'maintenance.assign'),
    ('infrastructure_admin', 'maintenance.comment'),
    -- Security Administrator: analysis, investigation, response, policies, reports.
    ('security_admin', 'infrastructure.view'), ('security_admin', 'agents.view'),
    ('security_admin', 'security.events.view'), ('security_admin', 'security.ports.view'),
    ('security_admin', 'security.incidents.view'), ('security_admin', 'security.incidents.create'),
    ('security_admin', 'security.incidents.update'), ('security_admin', 'security.incidents.assign'),
    ('security_admin', 'security.incidents.close'), ('security_admin', 'security.policies.view'),
    ('security_admin', 'security.policies.manage'), ('security_admin', 'security.reports.view'),
    ('security_admin', 'audit.view'), ('security_admin', 'audit.history.view'), ('security_admin', 'users.view'),
    ('security_admin', 'notifications.acknowledge'), ('security_admin', 'maintenance.view'),
    ('security_admin', 'maintenance.request'), ('security_admin', 'maintenance.comment'),
    -- OT Administrator: the same as for IT, in OT networks only, and no sites.
    ('ot_admin', 'infrastructure.view'), ('ot_admin', 'infrastructure.connection.view'),
    ('ot_admin', 'infrastructure.networks.create'), ('ot_admin', 'infrastructure.groups.create'),
    ('ot_admin', 'infrastructure.servers.create'), ('ot_admin', 'infrastructure.update'),
    ('ot_admin', 'agents.view'), ('ot_admin', 'agents.enroll'), ('ot_admin', 'agents.configure'),
    ('ot_admin', 'security.events.view'), ('ot_admin', 'security.ports.view'),
    ('ot_admin', 'reports.infrastructure.view'), ('ot_admin', 'audit.history.view'),
    ('ot_admin', 'notifications.acknowledge'), ('ot_admin', 'maintenance.view'), ('ot_admin', 'maintenance.request'),
    ('ot_admin', 'maintenance.assign'), ('ot_admin', 'maintenance.comment'),
    -- Operator: watching and the day-to-day work, no structure.
    ('operator', 'infrastructure.view'), ('operator', 'infrastructure.connection.view'), ('operator', 'agents.view'),
    ('operator', 'agents.enroll'), ('operator', 'security.events.view'), ('operator', 'security.ports.view'),
    ('operator', 'reports.infrastructure.view'), ('operator', 'notifications.acknowledge'),
    ('operator', 'maintenance.view'), ('operator', 'maintenance.request'), ('operator', 'maintenance.comment'),
    -- Viewer: only looks.
    ('viewer', 'infrastructure.view'), ('viewer', 'agents.view'), ('viewer', 'security.events.view'),
    ('viewer', 'reports.infrastructure.view'),
    -- Auditor: reads everything that tells who did what, changes nothing.
    ('auditor', 'infrastructure.view'), ('auditor', 'agents.view'), ('auditor', 'security.events.view'),
    ('auditor', 'security.incidents.view'), ('auditor', 'security.policies.view'),
    ('auditor', 'security.reports.view'), ('auditor', 'reports.infrastructure.view'), ('auditor', 'audit.view'),
    ('auditor', 'audit.export'), ('auditor', 'audit.history.view'), ('auditor', 'users.view'),
    ('auditor', 'maintenance.view'),
    -- Maintenance / Support: assigned work on assigned servers, for a limited time.
    ('maintenance_support', 'infrastructure.view'), ('maintenance_support', 'infrastructure.connection.view'),
    ('maintenance_support', 'agents.view'), ('maintenance_support', 'security.events.view'),
    ('maintenance_support', 'security.ports.view'), ('maintenance_support', 'maintenance.view'),
    ('maintenance_support', 'maintenance.work'), ('maintenance_support', 'maintenance.comment')
) AS m(role, permission)
JOIN roles r ON r.code = m.role AND r.organization_id IS NULL
JOIN permissions p ON p.code = m.permission
ON CONFLICT ON CONSTRAINT role_permissions_unique DO NOTHING;

-- The Super Administrator has every permission.
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM roles r CROSS JOIN permissions p
WHERE r.code = 'super_admin' AND r.organization_id IS NULL
ON CONFLICT ON CONSTRAINT role_permissions_unique DO NOTHING;

-- ============================================================================
-- Role assignments: when they start and end, why, and who took them back
-- ============================================================================

ALTER TABLE user_roles
    ADD COLUMN public_id UUID NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    ADD COLUMN starts_at TIMESTAMPTZ,
    ADD COLUMN reason TEXT,
    ADD COLUMN comment TEXT,
    ADD COLUMN revoked_at TIMESTAMPTZ,
    ADD COLUMN revoked_by BIGINT REFERENCES users(id) ON DELETE SET NULL,
    ADD COLUMN revoke_reason TEXT,
    ADD CONSTRAINT user_roles_period_check CHECK (expires_at IS NULL OR expires_at > COALESCE(starts_at, assigned_at)),
    ADD CONSTRAINT user_roles_revocation_check CHECK (revoked_at IS NOT NULL OR (revoked_by IS NULL AND revoke_reason IS NULL)),
    ADD CONSTRAINT user_roles_text_check CHECK (LENGTH(COALESCE(reason, '')) <= 1000 AND LENGTH(COALESCE(comment, '')) <= 2000
                                                AND LENGTH(COALESCE(revoke_reason, '')) <= 1000);
COMMENT ON COLUMN user_roles.starts_at IS 'The role is valid from this time. NULL: from the assignment.';
COMMENT ON COLUMN user_roles.reason IS 'Why the role was given.';
COMMENT ON COLUMN user_roles.comment IS 'Internal note of the Super Administrator.';
COMMENT ON COLUMN user_roles.revoked_at IS 'The role was taken back at this time. The row stays as history.';
CREATE INDEX idx_user_roles_active ON user_roles(user_id) WHERE revoked_at IS NULL;

-- A row is history: only its revocation may be added, nothing removed.
CREATE FUNCTION sg_user_roles_rules() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    limit_days SMALLINT;
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'Role assignments are history and cannot be removed.';
    END IF;
    IF TG_OP = 'UPDATE' THEN
        IF OLD.revoked_at IS NOT NULL
           OR (NEW.user_id, NEW.role_id, NEW.organization_id, NEW.assigned_by, NEW.assigned_at, NEW.expires_at,
               NEW.public_id, NEW.starts_at, NEW.reason, NEW.comment)
              IS DISTINCT FROM
              (OLD.user_id, OLD.role_id, OLD.organization_id, OLD.assigned_by, OLD.assigned_at, OLD.expires_at,
               OLD.public_id, OLD.starts_at, OLD.reason, OLD.comment) THEN
            RAISE EXCEPTION 'A role assignment can only be revoked, not changed.';
        END IF;
        RETURN NEW;
    END IF;
    SELECT max_days INTO limit_days FROM roles WHERE id = NEW.role_id;
    IF limit_days IS NOT NULL AND (NEW.expires_at IS NULL
        OR NEW.expires_at > COALESCE(NEW.starts_at, NEW.assigned_at) + limit_days * INTERVAL '1 day') THEN
        RAISE EXCEPTION USING ERRCODE = 'SG001', MESSAGE = 'expiry_required',
            DETAIL = format('This role must end within %s days.', limit_days);
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER user_roles_rules BEFORE INSERT OR UPDATE OR DELETE ON user_roles
    FOR EACH ROW EXECUTE FUNCTION sg_user_roles_rules();
CREATE TRIGGER user_roles_no_truncate BEFORE TRUNCATE ON user_roles
    FOR EACH STATEMENT EXECUTE FUNCTION sg_audit_is_final();

-- The condition of a valid assignment, in one place for SQL. Roles with a time
-- limit are valid only with an end: older rows without one do not count.
CREATE FUNCTION sg_role_is_valid(p_assignment user_roles) RETURNS BOOLEAN
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp AS $$
    SELECT p_assignment.revoked_at IS NULL
       AND (p_assignment.starts_at IS NULL OR p_assignment.starts_at <= NOW())
       AND (p_assignment.expires_at IS NULL OR p_assignment.expires_at > NOW())
       AND (p_assignment.expires_at IS NOT NULL
            OR NOT EXISTS (SELECT 1 FROM roles r WHERE r.id = p_assignment.role_id AND r.max_days IS NOT NULL))
$$;

-- ============================================================================
-- Blocking accounts
-- ============================================================================

ALTER TABLE users
    ADD COLUMN blocked_at TIMESTAMPTZ,
    ADD COLUMN blocked_by BIGINT REFERENCES users(id) ON DELETE SET NULL,
    ADD COLUMN block_reason TEXT,
    ADD CONSTRAINT users_block_reason_check CHECK (LENGTH(COALESCE(block_reason, '')) <= 1000);
COMMENT ON COLUMN users.blocked_at IS 'Blocked by a Super Administrator at this time (status suspended).';

-- Common checks of the functions below: the caller is an active Super Administrator
-- who entered the password a moment ago, and the target is somebody else.
CREATE FUNCTION sg_admin_target(p_session UUID, p_user UUID) RETURNS BIGINT[]
LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    actor BIGINT := sg_session_user(p_session);
    target BIGINT;
BEGIN
    PERFORM sg_need_super(actor);
    PERFORM sg_need_password(p_session);
    SELECT id INTO target FROM users WHERE public_id = p_user AND deleted_at IS NULL;
    IF target IS NULL THEN
        PERFORM sg_refuse('not_found', 'The administrator was not found.');
    END IF;
    IF target = actor THEN
        PERFORM sg_refuse('own_account', 'You cannot change your own account this way.');
    END IF;
    RETURN ARRAY[actor, target];
END $$;

CREATE FUNCTION sg_role_assign(p_session UUID, p_user UUID, p_role TEXT, p_starts TIMESTAMPTZ, p_expires TIMESTAMPTZ,
                               p_reason TEXT, p_comment TEXT) RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    pair BIGINT[] := sg_admin_target(p_session, p_user);
    role_row roles;
    assignment UUID;
BEGIN
    SELECT * INTO role_row FROM roles WHERE code = LOWER(p_role) AND organization_id IS NULL AND is_system;
    IF role_row.id IS NULL THEN
        PERFORM sg_refuse('unknown_role', 'This role does not exist.');
    END IF;
    IF role_row.code = 'super_admin' THEN
        PERFORM sg_refuse('protected_operation_required', 'A Super Administrator is made by a protected operation.');
    END IF;
    IF EXISTS (SELECT 1 FROM users WHERE id = pair[2] AND is_super_admin) THEN
        PERFORM sg_refuse('not_permitted', 'A Super Administrator already has every permission.');
    END IF;
    IF LENGTH(TRIM(COALESCE(p_reason, ''))) = 0 THEN
        PERFORM sg_refuse('reason_required', 'Say why the role is given.');
    END IF;
    IF p_starts IS NOT NULL AND p_starts < NOW() - INTERVAL '5 minutes' THEN
        PERFORM sg_refuse('invalid_period', 'A role cannot start in the past.');
    END IF;
    IF p_expires IS NOT NULL AND p_expires <= COALESCE(p_starts, NOW()) THEN
        PERFORM sg_refuse('invalid_period', 'The end must be after the start.');
    END IF;
    IF EXISTS (SELECT 1 FROM user_roles ur WHERE ur.user_id = pair[2] AND ur.role_id = role_row.id
               AND ur.revoked_at IS NULL AND (ur.expires_at IS NULL OR ur.expires_at > NOW())) THEN
        PERFORM sg_refuse('already_assigned', 'The administrator already has this role. Revoke it first.');
    END IF;
    INSERT INTO user_roles (user_id, role_id, assigned_by, starts_at, expires_at, reason, comment)
    VALUES (pair[2], role_row.id, pair[1], p_starts, p_expires, TRIM(p_reason), NULLIF(TRIM(COALESCE(p_comment, '')), ''))
    RETURNING public_id INTO assignment;
    PERFORM sg_audit(pair[1], 'role.assign', 'administrator', p_user::text, 'success',
        jsonb_build_object('role', role_row.code, 'assignment', assignment, 'starts_at', p_starts,
                           'expires_at', p_expires, 'reason', TRIM(p_reason)));
    RETURN assignment;
END $$;

CREATE FUNCTION sg_role_revoke(p_session UUID, p_assignment UUID, p_reason TEXT) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    found user_roles;
    owner_id UUID;
    pair BIGINT[];
BEGIN
    SELECT ur.* INTO found FROM user_roles ur WHERE ur.public_id = p_assignment FOR UPDATE;
    IF found.id IS NULL THEN
        PERFORM sg_refuse('not_found', 'The role assignment was not found.');
    END IF;
    SELECT public_id INTO owner_id FROM users WHERE id = found.user_id;
    pair := sg_admin_target(p_session, owner_id);
    IF found.revoked_at IS NOT NULL THEN
        PERFORM sg_refuse('already_revoked', 'The role was already revoked.');
    END IF;
    IF LENGTH(TRIM(COALESCE(p_reason, ''))) = 0 THEN
        PERFORM sg_refuse('reason_required', 'Say why the role is revoked.');
    END IF;
    UPDATE user_roles SET revoked_at = NOW(), revoked_by = pair[1], revoke_reason = TRIM(p_reason) WHERE id = found.id;
    PERFORM sg_audit(pair[1], 'role.revoke', 'administrator', owner_id::text, 'success',
        jsonb_build_object('role', (SELECT code FROM roles WHERE id = found.role_id), 'assignment', p_assignment,
                           'reason', TRIM(p_reason)));
END $$;

CREATE FUNCTION sg_user_block(p_session UUID, p_user UUID, p_reason TEXT) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    pair BIGINT[] := sg_admin_target(p_session, p_user);
BEGIN
    IF LENGTH(TRIM(COALESCE(p_reason, ''))) = 0 THEN
        PERFORM sg_refuse('reason_required', 'Say why the account is blocked.');
    END IF;
    IF EXISTS (SELECT 1 FROM users WHERE id = pair[2] AND status = 'suspended') THEN
        PERFORM sg_refuse('already_blocked', 'The account is already blocked.');
    END IF;
    -- Somebody has to remain who can unblock the others.
    IF sg_is_super(pair[2]) AND NOT EXISTS (
        SELECT 1 FROM users WHERE is_super_admin AND id <> pair[2] AND is_active AND status = 'active'
                              AND deleted_at IS NULL AND NOT must_change_password) THEN
        PERFORM sg_refuse('last_super_admin', 'The last active Super Administrator cannot be blocked.');
    END IF;
    UPDATE users SET status = 'suspended', blocked_at = NOW(), blocked_by = pair[1], block_reason = TRIM(p_reason),
                     updated_at = NOW() WHERE id = pair[2];
    UPDATE sessions SET status = 'revoked', revoked_at = NOW(), revoked_by = pair[1], revoke_reason = 'account_blocked'
    WHERE user_id = pair[2] AND status = 'active';
    UPDATE session_refresh_tokens t SET revoked_at = NOW()
    FROM sessions s WHERE s.id = t.session_id AND s.user_id = pair[2] AND t.revoked_at IS NULL;
    PERFORM sg_audit(pair[1], 'administrator.block', 'administrator', p_user::text, 'success',
        jsonb_build_object('reason', TRIM(p_reason)));
END $$;

CREATE FUNCTION sg_user_unblock(p_session UUID, p_user UUID, p_reason TEXT) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    pair BIGINT[] := sg_admin_target(p_session, p_user);
BEGIN
    IF LENGTH(TRIM(COALESCE(p_reason, ''))) = 0 THEN
        PERFORM sg_refuse('reason_required', 'Say why the account is unblocked.');
    END IF;
    IF NOT EXISTS (SELECT 1 FROM users WHERE id = pair[2] AND status = 'suspended' AND blocked_at IS NOT NULL) THEN
        PERFORM sg_refuse('not_blocked', 'The account is not blocked.');
    END IF;
    UPDATE users SET status = 'active', blocked_at = NULL, blocked_by = NULL, block_reason = NULL, updated_at = NOW()
    WHERE id = pair[2];
    PERFORM sg_audit(pair[1], 'administrator.unblock', 'administrator', p_user::text, 'success',
        jsonb_build_object('reason', TRIM(p_reason)));
END $$;

-- ============================================================================
-- Audit records with the address, the client and the request
-- ============================================================================

CREATE FUNCTION sg_audit_request(p_actor BIGINT, p_action TEXT, p_resource_type TEXT, p_resource_id TEXT,
                                 p_result TEXT, p_details JSONB, p_ip INET, p_user_agent TEXT) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    IF p_action LIKE 'operation.%' OR p_action LIKE 'security_key.%' THEN
        RAISE EXCEPTION 'Records of protected operations are written by the database.';
    END IF;
    INSERT INTO audit_logs (actor_user_id, action, resource_type, resource_id, result, details, source_ip, user_agent)
    VALUES (p_actor, p_action, p_resource_type, p_resource_id, p_result, COALESCE(p_details, '{}'::jsonb), p_ip,
            LEFT(p_user_agent, 512));
END $$;

CREATE INDEX IF NOT EXISTS idx_audit_logs_time ON audit_logs(occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_action ON audit_logs(action, occurred_at DESC);

-- ============================================================================
-- Security incidents
-- ============================================================================

CREATE TABLE security_incidents (
    id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    public_id UUID NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    organization_id BIGINT NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    title VARCHAR(255) NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    incident_type VARCHAR(64) NOT NULL,
    severity VARCHAR(16) NOT NULL,
    status VARCHAR(24) NOT NULL DEFAULT 'registered',
    source VARCHAR(32) NOT NULL DEFAULT 'manual',
    data_center_id BIGINT REFERENCES data_centers(id) ON DELETE RESTRICT,
    network_zone_id BIGINT REFERENCES network_zones(id) ON DELETE RESTRICT,
    server_id BIGINT REFERENCES servers(id) ON DELETE RESTRICT,
    assignee_id BIGINT REFERENCES users(id) ON DELETE RESTRICT,
    created_by BIGINT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    investigation TEXT NOT NULL DEFAULT '',
    recommendations TEXT NOT NULL DEFAULT '',
    resolution TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    resolved_at TIMESTAMPTZ,
    closed_at TIMESTAMPTZ,
    closed_by BIGINT REFERENCES users(id) ON DELETE RESTRICT,
    CONSTRAINT security_incidents_severity_check CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    CONSTRAINT security_incidents_status_check CHECK (status IN
        ('detected', 'registered', 'analyzing', 'response_required', 'remediation', 'resolved', 'closed')),
    CONSTRAINT security_incidents_source_check CHECK (source IN ('manual', 'security_event', 'policy', 'audit')),
    CONSTRAINT security_incidents_type_check CHECK (incident_type ~ '^[a-z][a-z0-9_]{1,63}$'),
    CONSTRAINT security_incidents_closed_check CHECK (status <> 'closed'
        OR (closed_at IS NOT NULL AND closed_by IS NOT NULL AND LENGTH(TRIM(resolution)) > 0)),
    CONSTRAINT security_incidents_text_check CHECK (LENGTH(description) <= 20000 AND LENGTH(investigation) <= 50000
        AND LENGTH(recommendations) <= 20000 AND LENGTH(resolution) <= 20000)
);
COMMENT ON TABLE security_incidents IS 'Security incidents: registered, investigated, resolved and closed. Never deleted.';
COMMENT ON COLUMN security_incidents.server_id IS 'Server the incident is about; with network and data center it decides who may see it.';
CREATE INDEX idx_security_incidents_status ON security_incidents(status, severity);
CREATE INDEX idx_security_incidents_server ON security_incidents(server_id);
CREATE INDEX idx_security_incidents_assignee ON security_incidents(assignee_id) WHERE status <> 'closed';

CREATE TABLE security_incident_events (
    id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    incident_id BIGINT NOT NULL REFERENCES security_incidents(id) ON DELETE RESTRICT,
    kind VARCHAR(32) NOT NULL,
    actor_id BIGINT REFERENCES users(id) ON DELETE SET NULL,
    from_value TEXT,
    to_value TEXT,
    body TEXT NOT NULL DEFAULT '',
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT security_incident_events_kind_check CHECK (kind IN
        ('created', 'status', 'assigned', 'updated', 'comment', 'investigation', 'recommendations',
         'event_linked', 'closed')),
    CONSTRAINT security_incident_events_body_check CHECK (LENGTH(body) <= 20000)
);
COMMENT ON TABLE security_incident_events IS 'History of an incident: every change and every comment. Unchangeable.';
CREATE INDEX idx_security_incident_events_incident ON security_incident_events(incident_id, occurred_at);

CREATE TABLE security_incident_links (
    incident_id BIGINT NOT NULL REFERENCES security_incidents(id) ON DELETE RESTRICT,
    security_event_id BIGINT NOT NULL,
    linked_by BIGINT REFERENCES users(id) ON DELETE SET NULL,
    linked_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (incident_id, security_event_id)
);
COMMENT ON TABLE security_incident_links IS 'Security events that belong to an incident. Events may be purged later; the link stays.';

-- A closed incident and the history are final.
CREATE FUNCTION sg_incident_rules() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'Incidents are never deleted.';
    END IF;
    IF OLD.status = 'closed' THEN
        RAISE EXCEPTION 'A closed incident cannot be changed.';
    END IF;
    IF (NEW.created_by, NEW.created_at, NEW.organization_id, NEW.public_id)
       IS DISTINCT FROM (OLD.created_by, OLD.created_at, OLD.organization_id, OLD.public_id) THEN
        RAISE EXCEPTION 'Who registered an incident and when cannot be changed.';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER security_incidents_rules BEFORE UPDATE OR DELETE ON security_incidents
    FOR EACH ROW EXECUTE FUNCTION sg_incident_rules();
CREATE TRIGGER security_incident_events_final BEFORE UPDATE OR DELETE ON security_incident_events
    FOR EACH ROW EXECUTE FUNCTION sg_audit_is_final();
CREATE TRIGGER security_incident_links_final BEFORE UPDATE OR DELETE ON security_incident_links
    FOR EACH ROW EXECUTE FUNCTION sg_audit_is_final();
CREATE TRIGGER security_incidents_no_truncate BEFORE TRUNCATE ON security_incidents
    FOR EACH STATEMENT EXECUTE FUNCTION sg_audit_is_final();
CREATE TRIGGER security_incident_events_no_truncate BEFORE TRUNCATE ON security_incident_events
    FOR EACH STATEMENT EXECUTE FUNCTION sg_audit_is_final();

-- ============================================================================
-- Maintenance: requests of operators, tasks for the support staff
-- ============================================================================

CREATE TABLE maintenance_tasks (
    id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    public_id UUID NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    organization_id BIGINT NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    kind VARCHAR(16) NOT NULL,
    title VARCHAR(255) NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    priority VARCHAR(16) NOT NULL DEFAULT 'normal',
    status VARCHAR(16) NOT NULL DEFAULT 'open',
    server_id BIGINT NOT NULL REFERENCES servers(id) ON DELETE RESTRICT,
    incident_id BIGINT REFERENCES security_incidents(id) ON DELETE RESTRICT,
    requested_by BIGINT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    assignee_id BIGINT REFERENCES users(id) ON DELETE RESTRICT,
    assigned_by BIGINT REFERENCES users(id) ON DELETE RESTRICT,
    due_at TIMESTAMPTZ,
    report TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    CONSTRAINT maintenance_tasks_kind_check CHECK (kind IN ('request', 'task')),
    CONSTRAINT maintenance_tasks_priority_check CHECK (priority IN ('low', 'normal', 'high', 'urgent')),
    CONSTRAINT maintenance_tasks_status_check CHECK (status IN ('open', 'assigned', 'in_progress', 'done', 'cancelled')),
    CONSTRAINT maintenance_tasks_assigned_check CHECK (status IN ('open', 'cancelled') OR assignee_id IS NOT NULL),
    CONSTRAINT maintenance_tasks_done_check CHECK (status <> 'done'
        OR (completed_at IS NOT NULL AND LENGTH(TRIM(report)) > 0)),
    CONSTRAINT maintenance_tasks_text_check CHECK (LENGTH(description) <= 20000 AND LENGTH(report) <= 50000)
);
COMMENT ON TABLE maintenance_tasks IS 'Maintenance requests and assigned maintenance work, with the report of the work done.';
CREATE INDEX idx_maintenance_tasks_assignee ON maintenance_tasks(assignee_id, status);
CREATE INDEX idx_maintenance_tasks_server ON maintenance_tasks(server_id);

CREATE TABLE maintenance_task_events (
    id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    task_id BIGINT NOT NULL REFERENCES maintenance_tasks(id) ON DELETE RESTRICT,
    kind VARCHAR(32) NOT NULL,
    actor_id BIGINT REFERENCES users(id) ON DELETE SET NULL,
    from_value TEXT,
    to_value TEXT,
    body TEXT NOT NULL DEFAULT '',
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT maintenance_task_events_kind_check CHECK (kind IN ('created', 'assigned', 'status', 'comment', 'report')),
    CONSTRAINT maintenance_task_events_body_check CHECK (LENGTH(body) <= 50000)
);
COMMENT ON TABLE maintenance_task_events IS 'History and comments of maintenance work. Unchangeable.';
CREATE INDEX idx_maintenance_task_events_task ON maintenance_task_events(task_id, occurred_at);

CREATE FUNCTION sg_maintenance_rules() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'Maintenance tasks are never deleted.';
    END IF;
    IF OLD.status IN ('done', 'cancelled') THEN
        RAISE EXCEPTION 'Finished maintenance work cannot be changed.';
    END IF;
    IF (NEW.requested_by, NEW.created_at, NEW.organization_id, NEW.public_id, NEW.server_id)
       IS DISTINCT FROM (OLD.requested_by, OLD.created_at, OLD.organization_id, OLD.public_id, OLD.server_id) THEN
        RAISE EXCEPTION 'Who asked for maintenance, when and where cannot be changed.';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER maintenance_tasks_rules BEFORE UPDATE OR DELETE ON maintenance_tasks
    FOR EACH ROW EXECUTE FUNCTION sg_maintenance_rules();
CREATE TRIGGER maintenance_task_events_final BEFORE UPDATE OR DELETE ON maintenance_task_events
    FOR EACH ROW EXECUTE FUNCTION sg_audit_is_final();
CREATE TRIGGER maintenance_tasks_no_truncate BEFORE TRUNCATE ON maintenance_tasks
    FOR EACH STATEMENT EXECUTE FUNCTION sg_audit_is_final();
CREATE TRIGGER maintenance_task_events_no_truncate BEFORE TRUNCATE ON maintenance_task_events
    FOR EACH STATEMENT EXECUTE FUNCTION sg_audit_is_final();

-- ============================================================================
-- Security policies, checked against what the agents report
-- ============================================================================

CREATE TABLE security_policies (
    id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    public_id UUID NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    organization_id BIGINT NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    name VARCHAR(255) NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    kind VARCHAR(32) NOT NULL,
    scope_type VARCHAR(32) NOT NULL,
    target_id BIGINT,
    rules JSONB NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    version INTEGER NOT NULL DEFAULT 1,
    created_by BIGINT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    updated_by BIGINT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    archived_at TIMESTAMPTZ,
    CONSTRAINT security_policies_kind_check CHECK (kind IN ('allowed_ports', 'required_modules')),
    CONSTRAINT security_policies_scope_check CHECK (scope_type IN ('global', 'data_center', 'network_zone', 'server_group', 'server')),
    CONSTRAINT security_policies_target_check CHECK ((scope_type = 'global') = (target_id IS NULL)),
    CONSTRAINT security_policies_rules_check CHECK (jsonb_typeof(rules) = 'object' AND LENGTH(rules::text) <= 20000)
);
COMMENT ON TABLE security_policies IS 'Rules about what servers may expose and which agent modules must run.';

CREATE TABLE security_policy_versions (
    id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    policy_id BIGINT NOT NULL REFERENCES security_policies(id) ON DELETE RESTRICT,
    version INTEGER NOT NULL,
    name VARCHAR(255) NOT NULL,
    rules JSONB NOT NULL,
    enabled BOOLEAN NOT NULL,
    archived BOOLEAN NOT NULL DEFAULT FALSE,
    changed_by BIGINT REFERENCES users(id) ON DELETE SET NULL,
    changed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    reason TEXT NOT NULL DEFAULT '',
    UNIQUE (policy_id, version)
);
COMMENT ON TABLE security_policy_versions IS 'Every version of every policy. Unchangeable.';

CREATE FUNCTION sg_policy_rules() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'Policies are archived, not deleted.';
    END IF;
    IF OLD.archived_at IS NOT NULL THEN
        RAISE EXCEPTION 'An archived policy cannot be changed.';
    END IF;
    IF (NEW.kind, NEW.scope_type, NEW.target_id, NEW.organization_id, NEW.created_by, NEW.public_id)
       IS DISTINCT FROM (OLD.kind, OLD.scope_type, OLD.target_id, OLD.organization_id, OLD.created_by, OLD.public_id) THEN
        RAISE EXCEPTION 'What a policy is about cannot be changed: create a new one.';
    END IF;
    IF NEW.version <> OLD.version + 1 THEN
        RAISE EXCEPTION 'Every change of a policy is a new version.';
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER security_policies_rules BEFORE UPDATE OR DELETE ON security_policies
    FOR EACH ROW EXECUTE FUNCTION sg_policy_rules();
CREATE TRIGGER security_policy_versions_final BEFORE UPDATE OR DELETE ON security_policy_versions
    FOR EACH ROW EXECUTE FUNCTION sg_audit_is_final();
CREATE TRIGGER security_policies_no_truncate BEFORE TRUNCATE ON security_policies
    FOR EACH STATEMENT EXECUTE FUNCTION sg_audit_is_final();

-- ============================================================================
-- Owners and rights
-- ============================================================================

DO $$
DECLARE
    item TEXT;
BEGIN
    FOREACH item IN ARRAY ARRAY['security_incidents', 'security_incident_events', 'security_incident_links',
                                'maintenance_tasks', 'maintenance_task_events', 'security_policies',
                                'security_policy_versions'] LOOP
        EXECUTE format('ALTER TABLE public.%I OWNER TO serverguard_owner', item);
        EXECUTE format('REVOKE ALL ON public.%I FROM PUBLIC, serverguard_app', item);
        EXECUTE format('GRANT SELECT ON public.%I TO serverguard_app', item);
    END LOOP;
END $$;

ALTER FUNCTION sg_user_roles_rules() OWNER TO serverguard_owner;
ALTER FUNCTION sg_role_is_valid(user_roles) OWNER TO serverguard_owner;
ALTER FUNCTION sg_admin_target(UUID, UUID) OWNER TO serverguard_owner;
ALTER FUNCTION sg_role_assign(UUID, UUID, TEXT, TIMESTAMPTZ, TIMESTAMPTZ, TEXT, TEXT) OWNER TO serverguard_owner;
ALTER FUNCTION sg_role_revoke(UUID, UUID, TEXT) OWNER TO serverguard_owner;
ALTER FUNCTION sg_user_block(UUID, UUID, TEXT) OWNER TO serverguard_owner;
ALTER FUNCTION sg_user_unblock(UUID, UUID, TEXT) OWNER TO serverguard_owner;
ALTER FUNCTION sg_audit_request(BIGINT, TEXT, TEXT, TEXT, TEXT, JSONB, INET, TEXT) OWNER TO serverguard_audit;
ALTER FUNCTION sg_incident_rules() OWNER TO serverguard_owner;
ALTER FUNCTION sg_maintenance_rules() OWNER TO serverguard_owner;
ALTER FUNCTION sg_policy_rules() OWNER TO serverguard_owner;
REVOKE ALL ON FUNCTION sg_user_roles_rules(), sg_role_is_valid(user_roles), sg_admin_target(UUID, UUID),
    sg_role_assign(UUID, UUID, TEXT, TIMESTAMPTZ, TIMESTAMPTZ, TEXT, TEXT), sg_role_revoke(UUID, UUID, TEXT),
    sg_user_block(UUID, UUID, TEXT), sg_user_unblock(UUID, UUID, TEXT),
    sg_audit_request(BIGINT, TEXT, TEXT, TEXT, TEXT, JSONB, INET, TEXT),
    sg_incident_rules(), sg_maintenance_rules(), sg_policy_rules() FROM PUBLIC;

GRANT EXECUTE ON FUNCTION sg_role_is_valid(user_roles),
    sg_role_assign(UUID, UUID, TEXT, TIMESTAMPTZ, TIMESTAMPTZ, TEXT, TEXT), sg_role_revoke(UUID, UUID, TEXT),
    sg_user_block(UUID, UUID, TEXT), sg_user_unblock(UUID, UUID, TEXT),
    sg_audit_request(BIGINT, TEXT, TEXT, TEXT, TEXT, JSONB, INET, TEXT) TO serverguard_app;
GRANT EXECUTE ON FUNCTION sg_audit_request(BIGINT, TEXT, TEXT, TEXT, TEXT, JSONB, INET, TEXT) TO serverguard_owner;

-- The audit log is read by the API for auditors (audit.view); it still cannot
-- change or delete a record (no rights, and the triggers of 1.7.0).
GRANT SELECT ON audit_logs TO serverguard_app;

-- What the API writes itself. History tables: only new rows.
GRANT INSERT ON security_incidents, security_incident_events, security_incident_links,
    maintenance_tasks, maintenance_task_events, security_policies, security_policy_versions TO serverguard_app;
GRANT UPDATE (title, description, incident_type, severity, status, data_center_id, network_zone_id, server_id,
    assignee_id, investigation, recommendations, resolution, updated_at, resolved_at, closed_at, closed_by)
    ON security_incidents TO serverguard_app;
GRANT UPDATE (kind, title, description, priority, status, incident_id, assignee_id, assigned_by, due_at, report,
    updated_at, started_at, completed_at) ON maintenance_tasks TO serverguard_app;
GRANT UPDATE (name, description, rules, enabled, version, updated_by, updated_at, archived_at)
    ON security_policies TO serverguard_app;

-- Editing infrastructure: names and descriptions. Where an object belongs
-- (data center, network type) is not changed here.
GRANT UPDATE (name, description, location, timezone, updated_at) ON data_centers TO serverguard_app;
GRANT UPDATE (name, description, security_level, updated_at) ON network_zones TO serverguard_app;
GRANT UPDATE (name, description, updated_at) ON server_groups TO serverguard_app;
GRANT UPDATE (name, description, server_type, criticality, management_ip, public_ip, management_port,
    management_url, management_username, updated_at) ON servers TO serverguard_app;

INSERT INTO schema_versions (version, description)
VALUES ('1.10.0', 'Permissions of the eight roles, role periods, blocking, incidents, maintenance and policies.');
