-- ============================================================================
-- ServerGuard Central 1.6.0 -> 1.7.0: Protected Operations and database roles
--
-- Apply with migrate.py (it checks first and makes a backup). Needs a PostgreSQL
-- superuser, because it creates roles and changes owners. The API of version
-- 1.6.0 cannot delete or write its audit log after this: update both together.
-- No BEGIN/COMMIT here: migrate.py runs everything in one transaction.
--
-- Roles:
--   serverguard_owner  (no login) owns the schema; its functions change
--                      protected data after checking the rules below
--   serverguard_audit  (no login) owns the audit tables and writes them
--   serverguard_app    the running API: owns nothing
--
-- What this cannot do: PostgreSQL believes the API which session a request
-- belongs to. It does not see passwords, and it cannot check signatures: Central
-- does that. Whoever controls the API process completely can therefore record an
-- approval without a password or key. The evidence of every signature is kept
-- unchangeable in security_assertions, so "security_admin.py verify" finds a
-- forged signature. A password leaves no such evidence.
--
-- Security keys are not required for now (protected_settings.keys_required):
-- approvals are given with the password. The policy below still says where a key
-- belongs, so switching the requirement on needs no change of this file.
--
-- Errors raised for a reason the user should know have SQLSTATE SG001, the
-- code as message and the explanation as detail.
-- ============================================================================

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'serverguard_app') THEN
        RAISE EXCEPTION 'Role serverguard_app does not exist.';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'serverguard_owner') THEN
        CREATE ROLE serverguard_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'serverguard_audit') THEN
        CREATE ROLE serverguard_audit NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
    END IF;
    IF pg_has_role('serverguard_app', 'serverguard_owner', 'MEMBER')
       OR pg_has_role('serverguard_app', 'serverguard_audit', 'MEMBER')
       OR pg_has_role('serverguard_owner', 'serverguard_audit', 'MEMBER') THEN
        RAISE EXCEPTION 'The ServerGuard roles must not be members of each other.';
    END IF;
END $$;

-- ============================================================================
-- Tables
-- ============================================================================

-- The one place where the required protection is defined. Changed only by
-- migrations. The checks are a lower limit for every later change.
CREATE TABLE operation_policies (
    action VARCHAR(64) PRIMARY KEY,
    level VARCHAR(16) NOT NULL,
    description TEXT NOT NULL,
    needs_password BOOLEAN NOT NULL,
    needs_key BOOLEAN NOT NULL,  -- only while protected_settings.keys_required
    needs_second BOOLEAN NOT NULL,
    wait_seconds INTEGER NOT NULL DEFAULT 0,
    approval_seconds INTEGER NOT NULL DEFAULT 0,
    implemented BOOLEAN NOT NULL,
    CONSTRAINT operation_policies_level CHECK (level IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    CONSTRAINT operation_policies_password CHECK (level = 'LOW' OR needs_password),
    -- Revoking an agent is the answer to a break-in: it must never wait.
    CONSTRAINT operation_policies_high CHECK (level <> 'HIGH'
        OR (needs_key AND (action = 'agent.revoke' OR (wait_seconds >= 300 AND approval_seconds > 0)))),
    CONSTRAINT operation_policies_critical CHECK (level <> 'CRITICAL'
        OR (needs_key AND needs_second AND wait_seconds >= 86400 AND approval_seconds > 0))
);
COMMENT ON TABLE operation_policies IS 'Protection required for every kind of action.';

INSERT INTO operation_policies
    (action, level, description, needs_password, needs_key, needs_second, wait_seconds, approval_seconds, implemented)
VALUES
    ('agent.configure', 'MEDIUM', 'Switch agent modules and change agent settings', TRUE, FALSE, FALSE, 0, 0, TRUE),
    ('agent.enroll', 'MEDIUM', 'Create a new enrollment token for a server', TRUE, FALSE, FALSE, 0, 0, TRUE),
    ('map.configure', 'MEDIUM', 'Change the controller hierarchy settings', TRUE, FALSE, FALSE, 0, 0, TRUE),
    ('notifications.configure', 'MEDIUM', 'Change the global notification rules', TRUE, FALSE, FALSE, 0, 0, TRUE),
    ('security_key.register', 'MEDIUM', 'Register an own security key', TRUE, FALSE, FALSE, 0, 0, TRUE),
    ('security_key.confirm', 'MEDIUM', 'Confirm a newly registered security key', TRUE, TRUE, FALSE, 0, 0, TRUE),
    ('security_key.revoke', 'MEDIUM', 'Revoke a security key at once', TRUE, FALSE, FALSE, 0, 0, TRUE),
    ('administrator.manage', 'MEDIUM', 'Invite administrators, change limited access, end sessions', TRUE, FALSE, FALSE, 0, 0, TRUE),
    ('agent.revoke', 'HIGH', 'End the trust in an agent at once', TRUE, TRUE, FALSE, 0, 0, TRUE),
    ('infrastructure.archive', 'HIGH', 'Archive a data center, network, server group or server', TRUE, TRUE, FALSE, 300, 3600, TRUE),
    ('infrastructure.archive_mass', 'CRITICAL', 'Archive more than 10 objects at once or within 24 hours', TRUE, TRUE, TRUE, 86400, 259200, TRUE),
    ('administrator.delete', 'HIGH', 'Delete an administrator', TRUE, TRUE, FALSE, 300, 3600, TRUE),
    ('administrator.delete_super', 'CRITICAL', 'Delete a Super Administrator', TRUE, TRUE, TRUE, 86400, 259200, TRUE),
    ('administrator.grant_global', 'HIGH', 'Give an administrator access to everything', TRUE, TRUE, FALSE, 300, 3600, TRUE),
    ('administrator.promote_super', 'CRITICAL', 'Make an administrator a Super Administrator', TRUE, TRUE, TRUE, 86400, 259200, TRUE),
    -- Planned only: refused until somebody implements them.
    ('object.move', 'MEDIUM', 'Move an object to another place', TRUE, FALSE, FALSE, 0, 0, FALSE),
    ('organization.archive', 'CRITICAL', 'Archive an organization', TRUE, TRUE, TRUE, 86400, 259200, FALSE),
    ('organization.transfer_owner', 'CRITICAL', 'Change the owner of an organization', TRUE, TRUE, TRUE, 86400, 259200, FALSE),
    ('archive.purge', 'CRITICAL', 'Erase archived objects', TRUE, TRUE, TRUE, 86400, 259200, FALSE),
    ('policy.weaken', 'CRITICAL', 'Weaken the security policy', TRUE, TRUE, TRUE, 86400, 259200, FALSE);

CREATE TABLE protected_settings (
    only_row BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (only_row),
    execution_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    keys_required BOOLEAN NOT NULL DEFAULT FALSE,
    mass_limit INTEGER NOT NULL DEFAULT 10 CHECK (mass_limit BETWEEN 1 AND 10),
    archive_days INTEGER NOT NULL DEFAULT 90 CHECK (archive_days >= 90),
    -- WebAuthn name of this Central. Every key is bound to it: a signature made
    -- for another Central is worth nothing here. Changing it makes all keys useless.
    rp_id VARCHAR(128) NOT NULL DEFAULT left(replace(gen_random_uuid()::text, '-', ''), 12) || '.serverguard.internal'
);
COMMENT ON COLUMN protected_settings.execution_enabled IS 'Emergency stop: with FALSE operations are still accepted but not carried out. Only a PostgreSQL superuser can change it.';
COMMENT ON COLUMN protected_settings.keys_required IS 'FALSE: the password is enough where the policy asks for a key. Changed by root with security_admin.py.';
INSERT INTO protected_settings DEFAULT VALUES;

-- How long data is kept is independent of the objects it belongs to.
CREATE TABLE retention_policies (
    data_class VARCHAR(32) PRIMARY KEY CHECK (data_class IN ('telemetry', 'heartbeats', 'audit')),
    keep_days INTEGER CHECK (keep_days >= 30),
    CONSTRAINT retention_audit_is_kept CHECK (data_class <> 'audit' OR keep_days IS NULL)
);
COMMENT ON COLUMN retention_policies.keep_days IS 'NULL: kept without limit. Nothing removes audit records.';
INSERT INTO retention_policies (data_class) VALUES ('telemetry'), ('heartbeats'), ('audit');

-- Models of security keys that may be registered, with the certificates of their
-- manufacturer. Only root on Central changes this (security_admin.py). Empty at
-- first: no key can be registered.
CREATE TABLE security_key_models (
    aaguid UUID PRIMARY KEY,
    name VARCHAR(255) NOT NULL,
    roots BYTEA[] NOT NULL CHECK (cardinality(roots) > 0),
    allowed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    disabled_at TIMESTAMPTZ
);
COMMENT ON COLUMN security_key_models.disabled_at IS 'Keys of a disabled model stop working at once.';

-- What was signed, with everything needed to check the signature again.
CREATE TABLE security_assertions (
    id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    key_id BIGINT NOT NULL,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    purpose VARCHAR(16) NOT NULL,
    context TEXT NOT NULL,
    authenticator_data BYTEA NOT NULL,
    client_data BYTEA NOT NULL,
    signature BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
COMMENT ON COLUMN security_assertions.context IS 'The challenge is the SHA-256 of this text.';

-- Public keys only: the private key never leaves the device.
CREATE TABLE security_keys (
    id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    public_id UUID NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    kind VARCHAR(16) NOT NULL CHECK (kind IN ('primary', 'backup')),
    label VARCHAR(128) NOT NULL DEFAULT '',
    aaguid UUID NOT NULL REFERENCES security_key_models(aaguid) ON DELETE RESTRICT,
    credential_id BYTEA NOT NULL UNIQUE,
    public_key BYTEA NOT NULL,
    fingerprint CHAR(64) NOT NULL GENERATED ALWAYS AS (encode(sha256(credential_id || public_key), 'hex')) STORED,
    sign_count BIGINT NOT NULL DEFAULT 0,
    registration_context TEXT,
    registration_client_data BYTEA,
    attestation BYTEA,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    confirmed_at TIMESTAMPTZ,
    confirmation_id BIGINT REFERENCES security_assertions(id) ON DELETE RESTRICT,
    vouched BOOLEAN NOT NULL DEFAULT FALSE,
    last_used_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    revoked_by BIGINT REFERENCES users(id) ON DELETE RESTRICT,
    revoke_reason VARCHAR(1000)
);
ALTER TABLE security_assertions ADD CONSTRAINT security_assertions_key FOREIGN KEY (key_id)
    REFERENCES security_keys(id) ON DELETE RESTRICT;
CREATE UNIQUE INDEX idx_security_keys_kind ON security_keys(user_id, kind) WHERE revoked_at IS NULL;
COMMENT ON TABLE security_keys IS 'FIDO2 credentials: one primary and one backup key per administrator.';
COMMENT ON COLUMN security_keys.vouched IS 'Confirmed by root on Central, or by an own key that was. Only such a key can give the second approval.';

-- One-time challenges. The database makes them, so each belongs to one purpose,
-- one person, one session and one object.
CREATE TABLE security_challenges (
    id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    public_id UUID NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    purpose VARCHAR(16) NOT NULL CHECK (purpose IN ('register', 'confirm_key', 'approve', 'revoke_agent')),
    session_id UUID NOT NULL,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    object_id UUID,
    subject JSONB NOT NULL,
    context TEXT NOT NULL,
    challenge BYTEA NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ,
    outcome VARCHAR(64)
);
CREATE INDEX idx_security_challenges_user ON security_challenges(user_id, created_at);

CREATE TABLE protected_operations (
    id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    public_id UUID NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    organization_id BIGINT NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    action VARCHAR(64) NOT NULL,
    policy VARCHAR(64) NOT NULL REFERENCES operation_policies(action),
    level VARCHAR(16) NOT NULL,
    object_type VARCHAR(32) NOT NULL,
    object_id BIGINT NOT NULL,
    object_public_id UUID NOT NULL,
    object_name VARCHAR(255) NOT NULL,
    object_count INTEGER NOT NULL,
    include_children BOOLEAN NOT NULL,
    consequences JSONB NOT NULL,
    snapshot_hash CHAR(64) NOT NULL,
    reason VARCHAR(1000) NOT NULL,
    initiator_id BIGINT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    status VARCHAR(20) NOT NULL DEFAULT 'PENDING_APPROVAL',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    approve_before TIMESTAMPTZ NOT NULL,
    execute_after TIMESTAMPTZ,
    execute_before TIMESTAMPTZ,
    reminded_at TIMESTAMPTZ,
    finished_at TIMESTAMPTZ,
    attempts INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    result JSONB,
    CONSTRAINT protected_operations_status CHECK (status IN
        ('PENDING_APPROVAL', 'WAITING', 'EXECUTED', 'REJECTED', 'CANCELLED', 'EXPIRED', 'FAILED')),
    CONSTRAINT protected_operations_times CHECK (status <> 'WAITING' OR (execute_after IS NOT NULL AND execute_before IS NOT NULL))
);
COMMENT ON TABLE protected_operations IS 'Requests for critical actions. There is no EXECUTING state: the change and the state EXECUTED are committed together.';
CREATE UNIQUE INDEX idx_protected_operations_open ON protected_operations(object_type, object_id)
    WHERE status IN ('PENDING_APPROVAL', 'WAITING');
CREATE INDEX idx_protected_operations_status ON protected_operations(status, execute_after);
CREATE INDEX idx_protected_operations_initiator ON protected_operations(initiator_id, created_at);

CREATE TABLE operation_approvals (
    id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    operation_id BIGINT NOT NULL REFERENCES protected_operations(id) ON DELETE RESTRICT,
    part VARCHAR(16) NOT NULL CHECK (part IN ('initiator', 'second')),
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    session_id UUID NOT NULL,
    method VARCHAR(16) NOT NULL CHECK (method IN ('password', 'security_key')),
    key_id BIGINT REFERENCES security_keys(id) ON DELETE RESTRICT,
    assertion_id BIGINT UNIQUE REFERENCES security_assertions(id) ON DELETE RESTRICT,
    operation_hash CHAR(64) NOT NULL,
    approved_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT operation_approvals_method CHECK ((method = 'security_key') = (key_id IS NOT NULL)
        AND (key_id IS NULL) = (assertion_id IS NULL)),
    CONSTRAINT operation_approvals_part UNIQUE (operation_id, part),
    CONSTRAINT operation_approvals_user UNIQUE (operation_id, user_id),
    CONSTRAINT operation_approvals_key UNIQUE (operation_id, key_id)
);

CREATE TABLE operation_history (
    id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    operation_id BIGINT NOT NULL REFERENCES protected_operations(id) ON DELETE RESTRICT,
    event VARCHAR(32) NOT NULL,
    actor_user_id BIGINT REFERENCES users(id) ON DELETE RESTRICT,
    key_id BIGINT REFERENCES security_keys(id) ON DELETE RESTRICT,
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_operation_history_operation ON operation_history(operation_id, id);

-- Signing in is not a confirmation: only POST /auth/confirm sets this.
ALTER TABLE sessions ADD COLUMN confirmed_at TIMESTAMPTZ;
COMMENT ON COLUMN sessions.confirmed_at IS 'When the password was entered again to confirm an action.';

ALTER TABLE users ADD COLUMN super_admin_since TIMESTAMPTZ;
ALTER TABLE users ADD COLUMN super_admin_confirmed BOOLEAN NOT NULL DEFAULT FALSE;
UPDATE users SET super_admin_since = created_at WHERE is_super_admin;
COMMENT ON COLUMN users.super_admin_confirmed IS 'Appointed by a protected operation or on Central itself. Others who were invited may not be the second person.';

DO $$
DECLARE
    name TEXT;
BEGIN
    FOREACH name IN ARRAY ARRAY['data_centers', 'network_zones', 'server_groups', 'servers'] LOOP
        EXECUTE format('ALTER TABLE %I ADD COLUMN archived_by_operation BIGINT REFERENCES protected_operations(id) ON DELETE RESTRICT', name);
        EXECUTE format('ALTER TABLE %I ADD COLUMN purge_after TIMESTAMPTZ', name);
        EXECUTE format('COMMENT ON COLUMN %I.purge_after IS %L', name, 'Archived objects may not be erased before this time.');
    END LOOP;
END $$;

-- ============================================================================
-- Audit: written through one function, changed by nobody
-- ============================================================================

CREATE FUNCTION sg_audit_is_final() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'Audit records cannot be changed or removed (%).', TG_TABLE_NAME;
END $$;

CREATE TRIGGER audit_logs_final BEFORE UPDATE OR DELETE ON audit_logs
    FOR EACH ROW EXECUTE FUNCTION sg_audit_is_final();
CREATE TRIGGER audit_logs_no_truncate BEFORE TRUNCATE ON audit_logs
    FOR EACH STATEMENT EXECUTE FUNCTION sg_audit_is_final();
CREATE TRIGGER operation_history_final BEFORE UPDATE OR DELETE ON operation_history
    FOR EACH ROW EXECUTE FUNCTION sg_audit_is_final();
CREATE TRIGGER operation_history_no_truncate BEFORE TRUNCATE ON operation_history
    FOR EACH STATEMENT EXECUTE FUNCTION sg_audit_is_final();
CREATE TRIGGER security_assertions_final BEFORE UPDATE OR DELETE ON security_assertions
    FOR EACH ROW EXECUTE FUNCTION sg_audit_is_final();
CREATE TRIGGER security_assertions_no_truncate BEFORE TRUNCATE ON security_assertions
    FOR EACH STATEMENT EXECUTE FUNCTION sg_audit_is_final();

-- For the API. It cannot write records that look like those of operations.
CREATE FUNCTION sg_audit(p_actor BIGINT, p_action TEXT, p_resource_type TEXT, p_resource_id TEXT,
                         p_result TEXT, p_details JSONB) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    IF p_action LIKE 'operation.%' OR p_action LIKE 'security_key.%' THEN
        RAISE EXCEPTION 'Records of protected operations are written by the database.';
    END IF;
    INSERT INTO audit_logs (actor_user_id, action, resource_type, resource_id, result, details)
    VALUES (p_actor, p_action, p_resource_type, p_resource_id, p_result, COALESCE(p_details, '{}'::jsonb));
END $$;

-- For the functions below only.
CREATE FUNCTION sg_audit_operation(p_operation BIGINT, p_public_id UUID, p_organization BIGINT, p_event TEXT,
                                   p_actor BIGINT, p_key BIGINT, p_result TEXT, p_details JSONB) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    INSERT INTO operation_history (operation_id, event, actor_user_id, key_id, details)
    VALUES (p_operation, p_event, p_actor, p_key, p_details);
    INSERT INTO audit_logs (organization_id, actor_user_id, action, resource_type, resource_id, result, details)
    VALUES (p_organization, p_actor, 'operation.' || p_event, 'protected_operation', p_public_id::text, p_result, p_details);
END $$;

CREATE FUNCTION sg_audit_security_key(p_event TEXT, p_actor BIGINT, p_key UUID, p_result TEXT, p_details JSONB) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    INSERT INTO audit_logs (actor_user_id, action, resource_type, resource_id, result, details)
    VALUES (p_actor, 'security_key.' || p_event, 'security_key', p_key::text, p_result, p_details);
END $$;

-- ============================================================================
-- Helpers
-- ============================================================================

CREATE FUNCTION sg_refuse(p_code TEXT, p_explanation TEXT) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION USING ERRCODE = 'SG001', MESSAGE = p_code, DETAIL = p_explanation;
END $$;

CREATE FUNCTION sg_main_organization() RETURNS BIGINT LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp AS $$
    SELECT id FROM organizations WHERE deleted_at IS NULL AND status = 'active' ORDER BY id LIMIT 1
$$;

CREATE FUNCTION sg_is_member(p_user BIGINT, p_organization BIGINT) RETURNS BOOLEAN
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp AS $$
    SELECT EXISTS (SELECT 1 FROM organization_members
                   WHERE user_id = p_user AND organization_id = p_organization AND membership_status = 'active')
$$;

CREATE FUNCTION sg_is_active(p_user BIGINT) RETURNS BOOLEAN
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp AS $$
    SELECT EXISTS (SELECT 1 FROM users WHERE id = p_user AND is_active AND status = 'active'
                   AND deleted_at IS NULL AND NOT must_change_password)
$$;

CREATE FUNCTION sg_is_super(p_user BIGINT) RETURNS BOOLEAN
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp AS $$
    SELECT sg_is_active(p_user) AND EXISTS (SELECT 1 FROM users WHERE id = p_user AND is_super_admin)
$$;

CREATE FUNCTION sg_session_user(p_session UUID) RETURNS BIGINT
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    found_user BIGINT;
BEGIN
    SELECT user_id INTO found_user FROM sessions
    WHERE public_id = p_session AND status = 'active' AND expires_at > NOW();
    IF found_user IS NULL OR NOT sg_is_active(found_user) THEN
        PERFORM sg_refuse('session_ended', 'The session has ended. Sign in again.');
    END IF;
    RETURN found_user;
END $$;

-- Everything an operation would touch, the object itself included. "facts" are
-- the properties whose change makes earlier approvals worthless. updated_at is
-- not among them: every heartbeat changes it.
CREATE FUNCTION sg_operation_scope(p_type TEXT, p_id BIGINT)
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

CREATE FUNCTION sg_snapshot_hash(p_type TEXT, p_id BIGINT) RETURNS TEXT
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp AS $$
    SELECT encode(sha256(convert_to(COALESCE(jsonb_agg(jsonb_build_array(kind, id, name, facts) ORDER BY kind, id), '[]')::text, 'UTF8')), 'hex')
    FROM sg_operation_scope(p_type, p_id)
$$;

-- What an approval is given for. Everything that defines the operation is in it.
CREATE FUNCTION sg_operation_hash(p_op protected_operations) RETURNS TEXT
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp AS $$
    SELECT encode(sha256(convert_to(jsonb_build_array(
        p_op.public_id, p_op.organization_id, p_op.action, p_op.policy, p_op.level, p_op.object_type, p_op.object_id,
        p_op.object_public_id, p_op.object_count, p_op.include_children, p_op.snapshot_hash, p_op.initiator_id,
        p_op.reason)::text, 'UTF8')), 'hex')
$$;

-- Protected operations belong to Super Administrators alone, whatever other
-- roles and grants a person has. Only those of the organization.
CREATE FUNCTION sg_may_request(p_user BIGINT, p_organization BIGINT) RETURNS BOOLEAN
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp AS $$
    SELECT sg_is_super(p_user) AND sg_is_member(p_user, p_organization)
$$;

CREATE FUNCTION sg_need_super(p_user BIGINT) RETURNS void
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    IF NOT sg_is_super(p_user) THEN
        PERFORM sg_refuse('not_permitted', 'Only a Super Administrator can do this.');
    END IF;
END $$;

-- Whether a security key is needed for this action at the moment.
CREATE FUNCTION sg_key_needed(p_action TEXT) RETURNS BOOLEAN
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp AS $$
    SELECT (SELECT keys_required FROM protected_settings) AND (SELECT needs_key FROM operation_policies WHERE action = p_action)
$$;

-- Whoever sent the invitation: an invited Super Administrator could be a puppet.
CREATE FUNCTION sg_is_independent(p_user BIGINT) RETURNS BOOLEAN
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp AS $$
    SELECT COALESCE((SELECT super_admin_confirmed FROM users WHERE id = p_user), FALSE)
        OR NOT EXISTS (SELECT 1 FROM admin_invitations WHERE user_id = p_user)
$$;

-- Whether anybody could give the second approval.
CREATE FUNCTION sg_second_exists(p_initiator BIGINT, p_type TEXT, p_object BIGINT, p_organization BIGINT) RETURNS BOOLEAN
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp AS $$
    SELECT EXISTS (SELECT 1 FROM users u WHERE u.id <> p_initiator AND sg_may_request(u.id, p_organization)
                   AND sg_is_independent(u.id) AND NOT (p_type = 'administrator' AND u.id = p_object))
$$;

-- History, audit log and event for the notification center, in one step.
CREATE FUNCTION sg_operation_log(p_op protected_operations, p_event TEXT, p_actor BIGINT, p_key BIGINT,
                                 p_details JSONB DEFAULT '{}'::jsonb) RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    info JSONB;
    severity TEXT := CASE WHEN p_event IN ('cancelled', 'rejected', 'expired') THEN 'medium'
                          WHEN p_op.level = 'CRITICAL' THEN 'critical' ELSE 'high' END;
    title TEXT := CASE p_event
        WHEN 'created' THEN 'Запрошена защищённая операция'
        WHEN 'approved' THEN 'Защищённая операция подтверждена'
        WHEN 'waiting' THEN 'Начался период ожидания операции'
        WHEN 'reminder' THEN 'Защищённая операция скоро будет выполнена'
        WHEN 'executed' THEN 'Защищённая операция выполнена'
        WHEN 'rejected' THEN 'Защищённая операция отклонена'
        WHEN 'cancelled' THEN 'Защищённая операция отменена'
        WHEN 'expired' THEN 'Истёк срок защищённой операции'
        ELSE 'Защищённая операция не выполнена' END;
BEGIN
    info := jsonb_build_object('operation_id', p_op.public_id, 'action', p_op.action, 'level', p_op.level,
        'object_type', p_op.object_type, 'object_id', p_op.object_public_id, 'object', p_op.object_name,
        'object_count', p_op.object_count) || p_details;
    PERFORM sg_audit_operation(p_op.id, p_op.public_id, p_op.organization_id, p_event, p_actor, p_key,
        CASE WHEN p_event = 'failed' THEN 'failure' WHEN p_event = 'rejected' THEN 'denied' ELSE 'success' END, info);
    INSERT INTO security_events (organization_id, user_id, event_type, severity, source, title, details)
    VALUES (p_op.organization_id, p_actor, 'operation_' || p_event, severity, 'central', title,
            info || jsonb_build_object('initiator_id', p_op.initiator_id, 'username',
                COALESCE((SELECT username FROM users WHERE id = p_actor), 'Central')));
END $$;

-- ============================================================================
-- Asking for an operation
-- ============================================================================

-- Consequences and required protection. Central decides; nothing comes from
-- the client except what is to be done with which object.
CREATE FUNCTION sg_operation_preview(p_session UUID, p_action TEXT, p_type TEXT, p_object UUID) RETURNS JSONB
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

CREATE FUNCTION sg_operation_create(p_session UUID, p_action TEXT, p_type TEXT, p_object UUID, p_reason TEXT,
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

-- ============================================================================
-- Security keys: challenges
-- ============================================================================

CREATE FUNCTION sg_key_usable(p_key BIGINT, p_user BIGINT) RETURNS BOOLEAN
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp AS $$
    SELECT EXISTS (SELECT 1 FROM security_keys k JOIN security_key_models m ON m.aaguid = k.aaguid
                   WHERE k.id = p_key AND k.user_id = p_user AND k.confirmed_at IS NOT NULL
                     AND k.revoked_at IS NULL AND m.disabled_at IS NULL)
$$;

-- The password was entered within ten minutes, and after p_after.
CREATE FUNCTION sg_need_password(p_session UUID, p_after TIMESTAMPTZ DEFAULT '-infinity') RETURNS void
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM sessions WHERE public_id = p_session AND confirmed_at > p_after
                   AND confirmed_at > NOW() - INTERVAL '10 minutes') THEN
        PERFORM sg_refuse('confirmation_required', 'Enter your password to confirm this action.');
    END IF;
END $$;

-- The same, and the password is used up: without a key every approval needs it anew.
CREATE FUNCTION sg_take_password(p_session UUID, p_after TIMESTAMPTZ DEFAULT '-infinity') RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    UPDATE sessions SET confirmed_at = NULL WHERE public_id = p_session AND confirmed_at > p_after
        AND confirmed_at > NOW() - INTERVAL '10 minutes';
    IF NOT FOUND THEN
        PERFORM sg_refuse('confirmation_required', 'Enter your password to confirm this action.');
    END IF;
END $$;

-- Audit log and event for the notification center. The owner of the key is told
-- as well (initiator_id), whoever did it.
CREATE FUNCTION sg_key_log(p_event TEXT, p_key security_keys, p_actor BIGINT, p_details JSONB DEFAULT '{}'::jsonb) RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    info JSONB := p_details || jsonb_build_object('key_id', p_key.public_id, 'kind', p_key.kind, 'label', p_key.label,
        'fingerprint', p_key.fingerprint, 'owner', (SELECT username FROM users WHERE id = p_key.user_id),
        'model', (SELECT name FROM security_key_models WHERE aaguid = p_key.aaguid));
BEGIN
    PERFORM sg_audit_security_key(p_event, p_actor, p_key.public_id, 'success', info);
    INSERT INTO security_events (user_id, event_type, severity, source, title, details)
    VALUES (p_actor, 'security_key_' || p_event, 'high', 'central',
            CASE p_event WHEN 'registered' THEN 'Зарегистрирован ключ безопасности, ожидает подтверждения'
                         WHEN 'confirmed' THEN 'Ключ безопасности подтверждён' ELSE 'Ключ безопасности отозван' END,
            info || jsonb_build_object('initiator_id', p_key.user_id, 'username',
                COALESCE((SELECT username FROM users WHERE id = p_actor), 'Central')));
END $$;

CREATE FUNCTION sg_challenge_new(p_purpose TEXT, p_session UUID, p_user BIGINT, p_object UUID, p_subject JSONB)
RETURNS security_challenges LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    made security_challenges;
    content TEXT;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtext('serverguard.challenge'), p_user::int);
    IF (SELECT COUNT(*) FROM security_challenges WHERE user_id = p_user AND created_at > NOW() - INTERVAL '10 minutes') >= 20 THEN
        PERFORM sg_refuse('too_many_attempts', 'Too many attempts. Try again in ten minutes.');
    END IF;
    content := jsonb_build_object('purpose', p_purpose, 'session', p_session, 'object', p_object, 'subject', p_subject,
        'user', (SELECT public_id FROM users WHERE id = p_user), 'rp_id', (SELECT rp_id FROM protected_settings),
        'expires_at', NOW() + INTERVAL '2 minutes', 'nonce', gen_random_uuid()::text || gen_random_uuid()::text)::text;
    INSERT INTO security_challenges (purpose, session_id, user_id, object_id, subject, context, challenge, expires_at)
    VALUES (p_purpose, p_session, p_user, p_object, p_subject, content, sha256(convert_to(content, 'UTF8')), NOW() + INTERVAL '2 minutes')
    RETURNING * INTO made;
    RETURN made;
END $$;

CREATE FUNCTION sg_challenge_answer(p_challenge security_challenges, p_credentials JSONB) RETURNS JSONB
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp AS $$
    SELECT jsonb_build_object('challenge_id', p_challenge.public_id, 'challenge', encode(p_challenge.challenge, 'hex'),
        'expires_at', EXTRACT(EPOCH FROM p_challenge.expires_at), 'credentials', p_credentials,
        'rp_id', (SELECT rp_id FROM protected_settings), 'user_id', u.public_id, 'username', u.username)
    FROM users u WHERE u.id = p_challenge.user_id
$$;

-- Takes the challenge: it works once, whatever happens next in this transaction
-- is undone together with it. The client data has to be the answer to it.
CREATE FUNCTION sg_challenge_use(p_session UUID, p_challenge UUID, p_purpose TEXT, p_client_data BYTEA)
RETURNS security_challenges LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    item security_challenges;
    answer JSONB;
BEGIN
    SELECT * INTO item FROM security_challenges WHERE public_id = p_challenge FOR UPDATE;
    IF item.id IS NULL OR item.session_id <> p_session OR item.purpose <> p_purpose THEN
        PERFORM sg_refuse('not_found', 'The challenge was not found.');
    END IF;
    IF item.used_at IS NOT NULL THEN
        PERFORM sg_refuse('challenge_used', 'This challenge has already been used.');
    END IF;
    IF item.expires_at <= NOW() THEN
        PERFORM sg_refuse('challenge_expired', 'The time for this step is over. Start again.');
    END IF;
    BEGIN
        answer := convert_from(p_client_data, 'UTF8')::jsonb;
    EXCEPTION WHEN OTHERS THEN
        answer := NULL;
    END;
    IF (answer->>'type') IS DISTINCT FROM (CASE p_purpose WHEN 'register' THEN 'webauthn.create' ELSE 'webauthn.get' END)
       OR (answer->>'challenge') IS DISTINCT FROM translate(encode(item.challenge, 'base64'), '+/=', '-_')
       OR (answer->>'origin') IS DISTINCT FROM 'https://' || (SELECT rp_id FROM protected_settings) THEN
        PERFORM sg_refuse('response_invalid', 'The answer of the security key belongs to something else.');
    END IF;
    UPDATE security_challenges SET used_at = NOW(), outcome = 'accepted' WHERE id = item.id RETURNING * INTO item;
    RETURN item;
END $$;

-- After a refusal: the challenge is spent as well, and a suspicious one is reported.
CREATE FUNCTION sg_challenge_fail(p_session UUID, p_challenge UUID, p_code TEXT) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    item security_challenges;
    info JSONB;
BEGIN
    SELECT * INTO item FROM security_challenges WHERE public_id = p_challenge AND session_id = p_session FOR UPDATE;
    IF item.id IS NULL THEN
        RETURN;
    END IF;
    UPDATE security_challenges SET used_at = NOW(), outcome = left(p_code, 64) WHERE id = item.id AND used_at IS NULL;
    IF p_code NOT IN ('signature_invalid', 'registration_invalid', 'response_invalid', 'challenge_used', 'security_key_invalid',
                      'security_key_cloned')
       OR (SELECT COUNT(*) FROM security_events WHERE event_type = 'security_key_rejected' AND user_id = item.user_id
           AND occurred_at > NOW() - INTERVAL '10 minutes') >= 20 THEN
        RETURN;
    END IF;
    info := jsonb_build_object('error', p_code, 'purpose', item.purpose, 'object_id', item.object_id);
    PERFORM sg_audit_security_key('rejected', item.user_id, NULL, 'denied', info);
    INSERT INTO security_events (user_id, event_type, severity, source, title, details)
    VALUES (item.user_id, 'security_key_rejected', CASE p_code WHEN 'security_key_cloned' THEN 'critical' ELSE 'high' END,
            'central', 'Ответ ключа безопасности отклонён', info || jsonb_build_object('initiator_id', item.user_id,
            'username', (SELECT username FROM users WHERE id = item.user_id)));
END $$;

-- What the database can check of a signature itself: key, device, presence, PIN
-- and counter. Central has checked the signature before. Keeps the evidence.
CREATE FUNCTION sg_assertion_accept(p_challenge security_challenges, p_credential BYTEA, p_data BYTEA,
                                    p_client_data BYTEA, p_signature BYTEA) RETURNS security_assertions
LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    device security_keys;
    flags INTEGER;
    counter BIGINT;
    made security_assertions;
BEGIN
    SELECT * INTO device FROM security_keys WHERE credential_id = p_credential FOR UPDATE;
    IF device.id IS NULL OR NOT sg_key_usable(device.id, p_challenge.user_id) THEN
        PERFORM sg_refuse('security_key_invalid', 'The security key is not valid for this person.');
    END IF;
    IF length(p_data) < 37 OR length(COALESCE(p_signature, '')) = 0
       OR substr(p_data, 1, 32) <> sha256(convert_to((SELECT rp_id FROM protected_settings), 'UTF8')) THEN
        PERFORM sg_refuse('response_invalid', 'The answer of the security key belongs to something else.');
    END IF;
    flags := get_byte(p_data, 32);
    IF flags & 5 <> 5 OR flags & 8 <> 0 THEN  -- touched and PIN entered; not a key that can be copied
        PERFORM sg_refuse('response_invalid', 'The security key has to be touched and its PIN entered.');
    END IF;
    counter := get_byte(p_data, 33)::bigint * 16777216 + get_byte(p_data, 34) * 65536 + get_byte(p_data, 35) * 256 + get_byte(p_data, 36);
    IF (counter > 0 OR device.sign_count > 0) AND counter <= device.sign_count THEN
        PERFORM sg_refuse('security_key_cloned', 'The counter of the security key went back. There may be a copy of it.');
    END IF;
    UPDATE security_keys SET sign_count = counter, last_used_at = NOW() WHERE id = device.id;
    INSERT INTO security_assertions (key_id, user_id, purpose, context, authenticator_data, client_data, signature)
    VALUES (device.id, p_challenge.user_id, p_challenge.purpose, p_challenge.context, p_data, p_client_data, p_signature)
    RETURNING * INTO made;
    RETURN made;
END $$;

-- ============================================================================
-- Security keys: registration, confirmation, revocation
-- ============================================================================

CREATE FUNCTION sg_key_register_begin(p_session UUID, p_kind TEXT, p_label TEXT) RETURNS JSONB
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    actor BIGINT := sg_session_user(p_session);
BEGIN
    PERFORM sg_need_password(p_session);
    IF p_kind IS NULL OR p_kind NOT IN ('primary', 'backup') THEN
        PERFORM sg_refuse('not_applicable', 'A key is either the primary or the backup key.');
    END IF;
    IF NOT EXISTS (SELECT 1 FROM security_key_models WHERE disabled_at IS NULL) THEN
        PERFORM sg_refuse('no_models', 'No model of security keys has been allowed on Central yet.');
    END IF;
    IF EXISTS (SELECT 1 FROM security_keys WHERE user_id = actor AND kind = p_kind AND confirmed_at IS NOT NULL AND revoked_at IS NULL) THEN
        PERFORM sg_refuse('key_exists', 'There is already such a key. Revoke it first.');
    END IF;
    -- The device refuses if it already holds one of these credentials: one device
    -- cannot be two keys, and not the key of two people.
    RETURN sg_challenge_answer(
        sg_challenge_new('register', p_session, actor, NULL, jsonb_build_object('kind', p_kind, 'label', left(btrim(COALESCE(p_label, '')), 128))),
        (SELECT COALESCE(jsonb_agg(encode(credential_id, 'hex')), '[]'::jsonb) FROM security_keys WHERE revoked_at IS NULL));
END $$;

-- Central has checked the attestation of the manufacturer before.
CREATE FUNCTION sg_key_register_finish(p_session UUID, p_challenge UUID, p_client_data BYTEA, p_credential BYTEA,
                                       p_public_key BYTEA, p_aaguid UUID, p_counter BIGINT, p_attestation BYTEA) RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    actor BIGINT := sg_session_user(p_session);
    item security_challenges;
    made security_keys;
BEGIN
    item := sg_challenge_use(p_session, p_challenge, 'register', p_client_data);
    IF NOT EXISTS (SELECT 1 FROM security_key_models WHERE aaguid = p_aaguid AND disabled_at IS NULL) THEN
        PERFORM sg_refuse('model_not_allowed', 'This model of security key is not allowed.');
    END IF;
    -- A key that nobody confirmed is replaced.
    UPDATE security_keys SET revoked_at = NOW(), revoked_by = actor, revoke_reason = 'Replaced before it was confirmed'
    WHERE user_id = actor AND kind = item.subject->>'kind' AND confirmed_at IS NULL AND revoked_at IS NULL;
    BEGIN
        INSERT INTO security_keys (user_id, kind, label, aaguid, credential_id, public_key, sign_count,
                                   registration_context, registration_client_data, attestation)
        VALUES (actor, item.subject->>'kind', item.subject->>'label', p_aaguid, p_credential, p_public_key, p_counter,
                item.context, p_client_data, p_attestation)
        RETURNING * INTO made;
    EXCEPTION WHEN unique_violation THEN
        PERFORM sg_refuse('key_exists', 'There is already such a key.');
    END;
    PERFORM sg_key_log('registered', made, actor);
    RETURN made.public_id;
END $$;

-- Who may confirm a new key. While the owner has a working key, only the owner
-- with that key: otherwise a stolen password and one Super Administrator would
-- be enough to replace it.
CREATE FUNCTION sg_check_key_confirmer(p_new security_keys, p_user BIGINT) RETURNS void
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    IF p_new.id IS NULL OR NOT (p_user = p_new.user_id OR (sg_is_super(p_user) AND sg_is_member(p_user, sg_main_organization()))) THEN
        PERFORM sg_refuse('not_found', 'The security key was not found.');
    END IF;
    IF p_new.confirmed_at IS NOT NULL OR p_new.revoked_at IS NOT NULL OR NOT sg_is_active(p_new.user_id)
       OR NOT EXISTS (SELECT 1 FROM security_key_models WHERE aaguid = p_new.aaguid AND disabled_at IS NULL) THEN
        PERFORM sg_refuse('not_open', 'This security key cannot be confirmed any more.');
    END IF;
    IF EXISTS (SELECT 1 FROM security_keys k WHERE k.user_id = p_new.user_id AND sg_key_usable(k.id, k.user_id)) THEN
        IF p_user <> p_new.user_id THEN
            PERFORM sg_refuse('owner_key_needed', 'The owner has a working key and has to confirm with it.');
        END IF;
    ELSIF p_user = p_new.user_id THEN
        PERFORM sg_refuse('other_person_needed', 'The first key is confirmed by another Super Administrator or on Central.');
    END IF;
END $$;

CREATE FUNCTION sg_key_confirm_begin(p_session UUID, p_key UUID) RETURNS JSONB
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    actor BIGINT := sg_session_user(p_session);
    item security_keys;
    usable JSONB;
BEGIN
    SELECT * INTO item FROM security_keys WHERE public_id = p_key;
    PERFORM sg_check_key_confirmer(item, actor);
    PERFORM sg_need_password(p_session);
    SELECT jsonb_agg(encode(credential_id, 'hex')) INTO usable FROM security_keys WHERE user_id = actor AND sg_key_usable(id, actor);
    IF usable IS NULL THEN
        PERFORM sg_refuse('security_key_invalid', 'You need a working security key yourself.');
    END IF;
    RETURN sg_challenge_answer(sg_challenge_new('confirm_key', p_session, actor, item.public_id,
        jsonb_build_object('fingerprint', item.fingerprint, 'kind', item.kind,
                           'owner', (SELECT public_id FROM users WHERE id = item.user_id))), usable);
END $$;

CREATE FUNCTION sg_key_confirm_finish(p_session UUID, p_challenge UUID, p_credential BYTEA, p_data BYTEA,
                                      p_client_data BYTEA, p_signature BYTEA) RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    actor BIGINT := sg_session_user(p_session);
    question security_challenges;
    proof security_assertions;
    item security_keys;
BEGIN
    question := sg_challenge_use(p_session, p_challenge, 'confirm_key', p_client_data);
    proof := sg_assertion_accept(question, p_credential, p_data, p_client_data, p_signature);
    SELECT * INTO item FROM security_keys WHERE public_id = question.object_id FOR UPDATE;
    PERFORM sg_check_key_confirmer(item, actor);
    PERFORM sg_need_password(p_session);
    UPDATE security_keys SET confirmed_at = NOW(), confirmation_id = proof.id,
        vouched = actor = item.user_id AND (SELECT k.vouched FROM security_keys k WHERE k.id = proof.key_id)
    WHERE id = item.id RETURNING * INTO item;
    PERFORM sg_key_log('confirmed', item, actor);
    RETURN item.public_id;
END $$;

-- For root on Central (as a PostgreSQL superuser), never for the API: the first
-- key, recovery, and the trust a second approval needs.
CREATE FUNCTION sg_root_confirm_key(p_key UUID) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    item security_keys;
BEGIN
    UPDATE security_keys SET confirmed_at = COALESCE(confirmed_at, NOW()), vouched = TRUE
    WHERE public_id = p_key AND revoked_at IS NULL AND sg_is_active(user_id) RETURNING * INTO item;
    IF item.id IS NULL THEN
        PERFORM sg_refuse('not_found', 'There is no such key, or it was revoked.');
    END IF;
    PERFORM sg_key_log('confirmed', item, NULL, '{"on_central": true}'::jsonb);
END $$;

-- At once, and open operations approved with this key end with it.
CREATE FUNCTION sg_key_revoke(p_session UUID, p_key UUID, p_reason TEXT) RETURNS INTEGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    actor BIGINT := sg_session_user(p_session);
    item security_keys;
    op protected_operations;
    cancelled INTEGER := 0;
BEGIN
    SELECT * INTO item FROM security_keys WHERE public_id = p_key FOR UPDATE;
    IF item.id IS NULL OR NOT (actor = item.user_id OR (sg_is_super(actor) AND sg_is_member(actor, sg_main_organization()))) THEN
        PERFORM sg_refuse('not_found', 'The security key was not found.');
    END IF;
    PERFORM sg_need_password(p_session);
    IF length(btrim(COALESCE(p_reason, ''))) < 5 THEN
        PERFORM sg_refuse('reason_required', 'Give a reason.');
    END IF;
    IF item.revoked_at IS NOT NULL THEN
        RETURN 0;
    END IF;
    UPDATE security_keys SET revoked_at = NOW(), revoked_by = actor, revoke_reason = btrim(p_reason) WHERE id = item.id;
    FOR op IN
        UPDATE protected_operations SET status = 'CANCELLED', finished_at = NOW(), last_error = 'security_key_revoked'
        WHERE status IN ('PENDING_APPROVAL', 'WAITING') AND id IN (SELECT operation_id FROM operation_approvals WHERE key_id = item.id)
        RETURNING *
    LOOP
        cancelled := cancelled + 1;
        PERFORM sg_operation_log(op, 'cancelled', actor, item.id, jsonb_build_object('error', 'security_key_revoked', 'reason', btrim(p_reason)));
    END LOOP;
    PERFORM sg_key_log('revoked', item, actor, jsonb_build_object('reason', btrim(p_reason), 'cancelled_operations', cancelled));
    RETURN cancelled;
END $$;

-- ============================================================================
-- Approval
-- ============================================================================

-- Refuses unless this person may approve this part of the operation now. Used
-- when the approval is given and again right before the execution. Without a
-- key (p_key is NULL) the password was entered, which is enough only as long as
-- keys are not required.
CREATE FUNCTION sg_check_approver(p_op protected_operations, p_part TEXT, p_user BIGINT, p_key BIGINT) RETURNS void
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    person users;
    device security_keys;
BEGIN
    SELECT * INTO person FROM users WHERE id = p_user;
    SELECT * INTO device FROM security_keys WHERE id = p_key;
    IF p_key IS NULL THEN
        IF sg_key_needed(p_op.policy) THEN
            PERFORM sg_refuse('security_key_required', 'This action needs a security key.');
        END IF;
    ELSIF device.id IS NULL OR NOT sg_key_usable(p_key, p_user) THEN
        PERFORM sg_refuse('security_key_invalid', 'The security key is not valid for this person.');
    ELSIF p_op.level = 'CRITICAL' AND device.confirmed_at > NOW() - INTERVAL '24 hours' THEN
        PERFORM sg_refuse('security_key_too_new', 'The security key was registered less than 24 hours ago.');
    END IF;

    IF p_part = 'initiator' THEN
        IF p_user <> p_op.initiator_id OR NOT sg_may_request(p_user, p_op.organization_id) THEN
            PERFORM sg_refuse('not_permitted', 'The initiator has no right to this operation.');
        END IF;
        RETURN;
    END IF;

    IF p_user = p_op.initiator_id THEN
        PERFORM sg_refuse('same_person', 'The second approval has to come from another person.');
    END IF;
    IF NOT sg_may_request(p_user, p_op.organization_id) THEN
        PERFORM sg_refuse('not_permitted', 'The second person has to be a Super Administrator of this organization.');
    END IF;
    IF p_op.object_type = 'administrator' AND p_op.object_id = p_user THEN
        PERFORM sg_refuse('not_permitted', 'The person concerned cannot approve this operation.');
    END IF;
    IF person.super_admin_since IS NULL OR person.super_admin_since > NOW() - INTERVAL '24 hours' THEN
        PERFORM sg_refuse('approver_too_new', 'The second person became Super Administrator less than 24 hours ago.');
    END IF;
    IF NOT sg_is_independent(p_user) THEN
        PERFORM sg_refuse('approver_not_independent', 'The second person was appointed by one person alone and has to be confirmed on Central.');
    END IF;
    -- Otherwise the initiator could have confirmed a key for a stolen account.
    IF p_key IS NOT NULL AND NOT device.vouched THEN
        PERFORM sg_refuse('security_key_not_vouched', 'The key for the second approval has to be confirmed on Central.');
    END IF;
END $$;

-- Which approval this person can give now: "initiator" or "second".
CREATE FUNCTION sg_approval_part(p_op protected_operations, p_user BIGINT, p_session UUID) RETURNS TEXT
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    wanted TEXT := CASE WHEN p_user = p_op.initiator_id THEN 'initiator' ELSE 'second' END;
BEGIN
    IF p_op.status <> 'PENDING_APPROVAL' OR p_op.approve_before <= NOW() THEN
        PERFORM sg_refuse('not_open', 'The operation can no longer be approved.');
    END IF;
    PERFORM sg_need_password(p_session, p_op.created_at);
    IF wanted = 'second' AND NOT (SELECT needs_second FROM operation_policies WHERE action = p_op.policy) THEN
        PERFORM sg_refuse('not_permitted', 'This operation does not need a second approval.');
    END IF;
    IF EXISTS (SELECT 1 FROM operation_approvals WHERE operation_id = p_op.id AND part = wanted) THEN
        PERFORM sg_refuse(CASE wanted WHEN 'initiator' THEN 'same_person' ELSE 'already_approved' END,
                          'This approval has already been given. A second one has to come from another person.');
    END IF;
    RETURN wanted;
END $$;

-- The operation, locked, if this person may see it.
CREATE FUNCTION sg_operation_lock(p_operation UUID, p_user BIGINT) RETURNS protected_operations
LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    op protected_operations;
BEGIN
    SELECT * INTO op FROM protected_operations WHERE public_id = p_operation FOR UPDATE;
    IF op.id IS NULL OR NOT (p_user = op.initiator_id OR sg_may_request(p_user, op.organization_id)) THEN
        PERFORM sg_refuse('not_found', 'The operation was not found.');
    END IF;
    RETURN op;
END $$;

-- Records an approval. The waiting period begins with the last one that is needed.
CREATE FUNCTION sg_approval_record(p_op protected_operations, p_part TEXT, p_user BIGINT, p_session UUID,
                                   p_key BIGINT, p_assertion BIGINT) RETURNS TEXT
LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    op protected_operations := p_op;
    rule operation_policies;
    used TEXT := CASE WHEN p_key IS NULL THEN 'password' ELSE 'security_key' END;
BEGIN
    PERFORM sg_check_approver(op, p_part, p_user, p_key);
    SELECT * INTO rule FROM operation_policies WHERE action = op.policy;
    INSERT INTO operation_approvals (operation_id, part, user_id, session_id, method, key_id, assertion_id, operation_hash)
    VALUES (op.id, p_part, p_user, p_session, used, p_key, p_assertion, sg_operation_hash(op));
    PERFORM sg_operation_log(op, 'approved', p_user, p_key, jsonb_build_object('part', p_part, 'method', used));

    IF (SELECT COUNT(*) FROM operation_approvals WHERE operation_id = op.id) = (CASE WHEN rule.needs_second THEN 2 ELSE 1 END) THEN
        UPDATE protected_operations SET status = 'WAITING', execute_after = NOW() + make_interval(secs => rule.wait_seconds),
            execute_before = NOW() + make_interval(secs => rule.wait_seconds) + INTERVAL '24 hours'
        WHERE id = op.id RETURNING * INTO op;
        PERFORM sg_operation_log(op, 'waiting', NULL, NULL, jsonb_build_object('execute_after', op.execute_after));
    END IF;
    RETURN op.status;
END $$;

-- Approval with the password, entered in the own session after the operation
-- was requested. Refused while keys are required.
CREATE FUNCTION sg_approval_password(p_session UUID, p_operation UUID) RETURNS TEXT
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    actor BIGINT := sg_session_user(p_session);
    op protected_operations := sg_operation_lock(p_operation, actor);
    given TEXT := sg_approval_part(op, actor, p_session);
    state TEXT := sg_approval_record(op, given, actor, p_session, NULL, NULL);
BEGIN
    PERFORM sg_take_password(p_session, op.created_at);
    RETURN state;
END $$;

-- The challenge contains the hash of the whole operation: the signature is worth
-- nothing for another object, action, reason or number of objects.
CREATE FUNCTION sg_approval_begin(p_session UUID, p_operation UUID) RETURNS JSONB
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    actor BIGINT := sg_session_user(p_session);
    op protected_operations := sg_operation_lock(p_operation, actor);
    wanted TEXT;
    device security_keys;
    usable JSONB := '[]'::jsonb;
    code TEXT;
    explanation TEXT;
BEGIN
    wanted := sg_approval_part(op, actor, p_session);
    FOR device IN SELECT * FROM security_keys k WHERE k.user_id = actor AND sg_key_usable(k.id, actor) ORDER BY k.id LOOP
        BEGIN
            PERFORM sg_check_approver(op, wanted, actor, device.id);
            usable := usable || to_jsonb(encode(device.credential_id, 'hex'));
        EXCEPTION WHEN SQLSTATE 'SG001' THEN
            GET STACKED DIAGNOSTICS code = MESSAGE_TEXT, explanation = PG_EXCEPTION_DETAIL;
        END;
    END LOOP;
    IF jsonb_array_length(usable) = 0 THEN
        PERFORM sg_refuse(COALESCE(code, 'security_key_invalid'), COALESCE(explanation, 'You have no working security key.'));
    END IF;
    RETURN sg_challenge_answer(sg_challenge_new('approve', p_session, actor, op.public_id,
        jsonb_build_object('part', wanted, 'operation_hash', sg_operation_hash(op))), usable);
END $$;

-- Approval with a key. Central has checked the signature before.
CREATE FUNCTION sg_approval_finish(p_session UUID, p_challenge UUID, p_credential BYTEA, p_data BYTEA,
                                   p_client_data BYTEA, p_signature BYTEA) RETURNS TEXT
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    actor BIGINT := sg_session_user(p_session);
    question security_challenges;
    proof security_assertions;
    op protected_operations;
    given TEXT;
BEGIN
    question := sg_challenge_use(p_session, p_challenge, 'approve', p_client_data);
    proof := sg_assertion_accept(question, p_credential, p_data, p_client_data, p_signature);
    SELECT * INTO op FROM protected_operations WHERE public_id = question.object_id FOR UPDATE;
    given := sg_approval_part(op, actor, p_session);
    IF given <> question.subject->>'part' OR sg_operation_hash(op) <> question.subject->>'operation_hash' THEN
        PERFORM sg_refuse('object_changed', 'The operation is not the one that was signed.');
    END IF;
    RETURN sg_approval_record(op, given, actor, p_session, proof.key_id, proof.id);
END $$;

-- ============================================================================
-- Revoking an agent: password, key if required, but no waiting period
-- ============================================================================

CREATE FUNCTION sg_agent_revoke_now(p_user BIGINT, p_server UUID, p_method TEXT) RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    target servers;
    agent BIGINT;
    info JSONB;
BEGIN
    SELECT * INTO target FROM servers WHERE public_id = p_server AND deleted_at IS NULL;
    IF target.id IS NULL OR NOT sg_may_request(p_user, target.organization_id) THEN
        PERFORM sg_refuse('not_found', 'The server was not found.');
    END IF;
    UPDATE server_agents SET agent_status = 'revoked', agent_token_hash = NULL, metadata = metadata - 'next_token_hash',
        updated_at = NOW() WHERE server_id = target.id RETURNING id INTO agent;
    IF agent IS NULL THEN
        PERFORM sg_refuse('not_found', 'The server has no agent.');
    END IF;
    UPDATE server_agent_enrollment_tokens SET revoked_at = NOW()
    WHERE server_id = target.id AND used_at IS NULL AND revoked_at IS NULL;
    UPDATE servers SET status = 'offline', updated_at = NOW() WHERE id = target.id;
    info := jsonb_build_object('username', (SELECT username FROM users WHERE id = p_user), 'method', p_method);
    PERFORM sg_audit(p_user, 'agent.revoke', 'server', target.public_id::text, 'success', info);
    INSERT INTO security_events (organization_id, user_id, server_id, agent_id, event_type, severity, source, title, details)
    VALUES (target.organization_id, p_user, target.id, agent, 'agent_revoked', 'high', 'central', 'Доступ агента отозван', info);
END $$;

-- With the password. Refused while keys are required.
CREATE FUNCTION sg_agent_revoke_password(p_session UUID, p_server UUID) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    actor BIGINT := sg_session_user(p_session);
BEGIN
    PERFORM sg_need_super(actor);
    IF sg_key_needed('agent.revoke') THEN
        PERFORM sg_refuse('security_key_required', 'This action needs a security key.');
    END IF;
    PERFORM sg_take_password(p_session);
    PERFORM sg_agent_revoke_now(actor, p_server, 'password');
END $$;

CREATE FUNCTION sg_agent_revoke_begin(p_session UUID, p_server UUID) RETURNS JSONB
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    actor BIGINT := sg_session_user(p_session);
    target servers;
    usable JSONB;
BEGIN
    PERFORM sg_need_super(actor);
    SELECT * INTO target FROM servers WHERE public_id = p_server AND deleted_at IS NULL;
    IF target.id IS NULL OR NOT sg_may_request(actor, target.organization_id) THEN
        PERFORM sg_refuse('not_found', 'The server was not found.');
    END IF;
    PERFORM sg_need_password(p_session);
    SELECT jsonb_agg(encode(credential_id, 'hex')) INTO usable FROM security_keys WHERE user_id = actor AND sg_key_usable(id, actor);
    IF usable IS NULL THEN
        PERFORM sg_refuse('security_key_invalid', 'You have no working security key.');
    END IF;
    RETURN sg_challenge_answer(sg_challenge_new('revoke_agent', p_session, actor, target.public_id,
        jsonb_build_object('server', target.public_id)), usable);
END $$;

-- With a key. Central has checked the signature before.
CREATE FUNCTION sg_agent_revoke_finish(p_session UUID, p_challenge UUID, p_credential BYTEA, p_data BYTEA,
                                       p_client_data BYTEA, p_signature BYTEA) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    actor BIGINT := sg_session_user(p_session);
    question security_challenges;
BEGIN
    PERFORM sg_need_super(actor);
    question := sg_challenge_use(p_session, p_challenge, 'revoke_agent', p_client_data);
    PERFORM sg_assertion_accept(question, p_credential, p_data, p_client_data, p_signature);
    PERFORM sg_need_password(p_session);
    PERFORM sg_agent_revoke_now(actor, question.object_id, 'security_key');
END $$;

-- ============================================================================
-- Ending an operation without carrying it out
-- ============================================================================

CREATE FUNCTION sg_operation_close(p_session UUID, p_operation UUID, p_status TEXT, p_reason TEXT) RETURNS TEXT
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    actor BIGINT := sg_session_user(p_session);
    op protected_operations;
    supervisor BOOLEAN;
BEGIN
    SELECT * INTO op FROM protected_operations WHERE public_id = p_operation FOR UPDATE;
    supervisor := sg_is_super(actor) AND sg_is_member(actor, op.organization_id);
    IF op.id IS NULL OR NOT (supervisor OR actor = op.initiator_id) THEN
        PERFORM sg_refuse('not_found', 'The operation was not found.');
    END IF;
    IF p_status NOT IN ('CANCELLED', 'REJECTED') OR (p_status = 'REJECTED' AND (actor = op.initiator_id OR NOT supervisor)) THEN
        PERFORM sg_refuse('not_permitted', 'Only another Super Administrator can reject an operation.');
    END IF;
    IF length(btrim(COALESCE(p_reason, ''))) < 5 THEN
        PERFORM sg_refuse('reason_required', 'Give a reason.');
    END IF;
    IF op.status = p_status THEN
        RETURN op.status;
    END IF;
    IF op.status NOT IN ('PENDING_APPROVAL', 'WAITING') THEN
        PERFORM sg_refuse('not_open', 'The operation is already finished.');
    END IF;
    UPDATE protected_operations SET status = p_status, finished_at = NOW() WHERE id = op.id RETURNING * INTO op;
    PERFORM sg_operation_log(op, LOWER(p_status), actor, NULL, jsonb_build_object('reason', btrim(p_reason)));
    RETURN op.status;
END $$;

-- Central found a reason against the execution. Only towards the safe side.
CREATE FUNCTION sg_operation_abort(p_operation UUID, p_code TEXT) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    op protected_operations;
BEGIN
    UPDATE protected_operations SET status = 'FAILED', finished_at = NOW(), last_error = p_code
    WHERE public_id = p_operation AND status IN ('PENDING_APPROVAL', 'WAITING') RETURNING * INTO op;
    IF op.id IS NOT NULL THEN
        PERFORM sg_operation_log(op, 'failed', NULL, NULL, jsonb_build_object('error', p_code));
    END IF;
END $$;

-- Expires operations, announces the next ones and returns those that are due.
CREATE FUNCTION sg_operations_due() RETURNS SETOF UUID
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    op protected_operations;
BEGIN
    FOR op IN
        UPDATE protected_operations SET status = 'EXPIRED', finished_at = NOW()
        WHERE id IN (SELECT id FROM protected_operations
                     WHERE (status = 'PENDING_APPROVAL' AND approve_before <= NOW())
                        OR (status = 'WAITING' AND execute_before <= NOW())
                     ORDER BY id FOR UPDATE SKIP LOCKED)
        RETURNING *
    LOOP
        PERFORM sg_operation_log(op, 'expired', NULL, NULL);
    END LOOP;
    FOR op IN
        UPDATE protected_operations SET reminded_at = NOW()
        WHERE id IN (SELECT id FROM protected_operations WHERE status = 'WAITING' AND reminded_at IS NULL
                       AND execute_after <= NOW() + CASE level WHEN 'CRITICAL' THEN INTERVAL '1 hour' ELSE INTERVAL '1 minute' END
                     ORDER BY id FOR UPDATE SKIP LOCKED)
        RETURNING *
    LOOP
        PERFORM sg_operation_log(op, 'reminder', NULL, NULL, jsonb_build_object('execute_after', op.execute_after));
    END LOOP;
    RETURN QUERY SELECT public_id FROM protected_operations
        WHERE status = 'WAITING' AND execute_after <= NOW() ORDER BY execute_after, id;
END $$;

-- ============================================================================
-- Execution
-- ============================================================================

CREATE FUNCTION sg_archive_objects(p_op protected_operations) RETURNS JSONB
LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    centers BIGINT[];
    zones BIGINT[];
    groups BIGINT[];
    machines BIGINT[];
    erase_after TIMESTAMPTZ := NOW() + make_interval(days => (SELECT archive_days FROM protected_settings));
    grants JSONB;
BEGIN
    -- Parents first. A new object needs a lock on its parent (see
    -- sg_parent_is_active), so nothing can be added from here on. Agents come
    -- before servers, in the order in which a heartbeat changes them.
    PERFORM 1 FROM data_centers WHERE id IN (SELECT id FROM sg_operation_scope(p_op.object_type, p_op.object_id) WHERE kind = 'data_center') ORDER BY id FOR UPDATE;
    PERFORM 1 FROM network_zones WHERE id IN (SELECT id FROM sg_operation_scope(p_op.object_type, p_op.object_id) WHERE kind = 'network_zone') ORDER BY id FOR UPDATE;
    PERFORM 1 FROM server_groups WHERE id IN (SELECT id FROM sg_operation_scope(p_op.object_type, p_op.object_id) WHERE kind = 'server_group') ORDER BY id FOR UPDATE;
    PERFORM 1 FROM server_agents WHERE id IN (SELECT id FROM sg_operation_scope(p_op.object_type, p_op.object_id) WHERE kind = 'agent') ORDER BY id FOR UPDATE;
    PERFORM 1 FROM servers WHERE id IN (SELECT id FROM sg_operation_scope(p_op.object_type, p_op.object_id) WHERE kind = 'server') ORDER BY id FOR UPDATE;

    IF sg_snapshot_hash(p_op.object_type, p_op.object_id) <> p_op.snapshot_hash THEN
        PERFORM sg_refuse('object_changed', 'The object changed after the operation was requested.');
    END IF;
    SELECT array_agg(id) FILTER (WHERE kind = 'data_center'), array_agg(id) FILTER (WHERE kind = 'network_zone'),
           array_agg(id) FILTER (WHERE kind = 'server_group'), array_agg(id) FILTER (WHERE kind = 'server')
    INTO centers, zones, groups, machines FROM sg_operation_scope(p_op.object_type, p_op.object_id);
    IF COALESCE(cardinality(centers), 0) + COALESCE(cardinality(zones), 0) + COALESCE(cardinality(groups), 0)
       + COALESCE(cardinality(machines), 0) <> p_op.object_count
       OR (p_op.object_count > 1 AND NOT p_op.include_children) THEN
        PERFORM sg_refuse('object_changed', 'The number of objects is not the approved one.');
    END IF;

    UPDATE server_agents SET agent_status = 'disabled', agent_token_hash = NULL, metadata = metadata - 'next_token_hash',
        updated_at = NOW() WHERE server_id = ANY(machines);
    UPDATE server_agent_enrollment_tokens SET revoked_at = NOW()
    WHERE server_id = ANY(machines) AND used_at IS NULL AND revoked_at IS NULL;
    UPDATE servers SET deleted_at = NOW(), status = 'offline', updated_at = NOW(), archived_by_operation = p_op.id, purge_after = erase_after WHERE id = ANY(machines);
    UPDATE server_groups SET deleted_at = NOW(), updated_at = NOW(), archived_by_operation = p_op.id, purge_after = erase_after WHERE id = ANY(groups);
    UPDATE network_zones SET deleted_at = NOW(), updated_at = NOW(), archived_by_operation = p_op.id, purge_after = erase_after WHERE id = ANY(zones);
    UPDATE data_centers SET deleted_at = NOW(), updated_at = NOW(), archived_by_operation = p_op.id, purge_after = erase_after WHERE id = ANY(centers);

    WITH removed AS (
        DELETE FROM admin_access_grants WHERE (scope_type = 'data_center' AND target_id = ANY(centers))
            OR (scope_type = 'network_zone' AND target_id = ANY(zones)) OR (scope_type = 'server_group' AND target_id = ANY(groups))
            OR (scope_type = 'server' AND target_id = ANY(machines))
        RETURNING user_id, scope_type, target_id
    ) SELECT COALESCE(jsonb_agg(to_jsonb(removed)), '[]'::jsonb) INTO grants FROM removed;
    RETURN jsonb_build_object('archived', p_op.object_count, 'removed_grants', grants, 'purge_after', erase_after);
END $$;

CREATE FUNCTION sg_change_administrator(p_op protected_operations) RETURNS JSONB
LANGUAGE plpgsql SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    old_grants JSONB;
    old_roles JSONB;
BEGIN
    PERFORM 1 FROM users WHERE id = p_op.object_id FOR UPDATE;
    IF sg_snapshot_hash(p_op.object_type, p_op.object_id) <> p_op.snapshot_hash THEN
        PERFORM sg_refuse('object_changed', 'The account changed after the operation was requested.');
    END IF;
    SELECT COALESCE(jsonb_agg(jsonb_build_object('scope_type', scope_type, 'target_id', target_id)), '[]'::jsonb)
    INTO old_grants FROM admin_access_grants WHERE user_id = p_op.object_id;
    SELECT COALESCE(jsonb_agg(role_id), '[]'::jsonb) INTO old_roles FROM user_roles WHERE user_id = p_op.object_id;
    DELETE FROM admin_access_grants WHERE user_id = p_op.object_id;

    IF p_op.action = 'administrator.delete' THEN
        UPDATE session_refresh_tokens SET revoked_at = NOW() WHERE revoked_at IS NULL
            AND session_id IN (SELECT id FROM sessions WHERE user_id = p_op.object_id);
        UPDATE sessions SET status = 'revoked', revoked_at = NOW(), revoked_by = p_op.initiator_id,
            revoke_reason = 'Administrator account deleted' WHERE user_id = p_op.object_id AND status = 'active';
        UPDATE admin_invitations SET revoked_at = NOW() WHERE user_id = p_op.object_id AND used_at IS NULL AND revoked_at IS NULL;
        UPDATE security_keys SET revoked_at = NOW() WHERE user_id = p_op.object_id AND revoked_at IS NULL;
        UPDATE users SET deleted_at = NOW(), is_active = FALSE, status = 'disabled', updated_at = NOW() WHERE id = p_op.object_id;
    ELSE
        INSERT INTO admin_access_grants (user_id, scope_type, target_id, created_by)
        VALUES (p_op.object_id, 'global', NULL, p_op.initiator_id);
        IF p_op.action = 'administrator.promote_super' THEN
            DELETE FROM user_roles WHERE user_id = p_op.object_id;
            INSERT INTO user_roles (user_id, role_id, assigned_by)
            SELECT p_op.object_id, id, p_op.initiator_id FROM roles WHERE code = 'super_admin' AND organization_id IS NULL;
            UPDATE users SET is_super_admin = TRUE, super_admin_since = NOW(), super_admin_confirmed = TRUE, updated_at = NOW()
            WHERE id = p_op.object_id;
            INSERT INTO organization_members (organization_id, user_id, membership_status, joined_at)
            VALUES (p_op.organization_id, p_op.object_id, 'active', NOW())
            ON CONFLICT (organization_id, user_id) DO UPDATE SET membership_status = 'active', updated_at = NOW();
        END IF;
    END IF;
    RETURN jsonb_build_object('previous_grants', old_grants, 'previous_roles', old_roles);
END $$;

-- Carries out one operation completely or not at all. Safe to repeat.
CREATE FUNCTION sg_operation_execute(p_operation UUID) RETURNS TEXT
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

-- ============================================================================
-- Rules for ordinary statements
-- ============================================================================

-- New objects only below objects that are not archived. FOR SHARE waits for an
-- archiving transaction and then sees its result.
CREATE FUNCTION sg_parent_is_active() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    item JSONB := to_jsonb(NEW);
BEGIN
    IF TG_TABLE_NAME <> 'data_centers' THEN
        PERFORM 1 FROM data_centers WHERE id = (item->>'data_center_id')::bigint AND deleted_at IS NULL FOR SHARE;
        IF NOT FOUND THEN
            PERFORM sg_refuse('parent_archived', 'The data center no longer exists.');
        END IF;
    END IF;
    IF TG_TABLE_NAME IN ('server_groups', 'servers') THEN
        PERFORM 1 FROM network_zones WHERE id = (item->>'network_zone_id')::bigint AND deleted_at IS NULL FOR SHARE;
        IF NOT FOUND THEN
            PERFORM sg_refuse('parent_archived', 'The network no longer exists.');
        END IF;
    END IF;
    IF TG_TABLE_NAME = 'servers' AND item->>'server_group_id' IS NOT NULL THEN
        PERFORM 1 FROM server_groups WHERE id = (item->>'server_group_id')::bigint AND deleted_at IS NULL FOR SHARE;
        IF NOT FOUND THEN
            PERFORM sg_refuse('parent_archived', 'The server group no longer exists.');
        END IF;
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER network_zones_parent BEFORE INSERT ON network_zones FOR EACH ROW EXECUTE FUNCTION sg_parent_is_active();
CREATE TRIGGER server_groups_parent BEFORE INSERT ON server_groups FOR EACH ROW EXECUTE FUNCTION sg_parent_is_active();
CREATE TRIGGER servers_parent BEFORE INSERT ON servers FOR EACH ROW EXECUTE FUNCTION sg_parent_is_active();

-- An archived server gets no new way in.
CREATE FUNCTION sg_server_is_active() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    PERFORM 1 FROM servers WHERE id = NEW.server_id AND deleted_at IS NULL FOR KEY SHARE;
    IF NOT FOUND THEN
        PERFORM sg_refuse('server_archived', 'The server no longer exists.');
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER enrollment_tokens_server BEFORE INSERT ON server_agent_enrollment_tokens
    FOR EACH ROW EXECUTE FUNCTION sg_server_is_active();
CREATE TRIGGER server_agents_server BEFORE UPDATE OF agent_token_hash ON server_agents
    FOR EACH ROW WHEN (NEW.agent_token_hash IS NOT NULL AND NEW.agent_token_hash IS DISTINCT FROM OLD.agent_token_hash)
    EXECUTE FUNCTION sg_server_is_active();

-- Full power is given by the functions of this file only.
CREATE FUNCTION sg_no_full_power() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    full_power BOOLEAN;
BEGIN
    IF TG_TABLE_NAME = 'user_roles' THEN
        SELECT LOWER(code) = 'super_admin' INTO full_power FROM public.roles WHERE id = (to_jsonb(NEW)->>'role_id')::bigint;
    ELSE
        full_power := to_jsonb(NEW)->>'scope_type' = 'global';
    END IF;
    IF full_power AND NOT pg_has_role(current_user, 'serverguard_owner', 'MEMBER') THEN
        RAISE EXCEPTION USING ERRCODE = 'SG001', MESSAGE = 'protected_operation_required',
            DETAIL = 'Full access can only be given by a protected operation.';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER user_roles_full_power BEFORE INSERT OR UPDATE ON user_roles FOR EACH ROW EXECUTE FUNCTION sg_no_full_power();
CREATE TRIGGER admin_access_grants_full_power BEFORE INSERT OR UPDATE ON admin_access_grants
    FOR EACH ROW EXECUTE FUNCTION sg_no_full_power();

-- ============================================================================
-- First start, Central's own administration, retention
-- ============================================================================

CREATE FUNCTION sg_ensure_organization() RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtext('serverguard.organization'));
    -- An organization that was archived is not created again.
    IF NOT EXISTS (SELECT 1 FROM organizations) THEN
        INSERT INTO organizations (name, slug, legal_name, description, timezone, status)
        VALUES ('ServerGuard Organization', 'serverguard', 'ServerGuard Organization',
                'Primary organization managed by ServerGuard Central.', 'UTC', 'active');
    END IF;
    -- An organization that has an owner gets no further one.
    INSERT INTO organization_members (organization_id, user_id, membership_status, is_owner, joined_at)
    SELECT o.id, u.id, 'active', NOT EXISTS (SELECT 1 FROM organization_members m WHERE m.organization_id = o.id AND m.is_owner), NOW()
    FROM organizations o CROSS JOIN users u
    WHERE o.slug = 'serverguard' AND o.deleted_at IS NULL AND o.status = 'active'
      AND u.is_super_admin AND u.is_active AND u.status = 'active' AND u.deleted_at IS NULL
    ON CONFLICT (organization_id, user_id) DO NOTHING;
END $$;

-- The very first Super Administrator. Does nothing once there was one.
CREATE FUNCTION sg_bootstrap_super_admin(p_username TEXT, p_email TEXT, p_first TEXT, p_last TEXT, p_password_hash TEXT)
RETURNS TABLE (id BIGINT, public_id UUID)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
#variable_conflict use_column
DECLARE
    new_id BIGINT;
    new_public_id UUID;
BEGIN
    PERFORM pg_advisory_xact_lock(748291635);
    IF EXISTS (SELECT 1 FROM users WHERE is_super_admin) THEN
        PERFORM sg_refuse('super_admin_exists', 'Super Administrator already exists. Registration closed.');
    END IF;
    INSERT INTO users (username, email, display_name, first_name, last_name, password_hash, status, is_active,
                       is_super_admin, super_admin_since, super_admin_confirmed, password_changed_at)
    VALUES (p_username, p_email, p_first || ' ' || p_last, p_first, p_last, p_password_hash, 'active', TRUE,
            TRUE, NOW(), TRUE, NOW())
    RETURNING users.id, users.public_id INTO new_id, new_public_id;
    PERFORM sg_audit(new_id, 'initial_super_admin_registration', 'user', new_id::text, 'success',
                     jsonb_build_object('username', p_username));
    RETURN QUERY SELECT new_id, new_public_id;
END $$;

-- For root on Central (as a PostgreSQL superuser), never for the API: appoints
-- a registered administrator, or confirms one who already has the role.
CREATE FUNCTION sg_root_appoint_super_admin(p_username TEXT) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    person users;
BEGIN
    SELECT * INTO person FROM users WHERE LOWER(username) = LOWER(p_username) AND deleted_at IS NULL FOR UPDATE;
    IF person.id IS NULL OR NOT sg_is_active(person.id) THEN
        PERFORM sg_refuse('not_applicable', 'There is no active, registered administrator with this name.');
    END IF;
    UPDATE users SET is_super_admin = TRUE, super_admin_confirmed = TRUE, updated_at = NOW(),
        super_admin_since = CASE WHEN is_super_admin THEN COALESCE(super_admin_since, NOW()) ELSE NOW() END WHERE id = person.id;
    DELETE FROM user_roles WHERE user_id = person.id;
    INSERT INTO user_roles (user_id, role_id) SELECT person.id, id FROM roles WHERE code = 'super_admin' AND organization_id IS NULL;
    DELETE FROM admin_access_grants WHERE user_id = person.id;
    INSERT INTO admin_access_grants (user_id, scope_type) VALUES (person.id, 'global');
    INSERT INTO organization_members (organization_id, user_id, membership_status, joined_at)
    VALUES (sg_main_organization(), person.id, 'active', NOW())
    ON CONFLICT (organization_id, user_id) DO UPDATE SET membership_status = 'active', updated_at = NOW();
    PERFORM sg_audit(NULL, 'root.super_admin_appointed', 'user', person.public_id::text, 'success',
                     jsonb_build_object('username', person.username));
    INSERT INTO security_events (user_id, event_type, severity, source, title, details)
    VALUES (person.id, 'super_admin_appointed', 'critical', 'central', 'На Central назначен Super Administrator',
            jsonb_build_object('username', person.username));
END $$;

-- Removes old telemetry if, and only if, a limit was set.
CREATE FUNCTION sg_apply_retention() RETURNS BIGINT
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    days INTEGER;
    removed BIGINT;
    total BIGINT := 0;
BEGIN
    SELECT keep_days INTO days FROM retention_policies WHERE data_class = 'telemetry';
    IF days IS NOT NULL THEN
        DELETE FROM server_telemetry_history WHERE id IN (SELECT id FROM server_telemetry_history
            WHERE collected_at < NOW() - make_interval(days => days) LIMIT 10000);
        GET DIAGNOSTICS removed = ROW_COUNT;
        total := total + removed;
    END IF;
    SELECT keep_days INTO days FROM retention_policies WHERE data_class = 'heartbeats';
    IF days IS NOT NULL THEN
        DELETE FROM server_agent_heartbeats WHERE id IN (SELECT id FROM server_agent_heartbeats
            WHERE received_at < NOW() - make_interval(days => days) LIMIT 10000);
        GET DIAGNOSTICS removed = ROW_COUNT;
        total := total + removed;
    END IF;
    -- What was signed is kept in security_assertions.
    DELETE FROM security_challenges WHERE created_at < NOW() - INTERVAL '7 days';
    RETURN total;
END $$;

-- ============================================================================
-- Owners and rights
-- ============================================================================

DO $$
DECLARE
    item RECORD;
BEGIN
    EXECUTE format('ALTER DATABASE %I OWNER TO serverguard_owner', current_database());
    ALTER SCHEMA public OWNER TO serverguard_owner;
    FOR item IN SELECT c.relname FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p') LOOP
        EXECUTE format('ALTER TABLE public.%I OWNER TO %I', item.relname,
            CASE WHEN item.relname IN ('audit_logs', 'operation_history') THEN 'serverguard_audit' ELSE 'serverguard_owner' END);
        EXECUTE format('REVOKE ALL ON public.%I FROM PUBLIC, serverguard_app', item.relname);
        EXECUTE format('GRANT SELECT ON public.%I TO serverguard_app', item.relname);
    END LOOP;
    FOR item IN SELECT p.proname, p.oid::regprocedure AS signature FROM pg_proc p
                WHERE p.pronamespace = 'public'::regnamespace AND p.proname LIKE 'sg\_%' LOOP
        EXECUTE format('ALTER FUNCTION %s OWNER TO %I', item.signature,
            CASE WHEN item.proname LIKE 'sg\_audit%' THEN 'serverguard_audit' ELSE 'serverguard_owner' END);
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', item.signature);
    END LOOP;
END $$;

REVOKE ALL ON SCHEMA public FROM PUBLIC, serverguard_app;
GRANT USAGE ON SCHEMA public TO serverguard_app, serverguard_audit;
GRANT SELECT ON audit_logs, operation_history TO serverguard_owner;

GRANT EXECUTE ON FUNCTION sg_audit(BIGINT, TEXT, TEXT, TEXT, TEXT, JSONB) TO serverguard_app, serverguard_owner;
GRANT EXECUTE ON FUNCTION sg_audit_operation(BIGINT, UUID, BIGINT, TEXT, BIGINT, BIGINT, TEXT, JSONB) TO serverguard_owner;
GRANT EXECUTE ON FUNCTION sg_audit_security_key(TEXT, BIGINT, UUID, TEXT, JSONB) TO serverguard_owner;
GRANT EXECUTE ON FUNCTION
    sg_operation_preview(UUID, TEXT, TEXT, UUID),
    sg_operation_create(UUID, TEXT, TEXT, UUID, TEXT, BOOLEAN, TEXT),
    sg_operation_close(UUID, UUID, TEXT, TEXT),
    sg_operation_abort(UUID, TEXT),
    sg_operations_due(),
    sg_challenge_fail(UUID, UUID, TEXT),
    sg_key_register_begin(UUID, TEXT, TEXT),
    sg_key_register_finish(UUID, UUID, BYTEA, BYTEA, BYTEA, UUID, BIGINT, BYTEA),
    sg_key_confirm_begin(UUID, UUID),
    sg_key_confirm_finish(UUID, UUID, BYTEA, BYTEA, BYTEA, BYTEA),
    sg_key_revoke(UUID, UUID, TEXT),
    sg_agent_revoke_begin(UUID, UUID),
    sg_agent_revoke_finish(UUID, UUID, BYTEA, BYTEA, BYTEA, BYTEA),
    sg_agent_revoke_password(UUID, UUID),
    sg_approval_password(UUID, UUID),
    sg_approval_begin(UUID, UUID),
    sg_approval_finish(UUID, UUID, BYTEA, BYTEA, BYTEA, BYTEA),
    sg_operation_execute(UUID),
    sg_ensure_organization(),
    sg_bootstrap_super_admin(TEXT, TEXT, TEXT, TEXT, TEXT),
    sg_apply_retention()
TO serverguard_app;

-- What the API changes itself. Everything else is read-only for it.
GRANT INSERT, UPDATE, DELETE ON sessions, session_refresh_tokens, login_attempts, idempotency_keys, notifications,
    notification_events, notification_servers, notification_recipients, notification_deliveries,
    notification_preferences TO serverguard_app;
GRANT INSERT, UPDATE ON system_settings, server_agents, server_agent_enrollment_tokens,
    server_telemetry_latest TO serverguard_app;
GRANT INSERT ON server_telemetry_history, server_agent_heartbeats, security_events, user_roles TO serverguard_app;
GRANT UPDATE (category, notified_at) ON security_events TO serverguard_app;
GRANT INSERT, UPDATE (used_at, revoked_at) ON admin_invitations TO serverguard_app;
GRANT INSERT, DELETE ON admin_access_grants TO serverguard_app;

GRANT INSERT (username, email, display_name, first_name, last_name, password_hash, status, is_active, must_change_password)
    ON users TO serverguard_app;
GRANT UPDATE (password_hash, must_change_password, password_changed_at, failed_login_count, locked_until,
    last_login_at, last_login_ip, updated_at) ON users TO serverguard_app;

GRANT INSERT (organization_id, name, code, description, location, country_code, timezone) ON data_centers TO serverguard_app;
GRANT INSERT (organization_id, data_center_id, name, code, zone_type, network_scope, security_level, description)
    ON network_zones TO serverguard_app;
GRANT INSERT (organization_id, data_center_id, network_zone_id, name, code, description) ON server_groups TO serverguard_app;
GRANT INSERT (organization_id, data_center_id, network_zone_id, server_group_id, name, hostname, description, server_type,
    management_url, management_username, management_ip, public_ip, management_port, status, criticality)
    ON servers TO serverguard_app;
GRANT UPDATE (status, hostname, last_seen_at, metadata, updated_at) ON servers TO serverguard_app;

INSERT INTO schema_versions (version, description)
VALUES ('1.7.0', 'Protected operations, archive and separate database roles.');
