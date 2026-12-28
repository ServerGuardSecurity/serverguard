-- ============================================================================
-- ServerGuard Central 1.12.0 -> 1.13.0: unified access control
--
-- docs/access-control-plan.md (§3-§5), docs/access-control-stage3.md.
-- Apply with migrate.py. It only adds: no row of an existing table is removed,
-- and every existing access grant keeps its meaning (an "allow" of the person,
-- for all their roles, without an end).
-- No BEGIN/COMMIT here: migrate.py runs everything in one transaction.
--
-- What changes:
--   * permissions: the Permission Registry (permission_registry.py) - category,
--     risk, read-only, dangerous, scope levels, version; 19 new permissions.
--     System roles get only the new permissions that are not dangerous.
--   * roles: custom roles (is_system = FALSE), made and archived by a Super
--     Administrator through sg_custom_role_save / sg_custom_role_archive.
--   * admin_access_grants: bindings - for one role assignment or for all,
--     allow or deny, for some permissions, for a period, under conditions;
--     new levels organization, subnet and the database levels. A binding with
--     any of these is history: it is revoked, never deleted by the API.
--   * servers / server_groups: an optional subnet (network_subnets).
-- ============================================================================

-- ============================================================================
-- Permission Registry
-- ============================================================================

ALTER TABLE permissions
    ADD COLUMN category VARCHAR(32),
    ADD COLUMN risk_level VARCHAR(8) NOT NULL DEFAULT 'low',
    ADD COLUMN is_read_only BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN is_dangerous BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN scope_levels TEXT[] NOT NULL DEFAULT ARRAY['global'],
    ADD COLUMN introduced_in VARCHAR(16) NOT NULL DEFAULT '1.10.0',
    ADD CONSTRAINT permissions_risk_check CHECK (risk_level IN ('low', 'medium', 'high', 'critical')),
    ADD CONSTRAINT permissions_kind_check CHECK (NOT (is_read_only AND is_dangerous));
COMMENT ON COLUMN permissions.is_dangerous IS
    'Never given to a system role but the Super Administrator: only custom roles have it.';
COMMENT ON COLUMN permissions.scope_levels IS 'Scope levels where the permission means something.';

INSERT INTO permissions (code, name, resource, action, scoped, category, risk_level, is_read_only, is_dangerous,
                         scope_levels, introduced_in)
VALUES
    ('infrastructure.view', 'View infrastructure', 'infrastructure', 'view', TRUE, 'infrastructure', 'low', TRUE, FALSE, ARRAY['global', 'organization', 'data_center', 'network_zone', 'subnet', 'server_group', 'server'], '1.10.0'),
    ('infrastructure.connection.view', 'View connection details', 'infrastructure', 'view', TRUE, 'infrastructure', 'medium', TRUE, FALSE, ARRAY['global', 'organization', 'data_center', 'network_zone', 'subnet', 'server_group', 'server'], '1.10.0'),
    ('infrastructure.sites.create', 'Create data centers', 'infrastructure', 'create', FALSE, 'infrastructure', 'medium', FALSE, FALSE, ARRAY['global'], '1.10.0'),
    ('infrastructure.networks.create', 'Create networks', 'infrastructure', 'create', TRUE, 'infrastructure', 'medium', FALSE, FALSE, ARRAY['global', 'organization', 'data_center', 'network_zone', 'subnet', 'server_group', 'server'], '1.10.0'),
    ('infrastructure.groups.create', 'Create server groups', 'infrastructure', 'create', TRUE, 'infrastructure', 'low', FALSE, FALSE, ARRAY['global', 'organization', 'data_center', 'network_zone', 'subnet', 'server_group', 'server'], '1.10.0'),
    ('infrastructure.servers.create', 'Register servers', 'infrastructure', 'create', TRUE, 'infrastructure', 'medium', FALSE, FALSE, ARRAY['global', 'organization', 'data_center', 'network_zone', 'subnet', 'server_group', 'server'], '1.10.0'),
    ('infrastructure.update', 'Edit infrastructure', 'infrastructure', 'update', TRUE, 'infrastructure', 'medium', FALSE, FALSE, ARRAY['global', 'organization', 'data_center', 'network_zone', 'subnet', 'server_group', 'server'], '1.10.0'),
    ('infrastructure.archive', 'Archive infrastructure', 'infrastructure', 'delete', TRUE, 'infrastructure', 'critical', FALSE, TRUE, ARRAY['global', 'organization', 'data_center', 'network_zone', 'subnet', 'server_group', 'server'], '1.10.0'),
    ('map.configure', 'Configure the map', 'map', 'update', FALSE, 'map', 'medium', FALSE, FALSE, ARRAY['global'], '1.10.0'),
    ('agents.view', 'View agents', 'agents', 'view', TRUE, 'agents', 'low', TRUE, FALSE, ARRAY['global', 'organization', 'data_center', 'network_zone', 'subnet', 'server_group', 'server'], '1.10.0'),
    ('agents.enroll', 'Enroll agents', 'agents', 'enroll', TRUE, 'agents', 'high', FALSE, FALSE, ARRAY['global', 'organization', 'data_center', 'network_zone', 'subnet', 'server_group', 'server'], '1.10.0'),
    ('agents.configure', 'Configure agents', 'agents', 'update', TRUE, 'agents', 'high', FALSE, FALSE, ARRAY['global', 'organization', 'data_center', 'network_zone', 'subnet', 'server_group', 'server'], '1.10.0'),
    ('agents.revoke', 'Revoke agents', 'agents', 'delete', TRUE, 'agents', 'critical', FALSE, TRUE, ARRAY['global', 'organization', 'data_center', 'network_zone', 'subnet', 'server_group', 'server'], '1.10.0'),
    ('security.events.view', 'View security events', 'security', 'view', TRUE, 'security', 'low', TRUE, FALSE, ARRAY['global', 'organization', 'data_center', 'network_zone', 'subnet', 'server_group', 'server'], '1.10.0'),
    ('security.ports.view', 'View open ports', 'security', 'view', TRUE, 'security', 'low', TRUE, FALSE, ARRAY['global', 'organization', 'data_center', 'network_zone', 'subnet', 'server_group', 'server'], '1.10.0'),
    ('security.incidents.view', 'View incidents', 'security', 'view', TRUE, 'security', 'low', TRUE, FALSE, ARRAY['global', 'organization', 'data_center', 'network_zone', 'subnet', 'server_group', 'server'], '1.10.0'),
    ('security.incidents.create', 'Register incidents', 'security', 'create', TRUE, 'security', 'low', FALSE, FALSE, ARRAY['global', 'organization', 'data_center', 'network_zone', 'subnet', 'server_group', 'server'], '1.10.0'),
    ('security.incidents.update', 'Investigate incidents', 'security', 'update', TRUE, 'security', 'low', FALSE, FALSE, ARRAY['global', 'organization', 'data_center', 'network_zone', 'subnet', 'server_group', 'server'], '1.10.0'),
    ('security.incidents.assign', 'Assign incidents', 'security', 'assign', TRUE, 'security', 'low', FALSE, FALSE, ARRAY['global', 'organization', 'data_center', 'network_zone', 'subnet', 'server_group', 'server'], '1.10.0'),
    ('security.incidents.close', 'Close incidents', 'security', 'close', TRUE, 'security', 'medium', FALSE, FALSE, ARRAY['global', 'organization', 'data_center', 'network_zone', 'subnet', 'server_group', 'server'], '1.10.0'),
    ('security.policies.view', 'View security policies', 'security', 'view', TRUE, 'security', 'low', TRUE, FALSE, ARRAY['global', 'organization', 'data_center', 'network_zone', 'subnet', 'server_group', 'server'], '1.10.0'),
    ('security.policies.manage', 'Manage security policies', 'security', 'update', TRUE, 'security', 'high', FALSE, FALSE, ARRAY['global', 'organization', 'data_center', 'network_zone', 'subnet', 'server_group', 'server'], '1.10.0'),
    ('security.reports.view', 'Security reports', 'security', 'view', TRUE, 'security', 'low', TRUE, FALSE, ARRAY['global', 'organization', 'data_center', 'network_zone', 'subnet', 'server_group', 'server'], '1.10.0'),
    ('reports.infrastructure.view', 'Infrastructure reports', 'reports', 'view', TRUE, 'reports', 'low', TRUE, FALSE, ARRAY['global', 'organization', 'data_center', 'network_zone', 'subnet', 'server_group', 'server'], '1.10.0'),
    ('audit.view', 'View the audit log', 'audit', 'view', FALSE, 'audit', 'medium', TRUE, FALSE, ARRAY['global'], '1.10.0'),
    ('audit.export', 'Export the audit log', 'audit', 'export', FALSE, 'audit', 'medium', TRUE, FALSE, ARRAY['global'], '1.10.0'),
    ('audit.history.view', 'View object history', 'audit', 'view', TRUE, 'audit', 'low', TRUE, FALSE, ARRAY['global', 'organization', 'data_center', 'network_zone', 'subnet', 'server_group', 'server'], '1.10.0'),
    ('users.view', 'View administrators', 'users', 'view', FALSE, 'users', 'low', TRUE, FALSE, ARRAY['global'], '1.10.0'),
    ('users.invite', 'Invite administrators', 'users', 'create', FALSE, 'users', 'high', FALSE, TRUE, ARRAY['global'], '1.10.0'),
    ('users.access.manage', 'Manage access', 'users', 'update', FALSE, 'users', 'critical', FALSE, TRUE, ARRAY['global'], '1.10.0'),
    ('users.roles.manage', 'Manage roles', 'users', 'update', FALSE, 'users', 'critical', FALSE, TRUE, ARRAY['global'], '1.10.0'),
    ('users.block', 'Block administrators', 'users', 'update', FALSE, 'users', 'high', FALSE, TRUE, ARRAY['global'], '1.10.0'),
    ('users.sessions.manage', 'End sessions', 'users', 'update', FALSE, 'users', 'high', FALSE, TRUE, ARRAY['global'], '1.10.0'),
    ('users.delete', 'Delete administrators', 'users', 'delete', FALSE, 'users', 'critical', FALSE, TRUE, ARRAY['global'], '1.10.0'),
    ('system.status.view', 'Central status', 'system', 'view', FALSE, 'system', 'low', TRUE, FALSE, ARRAY['global'], '1.10.0'),
    ('system.notifications.manage', 'Notification rules', 'system', 'update', FALSE, 'system', 'medium', FALSE, FALSE, ARRAY['global'], '1.10.0'),
    ('system.mail.manage', 'Mail settings', 'system', 'update', FALSE, 'system', 'medium', FALSE, FALSE, ARRAY['global'], '1.10.0'),
    ('notifications.acknowledge', 'Acknowledge alarms', 'notifications', 'update', TRUE, 'notifications', 'low', FALSE, FALSE, ARRAY['global', 'organization', 'data_center', 'network_zone', 'subnet', 'server_group', 'server'], '1.10.0'),
    ('maintenance.view', 'View maintenance', 'maintenance', 'view', TRUE, 'maintenance', 'low', TRUE, FALSE, ARRAY['global', 'organization', 'data_center', 'network_zone', 'subnet', 'server_group', 'server'], '1.10.0'),
    ('maintenance.request', 'Request maintenance', 'maintenance', 'create', TRUE, 'maintenance', 'low', FALSE, FALSE, ARRAY['global', 'organization', 'data_center', 'network_zone', 'subnet', 'server_group', 'server'], '1.10.0'),
    ('maintenance.assign', 'Assign maintenance', 'maintenance', 'assign', TRUE, 'maintenance', 'low', FALSE, FALSE, ARRAY['global', 'organization', 'data_center', 'network_zone', 'subnet', 'server_group', 'server'], '1.10.0'),
    ('maintenance.work', 'Carry out maintenance', 'maintenance', 'update', TRUE, 'maintenance', 'low', FALSE, FALSE, ARRAY['global', 'organization', 'data_center', 'network_zone', 'subnet', 'server_group', 'server'], '1.10.0'),
    ('maintenance.comment', 'Comment maintenance', 'maintenance', 'comment', TRUE, 'maintenance', 'low', FALSE, FALSE, ARRAY['global', 'organization', 'data_center', 'network_zone', 'subnet', 'server_group', 'server'], '1.10.0'),
    ('access.bindings.view', 'View access bindings', 'access', 'view', FALSE, 'access', 'low', TRUE, FALSE, ARRAY['global'], '1.13.0'),
    ('access.bindings.manage', 'Manage access bindings', 'access', 'update', FALSE, 'access', 'critical', FALSE, TRUE, ARRAY['global'], '1.13.0'),
    ('access.requests.create', 'Request temporary access', 'access', 'create', FALSE, 'access', 'low', FALSE, FALSE, ARRAY['global'], '1.13.0'),
    ('access.requests.approve', 'Approve access requests', 'access', 'approve', FALSE, 'access', 'critical', FALSE, TRUE, ARRAY['global'], '1.13.0'),
    ('roles.custom.manage', 'Manage custom roles', 'roles', 'update', FALSE, 'roles', 'critical', FALSE, TRUE, ARRAY['global'], '1.13.0'),
    ('agents.restart', 'Restart agents', 'agents', 'restart', TRUE, 'agents', 'medium', FALSE, FALSE, ARRAY['global', 'organization', 'data_center', 'network_zone', 'subnet', 'server_group', 'server'], '1.13.0'),
    ('agents.update', 'Update and install agents', 'agents', 'update', TRUE, 'agents', 'high', FALSE, TRUE, ARRAY['global', 'organization', 'data_center', 'network_zone', 'subnet', 'server_group', 'server'], '1.13.0'),
    ('ssh.connect', 'Open SSH sessions', 'ssh', 'connect', TRUE, 'ssh', 'high', FALSE, TRUE, ARRAY['global', 'organization', 'data_center', 'network_zone', 'subnet', 'server_group', 'server'], '1.13.0'),
    ('ssh.connect.privileged', 'SSH as root or with sudo', 'ssh', 'connect', TRUE, 'ssh', 'critical', FALSE, TRUE, ARRAY['global', 'organization', 'data_center', 'network_zone', 'subnet', 'server_group', 'server'], '1.13.0'),
    ('ssh.sessions.view', 'View SSH sessions', 'ssh', 'view', TRUE, 'ssh', 'low', TRUE, FALSE, ARRAY['global', 'organization', 'data_center', 'network_zone', 'subnet', 'server_group', 'server'], '1.13.0'),
    ('ssh.sessions.terminate', 'Terminate SSH sessions', 'ssh', 'delete', TRUE, 'ssh', 'medium', FALSE, TRUE, ARRAY['global', 'organization', 'data_center', 'network_zone', 'subnet', 'server_group', 'server'], '1.13.0'),
    ('ssh.bastions.manage', 'Manage bastion hosts', 'ssh', 'update', TRUE, 'ssh', 'high', FALSE, TRUE, ARRAY['global', 'organization', 'data_center', 'network_zone'], '1.13.0'),
    ('databases.view', 'View databases', 'databases', 'view', TRUE, 'databases', 'low', TRUE, FALSE, ARRAY['global', 'organization', 'data_center', 'network_zone', 'subnet', 'server_group', 'server', 'database_instance', 'database', 'database_schema'], '1.13.0'),
    ('databases.manage', 'Register databases', 'databases', 'update', TRUE, 'databases', 'high', FALSE, TRUE, ARRAY['global', 'organization', 'data_center', 'network_zone', 'subnet', 'server_group', 'server', 'database_instance', 'database', 'database_schema'], '1.13.0'),
    ('databases.connect', 'Connect to databases', 'databases', 'connect', TRUE, 'databases', 'high', FALSE, TRUE, ARRAY['global', 'organization', 'data_center', 'network_zone', 'subnet', 'server_group', 'server', 'database_instance', 'database', 'database_schema'], '1.13.0'),
    ('databases.query.read', 'Read data', 'databases', 'read', TRUE, 'databases', 'high', FALSE, TRUE, ARRAY['global', 'organization', 'data_center', 'network_zone', 'subnet', 'server_group', 'server', 'database_instance', 'database', 'database_schema'], '1.13.0'),
    ('databases.query.write', 'Change data', 'databases', 'write', TRUE, 'databases', 'critical', FALSE, TRUE, ARRAY['global', 'organization', 'data_center', 'network_zone', 'subnet', 'server_group', 'server', 'database_instance', 'database', 'database_schema'], '1.13.0'),
    ('databases.schema.manage', 'Change database structure', 'databases', 'update', TRUE, 'databases', 'critical', FALSE, TRUE, ARRAY['global', 'organization', 'data_center', 'network_zone', 'subnet', 'server_group', 'server', 'database_instance', 'database', 'database_schema'], '1.13.0'),
    ('databases.restore', 'Restore databases', 'databases', 'restore', TRUE, 'databases', 'critical', FALSE, TRUE, ARRAY['global', 'organization', 'data_center', 'network_zone', 'subnet', 'server_group', 'server', 'database_instance', 'database'], '1.13.0')
ON CONFLICT (code) DO UPDATE SET category = EXCLUDED.category, risk_level = EXCLUDED.risk_level,
    is_read_only = EXCLUDED.is_read_only, is_dangerous = EXCLUDED.is_dangerous, scope_levels = EXCLUDED.scope_levels,
    introduced_in = EXCLUDED.introduced_in;

-- The Super Administrator has every permission, the new ones too.
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM roles r CROSS JOIN permissions p
WHERE r.code = 'super_admin' AND r.organization_id IS NULL
ON CONFLICT ON CONSTRAINT role_permissions_unique DO NOTHING;

-- The other system roles: only what is not dangerous (decision В4).
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM (VALUES ('security_admin', 'ssh.sessions.view'), ('security_admin', 'databases.view'), ('security_admin', 'access.bindings.view'), ('security_admin', 'access.requests.create'), ('infrastructure_admin', 'ssh.sessions.view'), ('infrastructure_admin', 'databases.view'), ('infrastructure_admin', 'access.requests.create'), ('infrastructure_admin', 'agents.restart'), ('ot_admin', 'ssh.sessions.view'), ('ot_admin', 'databases.view'), ('ot_admin', 'access.requests.create'), ('ot_admin', 'agents.restart'), ('operator', 'ssh.sessions.view'), ('operator', 'databases.view'), ('operator', 'access.requests.create'), ('operator', 'agents.restart'), ('maintenance_support', 'databases.view'), ('maintenance_support', 'access.requests.create'), ('auditor', 'ssh.sessions.view'), ('auditor', 'databases.view'), ('auditor', 'access.bindings.view')) AS m(role, permission)
JOIN roles r ON r.code = m.role AND r.organization_id IS NULL AND r.is_system
JOIN permissions p ON p.code = m.permission AND NOT p.is_dangerous
ON CONFLICT ON CONSTRAINT role_permissions_unique DO NOTHING;

-- ============================================================================
-- Custom roles
-- ============================================================================

ALTER TABLE roles
    ADD COLUMN created_by BIGINT REFERENCES users(id) ON DELETE SET NULL,
    ADD COLUMN archived_at TIMESTAMPTZ,
    ADD COLUMN archived_by BIGINT REFERENCES users(id) ON DELETE SET NULL,
    ADD COLUMN archive_reason TEXT,
    ADD CONSTRAINT roles_archive_check CHECK (archived_at IS NULL OR NOT is_system),
    ADD CONSTRAINT roles_text_check CHECK (LENGTH(COALESCE(archive_reason, '')) <= 1000
                                           AND LENGTH(COALESCE(description, '')) <= 2000);
COMMENT ON COLUMN roles.archived_at IS 'A custom role is archived, never deleted: its assignments stay as history.';

-- An assignment counts only while its role is not archived.
CREATE OR REPLACE FUNCTION sg_role_is_valid(p_assignment user_roles) RETURNS BOOLEAN
LANGUAGE sql STABLE SET search_path = pg_catalog, public, pg_temp AS $$
    SELECT p_assignment.revoked_at IS NULL
       AND (p_assignment.starts_at IS NULL OR p_assignment.starts_at <= NOW())
       AND (p_assignment.expires_at IS NULL OR p_assignment.expires_at > NOW())
       AND NOT EXISTS (SELECT 1 FROM roles r WHERE r.id = p_assignment.role_id AND r.archived_at IS NOT NULL)
       AND (p_assignment.expires_at IS NOT NULL
            OR NOT EXISTS (SELECT 1 FROM roles r WHERE r.id = p_assignment.role_id AND r.max_days IS NOT NULL))
$$;

-- The same as in 1.10.0, for custom roles as well (not archived).
CREATE OR REPLACE FUNCTION sg_role_assign(p_session UUID, p_user UUID, p_role TEXT, p_starts TIMESTAMPTZ,
                                          p_expires TIMESTAMPTZ, p_reason TEXT, p_comment TEXT) RETURNS UUID
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    pair BIGINT[] := sg_admin_target(p_session, p_user);
    role_row roles;
    assignment UUID;
BEGIN
    SELECT * INTO role_row FROM roles WHERE code = LOWER(p_role) AND organization_id IS NULL AND archived_at IS NULL;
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
                           'expires_at', p_expires, 'reason', TRIM(p_reason), 'custom', NOT role_row.is_system));
    RETURN assignment;
END $$;

-- Create or change a custom role. A system role is never changed here.
CREATE FUNCTION sg_custom_role_save(p_session UUID, p_code TEXT, p_name TEXT, p_description TEXT, p_domain TEXT,
                                    p_max_days SMALLINT, p_permissions TEXT[]) RETURNS TEXT
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    actor BIGINT := sg_session_user(p_session);
    code_value TEXT := LOWER(TRIM(COALESCE(p_code, '')));
    found roles;
    role_id BIGINT;
    previous TEXT[];
    unknown TEXT[];
BEGIN
    PERFORM sg_need_super(actor);
    PERFORM sg_need_password(p_session);
    IF code_value !~ '^[a-z][a-z0-9_]{2,63}$' THEN
        PERFORM sg_refuse('invalid_role_code', 'Use 3-64 lower-case letters, digits and underscores.');
    END IF;
    SELECT * INTO found FROM roles WHERE code = code_value AND organization_id IS NULL FOR UPDATE;
    IF found.id IS NOT NULL AND found.is_system THEN
        PERFORM sg_refuse('system_role', 'A system role cannot be changed.');
    END IF;
    IF found.archived_at IS NOT NULL THEN
        PERFORM sg_refuse('archived_role', 'The role is archived.');
    END IF;
    IF LENGTH(TRIM(COALESCE(p_name, ''))) NOT BETWEEN 1 AND 128 THEN
        PERFORM sg_refuse('invalid_name', 'A role needs a name of up to 128 characters.');
    END IF;
    IF COALESCE(p_domain, '') NOT IN ('all', 'it', 'ot') THEN
        PERFORM sg_refuse('invalid_domain', 'The domain is all, it or ot.');
    END IF;
    IF p_max_days IS NOT NULL AND p_max_days NOT BETWEEN 1 AND 365 THEN
        PERFORM sg_refuse('invalid_period', 'A time limit is 1 to 365 days.');
    END IF;
    IF COALESCE(cardinality(p_permissions), 0) = 0 THEN
        PERFORM sg_refuse('empty_role', 'A role needs at least one permission.');
    END IF;
    SELECT array_agg(item ORDER BY item) INTO unknown FROM unnest(p_permissions) AS item
    WHERE NOT EXISTS (SELECT 1 FROM permissions p WHERE p.code = item);
    IF unknown IS NOT NULL THEN
        PERFORM sg_refuse('unknown_permission', 'Unknown permissions: ' || array_to_string(unknown, ', '));
    END IF;
    IF found.id IS NULL THEN
        INSERT INTO roles (organization_id, name, code, description, is_system, infrastructure_domain, workspace_rank,
                           max_days, created_by)
        VALUES (NULL, TRIM(p_name), code_value, NULLIF(TRIM(COALESCE(p_description, '')), ''), FALSE, p_domain, 90,
                p_max_days, actor)
        RETURNING id INTO role_id;
    ELSE
        role_id := found.id;
        SELECT array_agg(p.code ORDER BY p.code) INTO previous
        FROM role_permissions rp JOIN permissions p ON p.id = rp.permission_id WHERE rp.role_id = found.id;
        UPDATE roles SET name = TRIM(p_name), description = NULLIF(TRIM(COALESCE(p_description, '')), ''),
                         infrastructure_domain = p_domain, max_days = p_max_days, updated_at = NOW()
        WHERE id = found.id;
        DELETE FROM role_permissions rp USING permissions p
        WHERE rp.role_id = found.id AND p.id = rp.permission_id AND NOT (p.code = ANY(p_permissions));
    END IF;
    INSERT INTO role_permissions (role_id, permission_id)
    SELECT role_id, p.id FROM permissions p WHERE p.code = ANY(p_permissions)
    ON CONFLICT ON CONSTRAINT role_permissions_unique DO NOTHING;
    PERFORM sg_audit(actor, CASE WHEN found.id IS NULL THEN 'role.custom.create' ELSE 'role.custom.update' END,
        'role', code_value, 'success',
        jsonb_build_object('name', TRIM(p_name), 'domain', p_domain, 'max_days', p_max_days,
                           'permissions', (SELECT to_jsonb(array_agg(x ORDER BY x)) FROM unnest(p_permissions) x),
                           'previous_permissions', to_jsonb(previous)));
    RETURN code_value;
END $$;

-- Archive a custom role: its assignments end at once and stay as history.
CREATE FUNCTION sg_custom_role_archive(p_session UUID, p_code TEXT, p_reason TEXT) RETURNS INTEGER
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    actor BIGINT := sg_session_user(p_session);
    found roles;
    ended INTEGER;
BEGIN
    PERFORM sg_need_super(actor);
    PERFORM sg_need_password(p_session);
    SELECT * INTO found FROM roles WHERE code = LOWER(TRIM(COALESCE(p_code, ''))) AND organization_id IS NULL FOR UPDATE;
    IF found.id IS NULL THEN
        PERFORM sg_refuse('unknown_role', 'This role does not exist.');
    END IF;
    IF found.is_system THEN
        PERFORM sg_refuse('system_role', 'A system role cannot be archived.');
    END IF;
    IF found.archived_at IS NOT NULL THEN
        PERFORM sg_refuse('archived_role', 'The role is already archived.');
    END IF;
    IF LENGTH(TRIM(COALESCE(p_reason, ''))) = 0 THEN
        PERFORM sg_refuse('reason_required', 'Say why the role is archived.');
    END IF;
    UPDATE roles SET archived_at = NOW(), archived_by = actor, archive_reason = TRIM(p_reason), updated_at = NOW()
    WHERE id = found.id;
    UPDATE user_roles SET revoked_at = NOW(), revoked_by = actor, revoke_reason = 'Role archived: ' || TRIM(p_reason)
    WHERE role_id = found.id AND revoked_at IS NULL;
    GET DIAGNOSTICS ended = ROW_COUNT;
    PERFORM sg_audit(actor, 'role.custom.archive', 'role', found.code, 'success',
        jsonb_build_object('reason', TRIM(p_reason), 'ended_assignments', ended));
    RETURN ended;
END $$;

-- ============================================================================
-- Bindings: admin_access_grants becomes the scope of each role assignment
-- ============================================================================

ALTER TABLE admin_access_grants
    ADD COLUMN public_id UUID NOT NULL DEFAULT gen_random_uuid(),
    ADD COLUMN user_role_id BIGINT REFERENCES user_roles(id) ON DELETE RESTRICT,
    ADD COLUMN effect VARCHAR(8) NOT NULL DEFAULT 'allow',
    ADD COLUMN permissions TEXT[],
    ADD COLUMN conditions JSONB NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN starts_at TIMESTAMPTZ,
    ADD COLUMN expires_at TIMESTAMPTZ,
    ADD COLUMN reason TEXT,
    ADD COLUMN revoked_at TIMESTAMPTZ,
    ADD COLUMN revoked_by BIGINT REFERENCES users(id) ON DELETE SET NULL,
    ADD COLUMN revoke_reason TEXT;
ALTER TABLE admin_access_grants
    ADD CONSTRAINT admin_access_public_id_unique UNIQUE (public_id),
    DROP CONSTRAINT admin_access_scope_check,
    ADD CONSTRAINT admin_access_scope_check CHECK (scope_type IN ('global', 'organization', 'data_center',
        'network_zone', 'subnet', 'server_group', 'server', 'database_instance', 'database', 'database_schema')),
    ADD CONSTRAINT admin_access_effect_check CHECK (effect IN ('allow', 'deny')),
    ADD CONSTRAINT admin_access_period_check CHECK (expires_at IS NULL OR starts_at IS NULL OR expires_at > starts_at),
    ADD CONSTRAINT admin_access_permissions_check CHECK (permissions IS NULL OR cardinality(permissions) > 0),
    ADD CONSTRAINT admin_access_conditions_check CHECK (jsonb_typeof(conditions) = 'object'),
    ADD CONSTRAINT admin_access_revocation_check CHECK (revoked_at IS NOT NULL OR (revoked_by IS NULL AND revoke_reason IS NULL)),
    ADD CONSTRAINT admin_access_text_check CHECK (LENGTH(COALESCE(reason, '')) <= 1000
                                                  AND LENGTH(COALESCE(revoke_reason, '')) <= 1000);
COMMENT ON COLUMN admin_access_grants.user_role_id IS 'NULL: for every role of the person (all grants before 1.13.0).';
COMMENT ON COLUMN admin_access_grants.effect IS 'allow or deny. A deny is stronger than any allow, on its node and below.';
COMMENT ON COLUMN admin_access_grants.permissions IS 'NULL: every permission of the role.';
COMMENT ON COLUMN admin_access_grants.conditions IS 'access_model.CONDITION_CHECKS: time_window, client_networks, ...';

-- The old uniqueness holds for plain grants (what the API of 1.12.0 writes).
DROP INDEX IF EXISTS idx_admin_access_unique;
CREATE UNIQUE INDEX idx_admin_access_unique ON admin_access_grants (user_id, scope_type, COALESCE(target_id, 0))
    WHERE user_role_id IS NULL AND effect = 'allow' AND permissions IS NULL AND conditions = '{}'::jsonb
      AND starts_at IS NULL AND expires_at IS NULL AND revoked_at IS NULL;
CREATE INDEX idx_admin_access_active ON admin_access_grants (user_id) WHERE revoked_at IS NULL;

CREATE FUNCTION sg_access_grant_is_plain(p admin_access_grants) RETURNS BOOLEAN
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, public, pg_temp AS $$
    SELECT p.user_role_id IS NULL AND p.effect = 'allow' AND p.permissions IS NULL AND p.conditions = '{}'::jsonb
       AND p.starts_at IS NULL AND p.expires_at IS NULL AND p.revoked_at IS NULL
$$;

CREATE FUNCTION sg_access_grant_rules() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    unknown TEXT[];
    owner_role BOOLEAN := pg_has_role(current_user, 'serverguard_owner', 'MEMBER');
BEGIN
    IF TG_OP = 'DELETE' THEN
        -- Plain grants are replaced as before; bindings are history (the functions of
        -- protected operations, as the owner, still remove them with their objects).
        IF NOT sg_access_grant_is_plain(OLD) AND NOT owner_role THEN
            RAISE EXCEPTION USING ERRCODE = 'SG001', MESSAGE = 'binding_is_history',
                DETAIL = 'A binding cannot be deleted, only revoked.';
        END IF;
        RETURN OLD;
    END IF;
    IF TG_OP = 'UPDATE' THEN
        IF OLD.revoked_at IS NOT NULL
           OR (NEW.id, NEW.user_id, NEW.scope_type, NEW.target_id, NEW.created_by, NEW.created_at, NEW.public_id,
               NEW.user_role_id, NEW.effect, NEW.permissions, NEW.conditions, NEW.starts_at, NEW.expires_at, NEW.reason)
              IS DISTINCT FROM
              (OLD.id, OLD.user_id, OLD.scope_type, OLD.target_id, OLD.created_by, OLD.created_at, OLD.public_id,
               OLD.user_role_id, OLD.effect, OLD.permissions, OLD.conditions, OLD.starts_at, OLD.expires_at, OLD.reason)
        THEN
            RAISE EXCEPTION USING ERRCODE = 'SG001', MESSAGE = 'binding_is_history',
                DETAIL = 'A binding can only be revoked, not changed.';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.effect = 'deny' AND EXISTS (SELECT 1 FROM users WHERE id = NEW.user_id AND is_super_admin) THEN
        RAISE EXCEPTION USING ERRCODE = 'SG001', MESSAGE = 'super_admin_denied',
            DETAIL = 'A Super Administrator cannot be denied anything.';
    END IF;
    IF NEW.user_role_id IS NOT NULL
       AND NOT EXISTS (SELECT 1 FROM user_roles WHERE id = NEW.user_role_id AND user_id = NEW.user_id) THEN
        RAISE EXCEPTION USING ERRCODE = 'SG001', MESSAGE = 'foreign_assignment',
            DETAIL = 'The binding names a role assignment of somebody else.';
    END IF;
    IF NEW.permissions IS NOT NULL THEN
        SELECT array_agg(item) INTO unknown FROM unnest(NEW.permissions) item
        WHERE NOT EXISTS (SELECT 1 FROM permissions p WHERE p.code = item);
        IF unknown IS NOT NULL THEN
            RAISE EXCEPTION USING ERRCODE = 'SG001', MESSAGE = 'unknown_permission',
                DETAIL = 'Unknown permissions: ' || array_to_string(unknown, ', ');
        END IF;
    END IF;
    IF EXISTS (SELECT 1 FROM jsonb_object_keys(NEW.conditions) key
               WHERE key NOT IN ('time_window', 'client_networks', 'require_confirmation', 'require_security_key',
                                 'maintenance_task', 'approval')) THEN
        RAISE EXCEPTION USING ERRCODE = 'SG001', MESSAGE = 'unknown_condition',
            DETAIL = 'The binding has a condition ServerGuard does not know.';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER admin_access_grants_rules BEFORE INSERT OR UPDATE OR DELETE ON admin_access_grants
    FOR EACH ROW EXECUTE FUNCTION sg_access_grant_rules();

-- Full power (an allow on everything) is still given by protected operations only;
-- a deny on global only takes away, so the API may write it.
CREATE OR REPLACE FUNCTION sg_no_full_power() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    full_power BOOLEAN;
BEGIN
    IF TG_TABLE_NAME = 'user_roles' THEN
        SELECT LOWER(code) = 'super_admin' INTO full_power FROM public.roles WHERE id = (to_jsonb(NEW)->>'role_id')::bigint;
    ELSE
        -- A deny, or revoking a binding, takes away: not full power.
        full_power := to_jsonb(NEW)->>'scope_type' = 'global' AND COALESCE(to_jsonb(NEW)->>'effect', 'allow') = 'allow'
                      AND to_jsonb(NEW)->>'revoked_at' IS NULL;
    END IF;
    IF full_power AND NOT pg_has_role(current_user, 'serverguard_owner', 'MEMBER') THEN
        RAISE EXCEPTION USING ERRCODE = 'SG001', MESSAGE = 'protected_operation_required',
            DETAIL = 'Full access can only be given by a protected operation.';
    END IF;
    RETURN NEW;
END $$;

-- ============================================================================
-- Subnets between network zones and server groups (decision В1)
-- ============================================================================

ALTER TABLE network_subnets ADD COLUMN public_id UUID NOT NULL UNIQUE DEFAULT gen_random_uuid();
ALTER TABLE server_groups ADD COLUMN network_subnet_id BIGINT REFERENCES network_subnets(id) ON DELETE RESTRICT;
ALTER TABLE servers ADD COLUMN network_subnet_id BIGINT REFERENCES network_subnets(id) ON DELETE RESTRICT;
COMMENT ON COLUMN servers.network_subnet_id IS 'Optional subnet of the network zone of the server (scope level "subnet").';
CREATE INDEX idx_servers_subnet ON servers(network_subnet_id) WHERE network_subnet_id IS NOT NULL;
CREATE INDEX idx_server_groups_subnet ON server_groups(network_subnet_id) WHERE network_subnet_id IS NOT NULL;

CREATE FUNCTION sg_subnet_in_zone() RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, public, pg_temp AS $$
BEGIN
    IF NEW.network_subnet_id IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM network_subnets WHERE id = NEW.network_subnet_id AND network_zone_id = NEW.network_zone_id) THEN
        RAISE EXCEPTION USING ERRCODE = 'SG001', MESSAGE = 'subnet_outside_zone',
            DETAIL = 'The subnet belongs to another network zone.';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER servers_subnet_in_zone BEFORE INSERT OR UPDATE OF network_subnet_id, network_zone_id ON servers
    FOR EACH ROW EXECUTE FUNCTION sg_subnet_in_zone();
CREATE TRIGGER server_groups_subnet_in_zone BEFORE INSERT OR UPDATE OF network_subnet_id, network_zone_id ON server_groups
    FOR EACH ROW EXECUTE FUNCTION sg_subnet_in_zone();

-- ============================================================================
-- Owners and rights
-- ============================================================================

ALTER FUNCTION sg_custom_role_save(UUID, TEXT, TEXT, TEXT, TEXT, SMALLINT, TEXT[]) OWNER TO serverguard_owner;
ALTER FUNCTION sg_custom_role_archive(UUID, TEXT, TEXT) OWNER TO serverguard_owner;
ALTER FUNCTION sg_access_grant_is_plain(admin_access_grants) OWNER TO serverguard_owner;
ALTER FUNCTION sg_access_grant_rules() OWNER TO serverguard_owner;
ALTER FUNCTION sg_subnet_in_zone() OWNER TO serverguard_owner;
REVOKE ALL ON FUNCTION sg_custom_role_save(UUID, TEXT, TEXT, TEXT, TEXT, SMALLINT, TEXT[]),
    sg_custom_role_archive(UUID, TEXT, TEXT), sg_access_grant_is_plain(admin_access_grants),
    sg_access_grant_rules(), sg_subnet_in_zone() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION sg_custom_role_save(UUID, TEXT, TEXT, TEXT, TEXT, SMALLINT, TEXT[]),
    sg_custom_role_archive(UUID, TEXT, TEXT), sg_access_grant_is_plain(admin_access_grants) TO serverguard_app;

-- Bindings are written by the API (as grants were); revoking is the only change.
GRANT UPDATE (revoked_at, revoked_by, revoke_reason) ON admin_access_grants TO serverguard_app;
GRANT INSERT (network_subnet_id) ON servers, server_groups TO serverguard_app;
GRANT UPDATE (network_subnet_id) ON servers, server_groups TO serverguard_app;

INSERT INTO schema_versions (version, description)
VALUES ('1.13.0', 'Unified access control: permission registry, custom roles, bindings with deny, periods and conditions, subnets.');
