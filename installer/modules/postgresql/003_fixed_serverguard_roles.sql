BEGIN;

-- ServerGuard Central 1.2.0
-- Fixed initial role set. Custom roles will be added later.
-- This migration is safe for existing installations and does not remove data.

INSERT INTO roles (organization_id, name, code, description, is_system)
VALUES
    (NULL, 'Super Administrator', 'super_admin',
     'Full management of ServerGuard and the organization.', TRUE),
    (NULL, 'Infrastructure Administrator', 'infrastructure_admin',
     'Servers, groups, network zones, connections and infrastructure maintenance.', TRUE),
    (NULL, 'Security Administrator', 'security_admin',
     'Security events, policies, protection and incident response.', TRUE),
    (NULL, 'OT Administrator', 'ot_admin',
     'Administration of OT infrastructure in assigned technology zones.', TRUE),
    (NULL, 'Operator', 'operator',
     'Infrastructure monitoring and permitted operational actions.', TRUE),
    (NULL, 'Viewer', 'viewer',
     'Read-only access to permitted infrastructure and telemetry.', TRUE),
    (NULL, 'Auditor', 'auditor',
     'Read-only access to audit, history, events and reports.', TRUE),
    (NULL, 'Maintenance / Support', 'maintenance_support',
     'Temporary access for approved maintenance, diagnostics and support.', TRUE)
ON CONFLICT DO NOTHING;

INSERT INTO schema_versions (version, description)
VALUES (
    '1.2.0',
    'Fixed initial ServerGuard role set with OT Administrator and Maintenance / Support.'
)
ON CONFLICT (version) DO NOTHING;

COMMIT;