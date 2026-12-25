-- ============================================================================
-- ServerGuard Central 1.7.0 -> 1.8.0: outgoing mail of each company
--
-- Apply with migrate.py (it checks first and makes a backup). The migration
-- only adds: files of version 1.7.0 keep working with the new database.
-- No BEGIN/COMMIT here: migrate.py runs everything in one transaction.
-- ============================================================================

CREATE TABLE organization_mail_settings (
    organization_id BIGINT PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
    sender_address VARCHAR(320) NOT NULL,
    smtp_host VARCHAR(253) NOT NULL,
    smtp_port INTEGER NOT NULL,
    security VARCHAR(16) NOT NULL,
    smtp_login VARCHAR(320) NOT NULL,
    password_encrypted BYTEA NOT NULL,
    updated_by BIGINT REFERENCES users(id) ON DELETE SET NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT organization_mail_port_check CHECK (smtp_port BETWEEN 1 AND 65535),
    CONSTRAINT organization_mail_security_check CHECK (security IN ('ssl', 'starttls'))
);
COMMENT ON TABLE organization_mail_settings IS 'SMTP server each company sends its mail through.';
COMMENT ON COLUMN organization_mail_settings.password_encrypted IS 'AES-GCM, the key is derived from a secret of the API that is not in the database.';

ALTER TABLE organization_mail_settings OWNER TO serverguard_owner;
REVOKE ALL ON organization_mail_settings FROM PUBLIC, serverguard_app;
GRANT SELECT, INSERT, UPDATE ON organization_mail_settings TO serverguard_app;

INSERT INTO schema_versions (version, description)
VALUES ('1.8.0', 'Outgoing mail settings of each company.');
