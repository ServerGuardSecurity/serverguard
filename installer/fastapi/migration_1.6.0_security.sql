-- ============================================================================
-- ServerGuard Central 1.5.0 -> 1.6.0: protection against repeated requests
--
-- Apply with migrate.py (it checks first and makes a backup). The migration
-- only adds: files of version 1.5.0 keep working with the new database.
-- No BEGIN/COMMIT here: migrate.py runs everything in one transaction.
-- ============================================================================

CREATE TABLE idempotency_keys (
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    key VARCHAR(128) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (user_id, key)
);
COMMENT ON TABLE idempotency_keys IS 'Keys of requests that were already carried out, so that a repeated one is refused.';
CREATE INDEX idx_idempotency_keys_created ON idempotency_keys(created_at);

INSERT INTO schema_versions (version, description)
VALUES ('1.6.0', 'Protection against repeated requests.');
