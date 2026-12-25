-- ============================================================================
-- ServerGuard Central 1.8.0 -> 1.9.0: how long events are kept.
--
-- Temporary records (telemetry history, heartbeats, routine events) are kept
-- for at most 7 days. Important events stay in the central journal under their
-- own policy, without limit unless a PostgreSQL superuser sets one.
-- The same statements are at the end of installer/modules/postgresql/schema.sql.
-- ============================================================================

ALTER TABLE retention_policies
    DROP CONSTRAINT retention_policies_data_class_check,
    DROP CONSTRAINT retention_policies_keep_days_check;
INSERT INTO retention_policies (data_class) VALUES ('routine_events'), ('important_events');
UPDATE retention_policies SET keep_days = 7 WHERE data_class IN ('telemetry', 'heartbeats', 'routine_events');
ALTER TABLE retention_policies
    ADD CONSTRAINT retention_policies_data_class_check
        CHECK (data_class IN ('telemetry', 'heartbeats', 'routine_events', 'important_events', 'audit')),
    ADD CONSTRAINT retention_policies_keep_days_check CHECK (CASE
        WHEN data_class IN ('telemetry', 'heartbeats', 'routine_events')
            THEN keep_days IS NOT NULL AND keep_days BETWEEN 1 AND 7
        ELSE keep_days IS NULL OR keep_days >= 30 END);
COMMENT ON COLUMN retention_policies.keep_days IS
    'Temporary records: 1 to 7 days. Important events and audit: NULL is without limit. Nothing removes audit records.';

-- Age is counted from the arrival at Central: the clock of an agent is not trusted.
ALTER TABLE security_events ADD COLUMN received_at TIMESTAMPTZ NOT NULL DEFAULT NOW();
UPDATE security_events SET received_at = LEAST(occurred_at, NOW());
COMMENT ON COLUMN security_events.received_at IS 'Date and time when Central stored the event.';
CREATE INDEX idx_security_events_received ON security_events(received_at);
CREATE INDEX idx_telemetry_history_received ON server_telemetry_history(received_at);
CREATE INDEX idx_agent_heartbeats_received ON server_agent_heartbeats(received_at);

-- The same snapshot of a server is stored once.
DELETE FROM server_telemetry_history a USING server_telemetry_history b
    WHERE a.server_id = b.server_id AND a.collected_at = b.collected_at AND a.id > b.id;
CREATE UNIQUE INDEX telemetry_history_once ON server_telemetry_history(server_id, collected_at);

-- An agent that sends a removed event again must not bring it back.
CREATE TABLE purged_event_ids (
    public_id UUID PRIMARY KEY,
    purged_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
COMMENT ON TABLE purged_event_ids IS 'Identifiers only of removed routine events of agents, kept for 90 days against duplicates.';
CREATE INDEX idx_purged_event_ids_time ON purged_event_ids(purged_at);

-- Only what is listed here is temporary. Everything else, an unknown type and
-- every event of severity medium or higher included, is important.
CREATE FUNCTION sg_event_is_routine(p_type TEXT, p_severity TEXT) RETURNS BOOLEAN
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog AS $$
    SELECT p_severity IN ('info', 'low') AND p_type IN (
        'login_success', 'login_failed', 'ssh_login_success', 'ssh_login_failed',
        'port_opened', 'port_closed', 'disk_ok', 'memory_ok', 'agent_module_ok')
$$;

CREATE OR REPLACE FUNCTION sg_apply_retention() RETURNS BIGINT
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public, pg_temp AS $$
DECLARE
    days INTEGER;
    removed BIGINT;
    total BIGINT := 0;
    -- It runs once an hour: without this a record could outlive its limit by one.
    early CONSTANT INTERVAL := INTERVAL '1 hour';
BEGIN
    SELECT keep_days INTO STRICT days FROM retention_policies WHERE data_class = 'telemetry';
    DELETE FROM server_telemetry_history WHERE id IN (SELECT id FROM server_telemetry_history
        WHERE received_at < NOW() - make_interval(days => days) + early LIMIT 10000);
    GET DIAGNOSTICS removed = ROW_COUNT;
    total := total + removed;

    SELECT keep_days INTO STRICT days FROM retention_policies WHERE data_class = 'heartbeats';
    DELETE FROM server_agent_heartbeats WHERE id IN (SELECT id FROM server_agent_heartbeats
        WHERE received_at < NOW() - make_interval(days => days) + early LIMIT 10000);
    GET DIAGNOSTICS removed = ROW_COUNT;
    total := total + removed;

    SELECT keep_days INTO STRICT days FROM retention_policies WHERE data_class = 'routine_events';
    WITH gone AS (
        DELETE FROM security_events WHERE id IN (SELECT id FROM security_events
            WHERE received_at < NOW() - make_interval(days => days) + early
              AND sg_event_is_routine(event_type, severity) LIMIT 10000)
        RETURNING public_id, source
    ), remembered AS (
        INSERT INTO purged_event_ids (public_id)
        SELECT public_id FROM gone WHERE source = 'agent' ON CONFLICT DO NOTHING
    )
    SELECT COUNT(*) INTO removed FROM gone;
    total := total + removed;

    -- Important events have their own limit; NULL, the default, removes nothing.
    SELECT keep_days INTO days FROM retention_policies WHERE data_class = 'important_events';
    IF days IS NOT NULL THEN
        DELETE FROM security_events WHERE id IN (SELECT id FROM security_events
            WHERE received_at < NOW() - make_interval(days => days)
              AND NOT sg_event_is_routine(event_type, severity) LIMIT 10000);
        GET DIAGNOSTICS removed = ROW_COUNT;
        total := total + removed;
    END IF;

    DELETE FROM purged_event_ids WHERE purged_at < NOW() - INTERVAL '90 days';
    -- What was signed is kept in security_assertions.
    DELETE FROM security_challenges WHERE created_at < NOW() - INTERVAL '7 days';
    RETURN total;
END $$;

ALTER TABLE purged_event_ids OWNER TO serverguard_owner;
REVOKE ALL ON purged_event_ids FROM PUBLIC, serverguard_app;
GRANT SELECT ON purged_event_ids TO serverguard_app;
ALTER FUNCTION sg_event_is_routine(TEXT, TEXT) OWNER TO serverguard_owner;
REVOKE ALL ON FUNCTION sg_event_is_routine(TEXT, TEXT) FROM PUBLIC;

INSERT INTO schema_versions (version, description)
VALUES ('1.9.0', 'Retention of temporary records and of important events.');
