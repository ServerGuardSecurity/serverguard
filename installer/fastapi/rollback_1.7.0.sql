-- ============================================================================
-- ServerGuard Central 1.7.0 or newer -> 1.6.0. Apply with: migrate.py --rollback
-- The mail settings of 1.8.0 are removed and are not saved to the file.
-- The retention of 1.9.0 ends; records it already removed do not come back.
-- It first saves the operations to a file, because their tables are removed.
--
-- Archived objects stay archived (deleted_at is kept), audit_logs keeps all
-- records. Registered security keys are lost: they belong to the name (rp_id)
-- that this version gave to Central. The API becomes owner of the tables again, as it was in 1.6.0, so
-- the protection by PostgreSQL ends here. The roles serverguard_owner and
-- serverguard_audit stay: another database may use them.
-- ============================================================================

DROP TRIGGER audit_logs_final ON audit_logs;
DROP TRIGGER audit_logs_no_truncate ON audit_logs;
DROP TRIGGER network_zones_parent ON network_zones;
DROP TRIGGER server_groups_parent ON server_groups;
DROP TRIGGER servers_parent ON servers;
DROP TRIGGER enrollment_tokens_server ON server_agent_enrollment_tokens;
DROP TRIGGER server_agents_server ON server_agents;
DROP TRIGGER user_roles_full_power ON user_roles;
DROP TRIGGER admin_access_grants_full_power ON admin_access_grants;

ALTER TABLE data_centers DROP COLUMN archived_by_operation, DROP COLUMN purge_after;
ALTER TABLE network_zones DROP COLUMN archived_by_operation, DROP COLUMN purge_after;
ALTER TABLE server_groups DROP COLUMN archived_by_operation, DROP COLUMN purge_after;
ALTER TABLE servers DROP COLUMN archived_by_operation, DROP COLUMN purge_after;
ALTER TABLE users DROP COLUMN super_admin_since, DROP COLUMN super_admin_confirmed;
ALTER TABLE sessions DROP COLUMN confirmed_at;

DO $$
DECLARE
    item RECORD;
BEGIN
    FOR item IN SELECT p.oid::regprocedure AS signature FROM pg_proc p
                WHERE p.pronamespace = 'public'::regnamespace AND p.proname LIKE 'sg\_%' LOOP
        -- CASCADE: the triggers of operation_history and security_assertions, which are dropped next.
        EXECUTE format('DROP FUNCTION %s CASCADE', item.signature);
    END LOOP;
END $$;

DROP TABLE operation_history, operation_approvals, protected_operations, security_challenges, security_assertions,
    security_keys, security_key_models, retention_policies,
    protected_settings, operation_policies;

DO $$
DECLARE
    item RECORD;
BEGIN
    EXECUTE format('ALTER DATABASE %I OWNER TO serverguard_app', current_database());
    ALTER SCHEMA public OWNER TO serverguard_app;
    FOR item IN SELECT c.relname FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p') LOOP
        EXECUTE format('ALTER TABLE public.%I OWNER TO serverguard_app', item.relname);
        EXECUTE format('GRANT ALL ON public.%I TO serverguard_app', item.relname);
        EXECUTE format('REVOKE ALL ON public.%I FROM serverguard_owner, serverguard_audit', item.relname);
    END LOOP;
END $$;
GRANT USAGE, CREATE ON SCHEMA public TO serverguard_app;
REVOKE ALL ON SCHEMA public FROM serverguard_owner, serverguard_audit;

DROP TABLE IF EXISTS organization_mail_settings;

DROP TABLE IF EXISTS purged_event_ids;
ALTER TABLE security_events DROP COLUMN IF EXISTS received_at;
DROP INDEX IF EXISTS idx_telemetry_history_received, idx_agent_heartbeats_received, telemetry_history_once;

DELETE FROM schema_versions WHERE version IN ('1.7.0', '1.8.0', '1.9.0');
