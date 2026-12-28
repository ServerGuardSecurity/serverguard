-- ============================================================================
-- Relay v1 is gone (stage 6 of docs/02-architecture/agent-relay.md): its keys
-- and settings serve nothing any more, and keys that serve nothing are not kept.
--
-- * relay_mesh_key: the key every agent of v1 shared;
-- * server_agents.metadata.relay_key: the key of each server in v1;
-- * relay_enabled / relay_port of the connection map (port 47600).
--
-- Agents that still run the module of v1 are told to switch it off by the
-- heartbeat answer (relay: {enabled: false}); Agent Relay v2 does all its work.
-- The same statements are at the end of installer/modules/postgresql/schema.sql.
-- ============================================================================

DELETE FROM system_settings WHERE organization_id IS NULL AND setting_key = 'relay_mesh_key';
UPDATE server_agents SET metadata = metadata - 'relay_key' WHERE metadata ? 'relay_key';
UPDATE system_settings SET setting_value = setting_value - 'relay_enabled' - 'relay_port'
WHERE organization_id IS NULL AND setting_key = 'connection_map';

INSERT INTO schema_versions (version, description)
VALUES ('1.12.0', 'Relay v1 removed: its shared mesh key, server keys and port settings.');
