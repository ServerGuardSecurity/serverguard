#!/bin/sh
# Keeps the demo agents of microsoft_demo.py online: they have no real agent,
# so nobody else sends their heartbeat. Only agents marked metadata.demo =
# "online" are touched; real agents and the demo "offline" ones stay as they are.
#
# Installed on the Central server as /usr/local/sbin/sg-demo-heartbeat with
# sg-demo-heartbeat.timer (every 20 s). To stop the demo heartbeats:
#   systemctl disable --now sg-demo-heartbeat.timer
set -eu
exec runuser -u postgres -- psql -q -X -d serverguard_central -v ON_ERROR_STOP=1 <<'SQL'
BEGIN;
UPDATE server_agents SET last_heartbeat_at = NOW(), last_telemetry_at = NOW()
 WHERE metadata->>'demo' = 'online';
UPDATE server_telemetry_latest t SET collected_at = NOW(), received_at = NOW()
  FROM server_agents a WHERE a.id = t.agent_id AND a.metadata->>'demo' = 'online';
UPDATE servers s SET last_seen_at = NOW()
  FROM server_agents a WHERE a.server_id = s.id AND a.metadata->>'demo' = 'online';
UPDATE agent_relay_nodes n SET last_relay_seen_at = NOW()
  FROM server_agents a WHERE a.id = n.agent_id AND a.metadata->>'demo' = 'online';
UPDATE agent_relay_links l SET last_ok_at = NOW(), last_checked_at = NOW()
  FROM server_agents a WHERE a.id = l.from_agent AND a.metadata->>'demo' = 'online';
COMMIT;
SQL
