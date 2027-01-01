#!/usr/bin/env python3
"""Demo data for a laboratory Central: the company looks like Microsoft.

Prints one SQL script (one transaction) for the database serverguard_central.
Run it as the PostgreSQL superuser on the Central server:

    python3 microsoft_demo.py > demo.sql
    sudo -u postgres psql -d serverguard_central -v ON_ERROR_STOP=1 -f demo.sql

Everything is invented: people, addresses (private ranges and TEST-NET),
e-mail addresses in the reserved domain .test, events. Demo accounts cannot
sign in (their password hash is not a hash). Demo agents are marked with
metadata.demo, so the heartbeat timer (demo-heartbeat.sh) can keep them online.

Incidents, maintenance tasks, role assignments and the audit log are history
in ServerGuard and cannot be deleted: take a backup before running this.
"""

import json
import random
import uuid

random.seed(20261228)
ORG = 1
SUPER = 1  # the first Super Administrator of this Central

out: list[str] = []


def q(value) -> str:
    """SQL literal."""
    if value is None:
        return "NULL"
    if isinstance(value, bool):
        return "TRUE" if value else "FALSE"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, (dict, list)):
        value = json.dumps(value, ensure_ascii=False)
        return "'" + value.replace("'", "''") + "'::jsonb"
    return "'" + str(value).replace("'", "''") + "'"


def ago(minutes: float) -> str:
    return f"NOW() - INTERVAL '{int(minutes)} minutes'"


def emit(sql: str) -> None:
    out.append(sql.rstrip() + "\n")


# ---------------------------------------------------------------------------
# Company, data centers, networks
# ---------------------------------------------------------------------------

DATA_CENTERS = [
    # code, name, location, country, timezone, description
    ("ms-red", "Redmond Campus", "Redmond, WA", "US", "America/Los_Angeles", "Главный кампус и штаб-квартира"),
    ("ms-dub", "Dublin Data Center", "Dublin", "IE", "Europe/Dublin", "Европейский центр обработки данных"),
    ("ms-ams", "Amsterdam Data Center", "Amsterdam", "NL", "Europe/Amsterdam", "Бизнес-приложения для EMEA"),
    ("ms-sin", "Singapore Data Center", "Singapore", "SG", "Asia/Singapore", "Региональный узел APAC"),
]

ZONES = [
    # dc, code, name, type, scope, security, cidr, vlan, description
    ("ms-red", "red-corp", "Corporate IT", "IT", "LOCAL", "standard", "10.10.0.0/16", 110, "Внутренние сервисы сотрудников"),
    ("ms-red", "red-dmz", "Redmond DMZ", "DMZ", "HYBRID", "high", "10.11.0.0/24", 111, "Публичные веб-сервисы и VPN"),
    ("ms-red", "red-mgmt", "Management", "MANAGEMENT", "LOCAL", "critical", "10.12.0.0/24", 112, "Мониторинг и bastion-хосты"),
    ("ms-red", "red-ot", "Building Automation", "OT", "LOCAL", "critical", "10.13.0.0/24", 113,
     "Системы управления зданием: BMS, климат, доступ"),
    ("ms-dub", "dub-edge", "Azure Edge", "IT", "CLOUD", "high", "10.20.0.0/16", 120, "Сборка и медиасервисы"),
    ("ms-dub", "dub-ot", "Power & Cooling", "OT", "LOCAL", "critical", "10.23.0.0/24", 123, "ИБП и охлаждение машинного зала"),
    ("ms-ams", "ams-corp", "Corporate IT", "IT", "LOCAL", "standard", "10.30.0.0/16", 130, "Dynamics и базы данных"),
    ("ms-ams", "ams-dmz", "Amsterdam DMZ", "DMZ", "HYBRID", "high", "10.31.0.0/24", 131, "Граничные узлы CDN"),
    ("ms-sin", "sin-corp", "Corporate IT", "IT", "LOCAL", "standard", "10.40.0.0/16", 140, "Офисные приложения APAC"),
    ("ms-sin", "sin-fin", "Isolated Finance", "IT", "LOCAL", "critical", "10.42.0.0/24", 142,
     "Финансовый сегмент без выхода в интернет, события идут через соседей"),
]

# zone, group, name, ip, public ip, OS version, type, criticality, state, description
SERVERS = [
    ("red-corp", "Domain Controllers", "red-dc01", "10.10.1.10", None, "22.04", "physical", "critical", "online", "Active Directory, основной"),
    ("red-corp", "Domain Controllers", "red-dc02", "10.10.1.11", None, "22.04", "physical", "critical", "online", "Active Directory, резервный"),
    ("red-corp", "Exchange", "red-exch01", "10.10.2.20", None, "24.04", "application", "high", "online", "Почтовый шлюз"),
    ("red-corp", "Exchange", "red-exch02", "10.10.2.21", None, "24.04", "application", "high", "online", "Почтовый шлюз, резерв"),
    ("red-corp", "SQL Clusters", "red-sql01", "10.10.3.30", None, "22.04", "database", "critical", "online", "Кластер SQL, узел 1"),
    ("red-corp", "SQL Clusters", "red-sql02", "10.10.3.31", None, "22.04", "database", "critical", "offline", "Кластер SQL, узел 2 — на обслуживании"),
    ("red-corp", "File Services", "red-fs01", "10.10.4.40", None, "24.04", "general", "normal", "online", "Файловые ресурсы отделов"),
    ("red-dmz", "Web Front", "red-web01", "10.11.0.10", "203.0.113.10", "24.04", "web", "high", "online", "Портал сотрудников"),
    ("red-dmz", "Web Front", "red-web02", "10.11.0.11", "203.0.113.11", "24.04", "web", "high", "online", "Портал сотрудников, второй узел"),
    ("red-dmz", "Remote Access", "red-vpn01", "10.11.0.20", "203.0.113.20", "24.04", "general", "high", "online", "VPN-шлюз"),
    ("red-mgmt", "Monitoring", "red-mon01", "10.12.0.10", None, "24.04", "virtual", "high", "online", "Мониторинг и сбор логов"),
    ("red-mgmt", "Monitoring", "red-bastion01", "10.12.0.20", None, "24.04", "virtual", "critical", "online", "Bastion для администраторов"),
    ("red-ot", "BMS Controllers", "red-bms01", "10.13.0.10", None, "22.04", "industrial", "critical", "online", "Сервер BMS здания 92"),
    ("red-ot", "BMS Controllers", "red-hvac01", "10.13.0.11", None, "22.04", "iot", "high", "online", "Шлюз климатических контроллеров"),
    ("red-ot", "BMS Controllers", "red-access01", "10.13.0.12", None, "22.04", "iot", "high", "noagent", "Контроллер СКУД, агент не установлен"),
    ("dub-edge", "Build Agents", "dub-build01", "10.20.1.10", None, "24.04", "virtual", "normal", "online", "Агент сборки CI"),
    ("dub-edge", "Build Agents", "dub-build02", "10.20.1.11", None, "24.04", "virtual", "normal", "online", "Агент сборки CI"),
    ("dub-edge", "Teams Media", "dub-media01", "10.20.2.10", None, "24.04", "application", "high", "online", "Медиасервер видеоконференций"),
    ("dub-ot", "Power", "dub-ups01", "10.23.0.10", None, "22.04", "industrial", "critical", "online", "Мониторинг ИБП"),
    ("dub-ot", "Power", "dub-cool01", "10.23.0.11", None, "22.04", "industrial", "critical", "offline", "Контроллер чиллеров"),
    ("ams-corp", "Dynamics", "ams-crm01", "10.30.1.10", None, "24.04", "application", "high", "online", "Dynamics CRM"),
    ("ams-corp", "Dynamics", "ams-crm-db01", "10.30.1.20", None, "22.04", "database", "critical", "online", "База Dynamics"),
    ("ams-dmz", "CDN Edge", "ams-cdn01", "10.31.0.10", "198.51.100.10", "24.04", "web", "normal", "online", "Граничный кэш"),
    ("ams-dmz", "CDN Edge", "ams-cdn02", "10.31.0.11", "198.51.100.11", "24.04", "web", "normal", "noagent", "Новый узел, ждёт установки агента"),
    ("sin-corp", "Office Apps", "sin-app01", "10.40.1.10", None, "24.04", "application", "normal", "online", "Офисные приложения"),
    ("sin-corp", "Office Apps", "sin-db01", "10.40.1.20", None, "22.04", "database", "high", "online", "База офисных приложений"),
    ("sin-fin", "Finance", "sin-fin01", "10.42.0.10", None, "22.04", "application", "critical", "online", "Расчёты и казначейство"),
    ("sin-fin", "Finance", "sin-fin-db01", "10.42.0.20", None, "22.04", "database", "critical", "online", "База финансового сегмента"),
]

emit("BEGIN;")
emit("SET LOCAL TIME ZONE 'UTC';")
emit("""CREATE TEMP TABLE demo_ids (kind text, code text, id bigint, PRIMARY KEY (kind, code)) ON COMMIT DROP;""")

emit(f"""UPDATE organizations SET name='Microsoft Corporation', slug='microsoft', legal_name='Microsoft Corporation',
  description='Демонстрационные данные лаборатории: компания, похожая на Microsoft. Люди и события вымышлены.',
  email='it-security@microsoft.test', country_code='US', timezone='America/Los_Angeles', updated_at=NOW()
  WHERE id={ORG};""")

for code, name, location, country, tz, description in DATA_CENTERS:
    emit(f"""WITH r AS (INSERT INTO data_centers (organization_id, name, code, description, location, country_code, timezone, status)
  VALUES ({ORG}, {q(name)}, {q(code)}, {q(description)}, {q(location)}, {q(country)}, {q(tz)}, 'active') RETURNING id)
  INSERT INTO demo_ids SELECT 'dc', {q(code)}, id FROM r;""")

for dc, code, name, ztype, scope, security, cidr, vlan, description in ZONES:
    gateway = cidr.split("/")[0].rsplit(".", 1)[0] + ".1"
    emit(f"""WITH r AS (INSERT INTO network_zones (organization_id, data_center_id, name, code, zone_type, network_scope,
  description, security_level, status)
  VALUES ({ORG}, (SELECT id FROM demo_ids WHERE kind='dc' AND code={q(dc)}), {q(name)}, {q(code)}, {q(ztype)}, {q(scope)},
  {q(description)}, {q(security)}, 'active') RETURNING id)
  INSERT INTO demo_ids SELECT 'zone', {q(code)}, id FROM r;""")
    emit(f"""INSERT INTO network_subnets (organization_id, network_zone_id, name, cidr, gateway_address, vlan_id, address_family, is_primary, description)
  VALUES ({ORG}, (SELECT id FROM demo_ids WHERE kind='zone' AND code={q(code)}), {q(name + ' subnet')}, {q(cidr)}, {q(gateway)},
  {vlan}, 4, TRUE, 'Основная подсеть');""")

zone_dc = {z[1]: z[0] for z in ZONES}
groups = []
for zone, group, *_ in SERVERS:
    if (zone, group) not in groups:
        groups.append((zone, group))
for zone, group in groups:
    gcode = zone + ":" + group
    emit(f"""WITH r AS (INSERT INTO server_groups (organization_id, data_center_id, network_zone_id, name, code, description, status)
  VALUES ({ORG}, (SELECT id FROM demo_ids WHERE kind='dc' AND code={q(zone_dc[zone])}),
  (SELECT id FROM demo_ids WHERE kind='zone' AND code={q(zone)}), {q(group)},
  {q(group.lower().replace(' ', '-'))}, NULL, 'active') RETURNING id)
  INSERT INTO demo_ids SELECT 'group', {q(gcode)}, id FROM r;""")

MODULES = [
    ("agent_relay", "Резервная доставка событий через соседей (relay v2)"),
    ("connections", "Проверка связи с подконтрольными серверами"),
    ("security", "Безопасность"),
    ("security.ports", "Открытые порты"),
    ("security.ssh_keys", "Изменения SSH-ключей"),
    ("security.ssh_logins", "Входы по SSH"),
    ("security.ssh_logins.failed", "Неудачные входы"),
    ("security.ssh_logins.successful", "Удачные входы"),
    ("security.users", "Изменения пользователей Linux"),
    ("telemetry", "Память, диск и система"),
]

PORTS_BY_TYPE = {
    "web": [(443, "nginx", "https", "all"), (80, "nginx", "http", "all")],
    "database": [(5432, "postgres", "database", "network")],
    "application": [(8443, "java", "application", "network")],
    "general": [],
    "physical": [(389, "slapd", "directory", "network"), (88, "krb5kdc", "kerberos", "network")],
    "virtual": [(9090, "prometheus", "monitoring", "network")],
    "industrial": [(502, "modbus-gw", "industrial", "network")],
    "iot": [(1883, "mosquitto", "mqtt", "network")],
}


def telemetry(name: str, ip: str, kind: str, version: str) -> dict:
    total_mem = random.choice([8, 16, 32, 64]) * 1024**3
    used_mem = int(total_mem * random.uniform(0.25, 0.85))
    total_disk = random.choice([100, 250, 500, 1000]) * 1024**3
    used_disk = int(total_disk * random.uniform(0.2, 0.9))
    ports = [{
        "pid": 900, "path": "/usr/sbin/sshd", "port": 22, "unit": "ssh.service", "user": "root", "risks": [],
        "since": None, "clients": random.randint(0, 2), "program": "sshd", "purpose": "remote_access",
        "service": "OpenSSH", "exposure": "network", "protocol": "tcp", "addresses": ["0.0.0.0"], "processes": 1,
        "temporary": False, "connections": random.randint(0, 3), "purpose_source": "program",
    }]
    for port, program, purpose, exposure in PORTS_BY_TYPE.get(kind, []):
        ports.append({
            "pid": random.randint(1000, 30000), "path": f"/usr/sbin/{program}", "port": port,
            "unit": f"{program}.service", "user": program, "risks": [], "since": None,
            "clients": random.randint(1, 40), "program": program, "purpose": purpose, "service": program,
            "exposure": exposure, "protocol": "tcp", "addresses": ["0.0.0.0"], "processes": random.randint(1, 8),
            "temporary": False, "connections": random.randint(1, 120), "purpose_source": "program",
        })
    established = sum(p["connections"] for p in ports)
    return {
        "memory": {"used_bytes": used_mem, "total_bytes": total_mem, "available_bytes": total_mem - used_mem},
        "storage": {"path": "/", "free_bytes": total_disk - used_disk, "used_bytes": used_disk, "total_bytes": total_disk},
        "network": {"ports": {"count": len(ports), "ports": ports, "totals": {
            "tcp": len(ports), "udp": 0, "incoming": established, "outgoing": random.randint(0, 30), "half_open": 0,
            "time_wait": random.randint(0, 10), "close_wait": 0, "established": established}, "interval": 15}},
        "operating_system": {"name": "Ubuntu", "kernel": "6.8.0-51-generic", "version": version,
                             "pretty_name": f"Ubuntu {version}.{random.randint(1, 5)} LTS"},
        "system_info": {"cpu_count": random.choice([4, 8, 16, 32]), "architecture": "x86_64", "hostname": name},
    }


for zone, group, name, ip, public_ip, version, kind, criticality, state, description in SERVERS:
    dc = zone_dc[zone]
    status = {"online": "online", "offline": "offline", "noagent": "pending"}[state]
    emit(f"""WITH r AS (INSERT INTO servers (organization_id, data_center_id, network_zone_id, server_group_id, name, hostname,
  description, operating_system, operating_system_version, server_type, management_ip, public_ip, management_port,
  management_username, status, criticality, metadata, last_seen_at)
  VALUES ({ORG}, (SELECT id FROM demo_ids WHERE kind='dc' AND code={q(dc)}), (SELECT id FROM demo_ids WHERE kind='zone' AND code={q(zone)}),
  (SELECT id FROM demo_ids WHERE kind='group' AND code={q(zone + ':' + group)}), {q(name)}, {q(name + '.corp.microsoft.test')},
  {q(description)}, 'Ubuntu', {q(version)}, {q(kind)}, {q(ip)}, {q(public_ip)}, 22, 'sgadmin', {q(status)}, {q(criticality)},
  {q({"demo": True, "health": {"disk": "ok", "modules": []}})},
  {ago(1) if state == 'online' else (ago(190) if state == 'offline' else 'NULL')}) RETURNING id)
  INSERT INTO demo_ids SELECT 'server', {q(name)}, id FROM r;""")
    if state == "noagent":
        continue
    heartbeat = ago(0) if state == "online" else ago(190)
    modules = [{"name": m, "error": None, "title": t, "enabled": True} for m, t in MODULES]
    agent_meta = {"demo": state, "state": {"modules": modules, "interval_seconds": 30, "configuration_version": 1,
                                           "security_scan_interval": 60}, "changes": {}}
    emit(f"""WITH r AS (INSERT INTO server_agents (server_id, agent_version, agent_status, installation_path, configuration_version,
  registered_at, last_heartbeat_at, last_telemetry_at, metadata)
  VALUES ((SELECT id FROM demo_ids WHERE kind='server' AND code={q(name)}), '1.8.0', {q('active' if state == 'online' else 'offline')},
  '/opt/serverguard-agent', 1, NOW() - INTERVAL '{random.randint(20, 120)} days', {heartbeat}, {heartbeat}, {q(agent_meta)}) RETURNING id)
  INSERT INTO demo_ids SELECT 'agent', {q(name)}, id FROM r;""")
    t = telemetry(name, ip, kind, version)
    emit(f"""INSERT INTO server_telemetry_latest (server_id, agent_id, collected_at, received_at, cpu, memory, storage, network,
  services, security, operating_system, system_info, raw_payload)
  VALUES ((SELECT id FROM demo_ids WHERE kind='server' AND code={q(name)}), (SELECT id FROM demo_ids WHERE kind='agent' AND code={q(name)}),
  {heartbeat}, {heartbeat}, '{{}}'::jsonb, {q(t['memory'])}, {q(t['storage'])}, {q(t['network'])}, '{{}}'::jsonb, '{{}}'::jsonb,
  {q(t['operating_system'])}, {q(t['system_info'])}, '{{}}'::jsonb);""")

# ---------------------------------------------------------------------------
# Agent Relay v2: the isolated finance segment and the OT network
# ---------------------------------------------------------------------------

RELAY_NODES = [
    # server, accept transit, forward transit, direct allowed, relay only, distance, status
    ("sin-fin-db01", False, False, False, True, 2, "isolated"),
    ("sin-fin01", True, True, False, True, 1, "isolated"),
    ("sin-app01", True, True, True, False, 0, "ok"),
    ("sin-db01", True, True, True, False, 0, "ok"),
    ("red-bms01", False, False, False, True, 1, "isolated"),
    ("red-hvac01", False, False, False, True, 1, "isolated"),
    ("red-mon01", True, True, True, False, 0, "ok"),
]
for server, accept, forward, direct, only, distance, status in RELAY_NODES:
    emit(f"""INSERT INTO agent_relay_nodes (agent_id, enabled, accept_transit, forward_transit, direct_allowed, relay_only, port,
  listen_addresses, allowed_networks, max_hops, distance, last_relay_seen_at, status, config_version, state, updated_at)
  VALUES ((SELECT id FROM demo_ids WHERE kind='agent' AND code={q(server)}), TRUE, {q(accept)}, {q(forward)}, {q(direct)}, {q(only)},
  51821, ARRAY[]::inet[], ARRAY[]::cidr[], 4, {distance}, {ago(0)}, {q(status)}, 1, '{{}}'::jsonb, NOW())
  ON CONFLICT (agent_id) DO NOTHING;""")

RELAY_LINKS = [
    # from (gives events), to (carries them), priority
    ("sin-fin-db01", "sin-fin01", 10),
    ("sin-fin01", "sin-app01", 10),
    ("sin-fin01", "sin-db01", 50),
    ("red-bms01", "red-mon01", 10),
    ("red-hvac01", "red-mon01", 10),
]
for frm, to, priority in RELAY_LINKS:
    emit(f"""INSERT INTO agent_relay_links (from_agent, to_agent, priority, enabled, origin, approved, state, last_ok_at, last_checked_at)
  VALUES ((SELECT id FROM demo_ids WHERE kind='agent' AND code={q(frm)}), (SELECT id FROM demo_ids WHERE kind='agent' AND code={q(to)}),
  {priority}, TRUE, 'admin', TRUE, 'ok', {ago(1)}, {ago(1)}) ON CONFLICT DO NOTHING;""")

# ---------------------------------------------------------------------------
# Administrators, roles and access
# ---------------------------------------------------------------------------

ADMINS = [
    # username, first, last, phone, role, grants [(scope, code)], expires days, note
    ("alex.chen", "Alex", "Chen", "+1 425 555 0101", "security_admin", [("global", None)], None, "Руководитель SOC"),
    ("hana.kim", "Hana", "Kim", "+65 5550 0102", "security_admin", [("data_center", "ms-sin")], None, "Аналитик SOC, APAC"),
    ("maria.garcia", "Maria", "Garcia", "+1 425 555 0103", "infrastructure_admin",
     [("data_center", "ms-red"), ("data_center", "ms-ams")], None, "Инфраструктура США и EMEA"),
    ("james.okafor", "James", "Okafor", "+353 1 555 0104", "infrastructure_admin",
     [("data_center", "ms-dub"), ("data_center", "ms-sin")], None, "Инфраструктура Дублин и APAC"),
    ("sofia.nakamura", "Sofia", "Nakamura", "+1 425 555 0105", "ot_admin", [("global", None)], None, "Инженер АСУТП зданий и ЦОД"),
    ("daniel.mueller", "Daniel", "Müller", "+353 1 555 0106", "operator", [("data_center", "ms-dub")], None, "Дежурный NOC Дублин"),
    ("priya.sharma", "Priya", "Sharma", "+1 425 555 0107", "operator", [("global", None)], None, "Дежурный NOC, круглосуточно"),
    ("lucas.rossi", "Lucas", "Rossi", "+31 20 555 0108", "viewer", [("data_center", "ms-ams")], None, "Руководитель отдела Dynamics"),
    ("emma.kowalski", "Emma", "Kowalski", "+1 425 555 0109", "auditor", [("global", None)], None, "Внутренний аудит"),
    ("noah.fischer", "Noah", "Fischer", "+1 425 555 0110", "maintenance_support",
     [("server", "red-sql02"), ("server", "red-exch01")], 14, "Подрядчик: обслуживание SQL и Exchange"),
    ("olga.petrova", "Olga", "Petrova", "+31 20 555 0111", "viewer", [("data_center", "ms-ams")], None, "Перешла в отдел аналитики"),
    ("rafael.silva", "Rafael", "Silva", "+65 5550 0112", "operator", [("data_center", "ms-sin")], None, "Бывший дежурный APAC"),
]

for i, (username, first, last, phone, role, grants, days, note) in enumerate(ADMINS):
    email = f"{username}@microsoft.test"
    created = 400 - i * 25
    blocked = username == "rafael.silva"
    emit(f"""WITH r AS (INSERT INTO users (username, email, display_name, first_name, last_name, phone, password_hash, status,
  is_active, is_email_verified, is_super_admin, must_change_password, password_changed_at, last_login_at, last_login_ip,
  created_at, updated_at, blocked_at, blocked_by, block_reason)
  VALUES ({q(username)}, {q(email)}, {q(first + ' ' + last)}, {q(first)}, {q(last)}, {q(phone)},
  '!demo-account-cannot-sign-in', 'active', TRUE, TRUE, FALSE, FALSE, NOW() - INTERVAL '{created} days',
  {'NULL' if blocked else ago(random.randint(30, 60 * 24 * 3))}, {q('10.12.0.' + str(50 + i))},
  NOW() - INTERVAL '{created} days', NOW(), {ago(60 * 24 * 8) if blocked else 'NULL'}, {SUPER if blocked else 'NULL'},
  {q('Уволен 20.12.2026, учётная запись заблокирована до проверки' if blocked else None)}) RETURNING id)
  INSERT INTO demo_ids SELECT 'user', {q(username)}, id FROM r;""")
    emit(f"""INSERT INTO user_emails (user_id, email, is_primary, is_verified, verified_at)
  VALUES ((SELECT id FROM demo_ids WHERE kind='user' AND code={q(username)}), {q(email)}, TRUE, TRUE, NOW() - INTERVAL '{created} days');""")
    emit(f"""INSERT INTO organization_members (organization_id, user_id, membership_status, is_owner, invited_by, joined_at)
  VALUES ({ORG}, (SELECT id FROM demo_ids WHERE kind='user' AND code={q(username)}), 'active', FALSE, {SUPER}, NOW() - INTERVAL '{created} days')
  ON CONFLICT DO NOTHING;""")
    if username == "olga.petrova":
        # history: she was an infrastructure administrator, the role was taken back
        emit(f"""INSERT INTO user_roles (user_id, role_id, organization_id, assigned_by, assigned_at, reason, revoked_at, revoked_by, revoke_reason)
  VALUES ((SELECT id FROM demo_ids WHERE kind='user' AND code='olga.petrova'),
  (SELECT id FROM roles WHERE code='infrastructure_admin' AND organization_id IS NULL), {ORG}, {SUPER},
  NOW() - INTERVAL '{created} days', 'Администратор инфраструктуры Амстердама', NOW() - INTERVAL '30 days', {SUPER},
  'Перевод в отдел аналитики: права на изменение больше не нужны');""")
    starts = f"NOW() - INTERVAL '{created - 1} days'" if not days else "NOW() - INTERVAL '2 days'"
    expires = f"NOW() + INTERVAL '{days - 2} days'" if days else "NULL"
    emit(f"""INSERT INTO user_roles (user_id, role_id, organization_id, assigned_by, assigned_at, starts_at, expires_at, reason, comment)
  VALUES ((SELECT id FROM demo_ids WHERE kind='user' AND code={q(username)}),
  (SELECT id FROM roles WHERE code={q(role)} AND organization_id IS NULL), {ORG}, {SUPER}, {starts}, {starts}, {expires},
  {q(note)}, {q('Демо-данные' )});""")
    for scope, code in grants:
        target = "NULL"
        if scope == "data_center":
            target = f"(SELECT id FROM demo_ids WHERE kind='dc' AND code={q(code)})"
        elif scope == "server":
            target = f"(SELECT id FROM demo_ids WHERE kind='server' AND code={q(code)})"
        emit(f"""INSERT INTO admin_access_grants (user_id, scope_type, target_id, created_by, created_at)
  VALUES ((SELECT id FROM demo_ids WHERE kind='user' AND code={q(username)}), {q(scope)}, {target}, {SUPER}, {starts});""")

# ---------------------------------------------------------------------------
# Security events of the last week
# ---------------------------------------------------------------------------

online = [s for s in SERVERS if s[8] != "noagent"]
ATTACKERS = ["185.220.101.34", "45.155.205.99", "193.32.162.71", "92.118.39.14"]
INSIDE = ["10.12.0.20", "10.12.0.51", "10.12.0.53", "10.10.1.10"]
LINUX_USERS = ["deploy", "svc_backup", "jdoe", "temp_admin", "ansible", "oracle"]

events: list[tuple] = []  # (key, server, type, minutes ago, details)


def event(key, server, etype, minutes, details):
    events.append((key, server, etype, minutes, details))


# fixed story lines for the incidents
event("vpn-brute", "red-vpn01", "ssh_login_failed", 2 * 24 * 60 + 40,
      {"username": "root", "source_ip": ATTACKERS[0], "attempts": 148, "method": "password"})
event("vpn-brute2", "red-vpn01", "ssh_login_failed", 2 * 24 * 60 + 10,
      {"username": "admin", "source_ip": ATTACKERS[1], "attempts": 96, "method": "password"})
event("sql-key", "red-sql01", "ssh_key_added", 26 * 60,
      {"username": "root", "fingerprint": "SHA256:Qm8v0bF1kD3c2T9oX7eQ1yZ4nRk2pW6sH5aJ0uL8dVg", "key_type": "ssh-ed25519",
       "comment": "unknown@laptop"})
event("sql-user", "red-sql01", "user_created", 26 * 60 + 3, {"username": "temp_admin", "uid": 1007, "groups": ["sudo"]})
event("build-shell", "dub-build02", "reverse_shell", 9 * 60,
      {"program": "bash", "pid": 23011, "remote_address": "45.155.205.99", "remote_port": 4444, "user": "builder"})
event("build-port", "dub-build02", "port_suspicious", 9 * 60 - 2,
      {"port": 4444, "protocol": "tcp", "program": "nc", "exposure": "all"})
event("sin-rdp", "sin-app01", "port_exposed", 4 * 24 * 60,
      {"port": 3389, "protocol": "tcp", "program": "xrdp", "exposure": "network"})
event("crm-login", "ams-crm-db01", "ssh_login_success", 6 * 24 * 60 + 200,
      {"username": "dbadmin", "source_ip": "10.12.0.53", "method": "publickey"})

for _ in range(70):
    s = random.choice(online)
    name = s[2]
    minutes = random.randint(5, 7 * 24 * 60)
    kind = random.choices(
        ["ssh_login_success", "ssh_login_failed", "user_modified", "ssh_key_removed", "port_opened", "port_closed",
         "user_created", "user_deleted", "ssh_key_added", "connection_flood"],
        weights=[30, 22, 6, 4, 8, 6, 4, 3, 3, 2])[0]
    if kind in ("ssh_login_success",):
        details = {"username": random.choice(["sgadmin", "ansible", "deploy"]), "source_ip": random.choice(INSIDE),
                   "method": "publickey"}
    elif kind == "ssh_login_failed":
        details = {"username": random.choice(["root", "admin", "test", "ubuntu"]),
                   "source_ip": random.choice(ATTACKERS + INSIDE), "attempts": random.randint(1, 12), "method": "password"}
    elif kind.startswith("user_"):
        details = {"username": random.choice(LINUX_USERS), "uid": random.randint(1001, 1050)}
    elif kind.startswith("ssh_key"):
        details = {"username": random.choice(["sgadmin", "deploy"]), "key_type": "ssh-ed25519",
                   "fingerprint": "SHA256:" + uuid.UUID(int=random.getrandbits(128)).hex[:43]}
    elif kind.startswith("port_"):
        port = random.choice([8080, 9100, 5000, 6379, 8000])
        details = {"port": port, "protocol": "tcp", "program": random.choice(["python3", "node", "redis-server"]),
                   "exposure": random.choice(["local", "network"])}
    else:
        details = {"port": 443, "connections": random.randint(800, 2500), "source_ip": random.choice(ATTACKERS)}
    event(None, name, kind, minutes, details)

SEVERITY = {
    "user_created": "medium", "user_deleted": "medium", "user_modified": "medium", "ssh_key_added": "high",
    "ssh_key_removed": "medium", "ssh_login_success": "info", "ssh_login_failed": "low", "port_opened": "medium",
    "port_closed": "info", "port_exposed": "medium", "port_suspicious": "high", "reverse_shell": "critical",
    "connection_flood": "high",
}
TITLE = {
    "user_created": "Создан пользователь Linux", "user_deleted": "Удалён пользователь Linux",
    "user_modified": "Изменён пользователь Linux", "ssh_key_added": "Добавлен SSH-ключ", "ssh_key_removed": "Удалён SSH-ключ",
    "ssh_login_success": "Вход по SSH", "ssh_login_failed": "Неудачный вход по SSH", "port_opened": "Открыт новый порт",
    "port_closed": "Порт закрыт", "port_exposed": "Опасный порт доступен из сети",
    "port_suspicious": "Подозрительная программа на порту", "reverse_shell": "Командная оболочка управляется по сети",
    "connection_flood": "Слишком много подключений",
}
relayed = {"sin-fin-db01": ["sin-fin01", "sin-app01"], "sin-fin01": ["sin-app01"], "red-bms01": ["red-mon01"],
           "red-hvac01": ["red-mon01"]}

for key, server, etype, minutes, details in events:
    severity = SEVERITY[etype]
    if etype == "ssh_login_failed" and details.get("attempts", 0) >= 10:
        severity = "medium"
    if etype == "port_opened" and details.get("exposure") == "local":
        severity = "low"
    path_sql = "NULL"
    if server in relayed:
        hops = [f"""(SELECT jsonb_build_object('agent', a.public_id::text, 'server', s.id, 'name', s.name,
      'received_at', EXTRACT(EPOCH FROM {ago(minutes - 0.2)})) FROM server_agents a JOIN servers s ON s.id=a.server_id
      WHERE a.id=(SELECT id FROM demo_ids WHERE kind='agent' AND code={q(hop)}))""" for hop in relayed[server]]
        path_sql = "jsonb_build_array(" + ", ".join(hops) + ")"
    source_ip = details.get("source_ip")
    row_key = key or ("ev-" + uuid.UUID(int=random.getrandbits(128)).hex)
    emit(f"""WITH r AS (INSERT INTO security_events (public_id, organization_id, server_id, agent_id, event_type, severity, source,
  source_ip, title, details, occurred_at, received_at, notified_at, delivery_path)
  VALUES ({q(str(uuid.UUID(int=random.getrandbits(128))))}, {ORG}, (SELECT id FROM demo_ids WHERE kind='server' AND code={q(server)}),
  (SELECT id FROM demo_ids WHERE kind='agent' AND code={q(server)}), {q(etype)}, {q(severity)}, 'agent', {q(source_ip)},
  {q(TITLE[etype])}, {q(details)}, {ago(minutes)}, {ago(minutes - 0.5)}, {ago(minutes - 0.5)},
  {path_sql}) RETURNING id)
  INSERT INTO demo_ids SELECT 'event', {q(row_key)}, id FROM r;""")

# ---------------------------------------------------------------------------
# Incidents
# ---------------------------------------------------------------------------

INCIDENTS = [
    # key, title, type, severity, status, server, assignee, created by, detected min ago, events, description,
    # investigation, recommendations, resolution
    ("inc-vpn", "Подбор пароля SSH на VPN-шлюзе", "brute_force", "high", "analyzing", "red-vpn01", "alex.chen", "priya.sharma",
     2 * 24 * 60 + 40, ["vpn-brute", "vpn-brute2"],
     "С двух внешних адресов за час больше 240 попыток входа под root и admin.",
     "Адреса из известных списков Tor exit-узлов. Успешных входов не найдено.", "Закрыть вход по паролю, включить fail2ban.", None),
    ("inc-sqlkey", "Неизвестный SSH-ключ root на red-sql01", "unauthorized_access", "critical", "response_required",
     "red-sql01", "alex.chen", "alex.chen", 26 * 60, ["sql-key", "sql-user"],
     "На узле кластера SQL добавлен ключ root с комментарием unknown@laptop и создан пользователь temp_admin в группе sudo.",
     "Изменение не согласовано заявкой. Владелец ключа не найден.", "Удалить ключ и пользователя, сменить пароли сервисных учётных записей.", None),
    ("inc-shell", "Обратная оболочка на агенте сборки", "malware", "critical", "remediation", "dub-build02", "alex.chen",
     "daniel.mueller", 9 * 60, ["build-shell", "build-port"],
     "bash на dub-build02 управляется с внешнего адреса через порт 4444.",
     "Заражён пакет зависимостей в задаче сборки. Сервер изолирован.", "Пересоздать агент сборки из чистого образа.", None),
    ("inc-rdp", "RDP открыт из сети на sin-app01", "policy_violation", "medium", "resolved", "sin-app01", "hana.kim", "hana.kim",
     4 * 24 * 60, ["sin-rdp"], "Порт 3389 доступен из корпоративной сети вопреки политике.",
     "xrdp установлен вручную для удалённой поддержки.", "Доступ только через bastion.", "xrdp удалён, порт закрыт."),
    ("inc-crm", "Вход в базу Dynamics в нерабочее время", "suspicious_login", "low", "closed", "ams-crm-db01", "alex.chen",
     "emma.kowalski", 6 * 24 * 60 + 200, ["crm-login"], "Вход dbadmin в 03:20 по местному времени.",
     "Плановое обслуживание по заявке, вход с bastion.", None, "Ложное срабатывание: работы были согласованы."),
]

for key, title, itype, severity, status, server, assignee, creator, minutes, linked, description, inv, rec, resolution in INCIDENTS:
    closed = status == "closed"
    resolved = status in ("resolved", "closed")
    emit(f"""WITH r AS (INSERT INTO security_incidents (organization_id, title, description, incident_type, severity, status, source,
  data_center_id, network_zone_id, server_id, assignee_id, created_by, detected_at, investigation, recommendations, resolution,
  created_at, updated_at, resolved_at, closed_at, closed_by)
  SELECT {ORG}, {q(title)}, {q(description)}, {q(itype)}, {q(severity)}, {q(status)}, 'security_event',
  s.data_center_id, s.network_zone_id, s.id, (SELECT id FROM demo_ids WHERE kind='user' AND code={q(assignee)}),
  (SELECT id FROM demo_ids WHERE kind='user' AND code={q(creator)}), {ago(minutes)}, {q(inv or "")}, {q(rec or "")}, {q(resolution or "")},
  {ago(minutes - 15)}, {ago(max(minutes - 600, 30))}, {ago(minutes - 900) if resolved else 'NULL'},
  {ago(minutes - 1000) if closed else 'NULL'}, {SUPER if closed else 'NULL'}
  FROM servers s WHERE s.id=(SELECT id FROM demo_ids WHERE kind='server' AND code={q(server)}) RETURNING id)
  INSERT INTO demo_ids SELECT 'incident', {q(key)}, id FROM r;""")
    inc = f"(SELECT id FROM demo_ids WHERE kind='incident' AND code={q(key)})"
    creator_id = f"(SELECT id FROM demo_ids WHERE kind='user' AND code={q(creator)})"
    assignee_id = f"(SELECT id FROM demo_ids WHERE kind='user' AND code={q(assignee)})"
    history = [("created", creator_id, None, "registered", None, minutes - 15),
               ("assigned", creator_id, None, assignee, None, minutes - 20)]
    steps = ["registered", "analyzing", "response_required", "remediation", "resolved", "closed"]
    previous = "registered"
    for n, step in enumerate(steps[1:steps.index(status) + 1] if status in steps else []):
        history.append(("status", assignee_id if step != "closed" else str(SUPER), previous, step, None, minutes - 60 - n * 120))
        previous = step
    history.append(("comment", assignee_id, None, None, inv, minutes - 50))
    for kind, actor, frm, to, body, at in history:
        emit(f"""INSERT INTO security_incident_events (incident_id, kind, actor_id, from_value, to_value, body, details, occurred_at)
  VALUES ({inc}, {q(kind)}, {actor}, {q(frm)}, {q(to)}, {q(body or "")}, '{{}}'::jsonb, {ago(max(at, 1))});""")
    for ev in linked:
        emit(f"""INSERT INTO security_incident_links (incident_id, security_event_id, linked_by, linked_at)
  VALUES ({inc}, (SELECT id FROM demo_ids WHERE kind='event' AND code={q(ev)}), {creator_id}, {ago(minutes - 16)});""")
        emit(f"""INSERT INTO security_incident_events (incident_id, kind, actor_id, to_value, details, occurred_at)
  VALUES ({inc}, 'event_linked', {creator_id}, {q(ev)}, '{{}}'::jsonb, {ago(minutes - 16)});""")

# ---------------------------------------------------------------------------
# Maintenance
# ---------------------------------------------------------------------------

TASKS = [
    # kind, title, priority, status, server, requested by, assignee, due days, description, report
    ("task", "Установка накопительного обновления SQL на red-sql02", "high", "in_progress", "red-sql02", "maria.garcia",
     "noah.fischer", 2, "Узел выведен из кластера на время работ.", None),
    ("task", "Перенос почтовых баз Exchange на новый том", "normal", "assigned", "red-exch01", "maria.garcia", "noah.fischer",
     5, "Окно работ в субботу с 22:00.", None),
    ("request", "Замена диска в массиве red-fs01", "normal", "open", "red-fs01", "priya.sharma", None, None,
     "Контроллер сообщает о деградации RAID 6.", None),
    ("request", "Проверка ИБП после скачка напряжения", "urgent", "open", "dub-ups01", "daniel.mueller", None, None,
     "ИБП дважды переходил на батареи за ночь.", None),
    ("task", "Ротация TLS-сертификатов портала", "normal", "done", "red-web01", "maria.garcia", "maria.garcia", None,
     "Сертификаты истекают 05.01.2027.", "Сертификаты выпущены и установлены на red-web01 и red-web02, проверка пройдена."),
]
for kind, title, priority, status, server, requester, assignee, due, description, report in TASKS:
    requester_id = f"(SELECT id FROM demo_ids WHERE kind='user' AND code={q(requester)})"
    assignee_id = f"(SELECT id FROM demo_ids WHERE kind='user' AND code={q(assignee)})" if assignee else "NULL"
    created = random.randint(2, 6) * 24 * 60
    emit(f"""WITH r AS (INSERT INTO maintenance_tasks (organization_id, kind, title, description, priority, status, server_id,
  requested_by, assignee_id, assigned_by, due_at, report, created_at, updated_at, started_at, completed_at)
  VALUES ({ORG}, {q(kind)}, {q(title)}, {q(description)}, {q(priority)}, {q(status)},
  (SELECT id FROM demo_ids WHERE kind='server' AND code={q(server)}), {requester_id}, {assignee_id},
  {requester_id if assignee else 'NULL'}, {f"NOW() + INTERVAL '{due} days'" if due else 'NULL'}, {q(report or "")},
  {ago(created)}, {ago(60)}, {ago(created - 300) if status in ('in_progress', 'done') else 'NULL'},
  {ago(120) if status == 'done' else 'NULL'}) RETURNING id)
  INSERT INTO demo_ids SELECT 'task', {q(title)}, id FROM r;""")
    task = f"(SELECT id FROM demo_ids WHERE kind='task' AND code={q(title)})"
    emit(f"""INSERT INTO maintenance_task_events (task_id, kind, actor_id, to_value, body, occurred_at)
  VALUES ({task}, 'created', {requester_id}, 'open', {q(description)}, {ago(created)});""")
    if assignee:
        emit(f"""INSERT INTO maintenance_task_events (task_id, kind, actor_id, from_value, to_value, occurred_at)
  VALUES ({task}, 'assigned', {requester_id}, NULL, {q(assignee)}, {ago(created - 60)});""")
    if status in ("in_progress", "done"):
        emit(f"""INSERT INTO maintenance_task_events (task_id, kind, actor_id, from_value, to_value, occurred_at)
  VALUES ({task}, 'status', {assignee_id}, 'assigned', 'in_progress', {ago(created - 300)});""")
    if status == "done":
        emit(f"""INSERT INTO maintenance_task_events (task_id, kind, actor_id, from_value, to_value, body, occurred_at)
  VALUES ({task}, 'report', {assignee_id}, 'in_progress', 'done', {q(report)}, {ago(120)});""")

# ---------------------------------------------------------------------------
# Security policies
# ---------------------------------------------------------------------------

POLICIES = [
    ("Обязательные модули агента", "Каждый сервер следит за пользователями, ключами, входами и портами.", "required_modules",
     "global", None, {"modules": ["security.users", "security.ssh_keys", "security.ssh_logins", "security.ports", "telemetry"]}),
    ("Разрешённые порты DMZ Redmond", "Из сети и интернета доступны только веб, VPN и SSH.", "allowed_ports", "network_zone",
     "red-dmz", {"allowed": [{"protocol": "tcp", "port": 22}, {"protocol": "tcp", "port": 80}, {"protocol": "tcp", "port": 443}],
                 "exposures": ["network", "internet", "all"]}),
    ("Порты финансового сегмента", "В изолированном сегменте открыты только SSH и база данных.", "allowed_ports",
     "network_zone", "sin-fin", {"allowed": [{"protocol": "tcp", "port": 22}, {"protocol": "tcp", "port": 5432}],
                                 "exposures": ["network", "internet", "all"]}),
]
for name, description, kind, scope, target, rules in POLICIES:
    author = "(SELECT id FROM demo_ids WHERE kind='user' AND code='alex.chen')"
    target_sql = f"(SELECT id FROM demo_ids WHERE kind='zone' AND code={q(target)})" if target else "NULL"
    emit(f"""WITH r AS (INSERT INTO security_policies (organization_id, name, description, kind, scope_type, target_id, rules, enabled,
  version, created_by, updated_by, created_at, updated_at)
  VALUES ({ORG}, {q(name)}, {q(description)}, {q(kind)}, {q(scope)}, {target_sql}, {q(rules)}, TRUE, 1, {author}, {author},
  NOW() - INTERVAL '40 days', NOW() - INTERVAL '40 days') RETURNING id)
  INSERT INTO security_policy_versions (policy_id, version, name, rules, enabled, archived, changed_by, changed_at, reason)
  SELECT id, 1, {q(name)}, {q(rules)}, TRUE, FALSE, {author}, NOW() - INTERVAL '40 days', 'Первая версия' FROM r;""")

# ---------------------------------------------------------------------------
# Audit log: what the administrators did
# ---------------------------------------------------------------------------

AUDIT = [
    (SUPER, "data_center.create", "data_center", "Redmond Campus", 400 * 24 * 60),
    (SUPER, "role.assign", "administrator", "alex.chen", 399 * 24 * 60),
    (SUPER, "role.assign", "administrator", "maria.garcia", 349 * 24 * 60),
    ("maria.garcia", "server.create", "server", "red-sql02", 300 * 24 * 60),
    ("james.okafor", "agent.enroll", "server", "sin-fin01", 120 * 24 * 60),
    ("james.okafor", "agent.configure", "server", "sin-fin01", 119 * 24 * 60),
    ("alex.chen", "policy.create", "security_policy", "Разрешённые порты DMZ Redmond", 40 * 24 * 60),
    (SUPER, "role.revoke", "administrator", "olga.petrova", 30 * 24 * 60),
    (SUPER, "user.block", "administrator", "rafael.silva", 8 * 24 * 60),
    ("priya.sharma", "incident.create", "incident", "Подбор пароля SSH на VPN-шлюзе", 2 * 24 * 60 + 25),
    ("alex.chen", "incident.status", "incident", "Неизвестный SSH-ключ root на red-sql01", 25 * 60),
    ("maria.garcia", "maintenance.assign", "maintenance_task", "Установка накопительного обновления SQL на red-sql02", 3 * 24 * 60),
    ("emma.kowalski", "audit.export", "audit_log", None, 24 * 60),
]
for actor, action, resource, resource_id, minutes in AUDIT:
    actor_sql = str(actor) if isinstance(actor, int) else f"(SELECT id FROM demo_ids WHERE kind='user' AND code={q(actor)})"
    emit(f"""INSERT INTO audit_logs (organization_id, actor_user_id, action, resource_type, resource_id, source_ip, user_agent, result,
  details, occurred_at)
  VALUES ({ORG}, {actor_sql}, {q(action)}, {q(resource)}, {q(resource_id)}, '10.12.0.20', 'ServerGuard Desktop', 'success',
  {q({"demo": True})}, {ago(minutes)});""")

emit("COMMIT;")
print("".join(out), end="")
