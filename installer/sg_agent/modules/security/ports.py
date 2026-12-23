"""Open ports: what listens, which program it is, who can reach it, what looks wrong.

Everything is read from /proc; no packets are sent and nothing is closed.
Command lines are never read or sent, because they may contain passwords.

A port that appears or disappears is reported when two passes in a row agree,
so a restarted service makes no noise. Signs of an attack are reported at once,
also on the first pass.
"""

from __future__ import annotations

import ipaddress
import os
import pwd
import re
import socket
import sys
import time
import urllib.error
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from sg_agent.core.module import Context, Module

PROC = Path("/proc")
PASSES_BEFORE_REPORT = 2
MAX_PORTS = 500  # in one snapshot, the dangerous ones first
MAX_ADDRESSES = 16  # of one port
MAX_SEPARATE_EVENTS = 20  # more changes at once become one event
SYN_FLOOD = 200  # half-open connections
CLIENT_FLOOD = 300  # connections of one internet address to one port

ESTABLISHED, SYN_RECV, TIME_WAIT, UNCONNECTED, CLOSE_WAIT, LISTEN = "01", "03", "06", "07", "08", "0A"

# Program -> (name of the service, purpose). Purposes are translated by the client.
PROGRAMS = {
    "sshd": ("OpenSSH", "remote_access"),
    "dropbear": ("Dropbear SSH", "remote_access"),
    "xrdp": ("xrdp", "remote_access"),
    "Xtigervnc": ("TigerVNC", "remote_access"),
    "nginx": ("nginx", "web"),
    "apache2": ("Apache", "web"),
    "httpd": ("Apache", "web"),
    "caddy": ("Caddy", "web"),
    "lighttpd": ("lighttpd", "web"),
    "php-fpm": ("PHP-FPM", "web"),
    "haproxy": ("HAProxy", "proxy"),
    "traefik": ("Traefik", "proxy"),
    "envoy": ("Envoy", "proxy"),
    "squid": ("Squid", "proxy"),
    "postgres": ("PostgreSQL", "database"),
    "mysqld": ("MySQL", "database"),
    "mariadbd": ("MariaDB", "database"),
    "mongod": ("MongoDB", "database"),
    "influxd": ("InfluxDB", "database"),
    "clickhouse": ("ClickHouse", "database"),
    "redis-server": ("Redis", "cache"),
    "valkey-server": ("Valkey", "cache"),
    "memcached": ("Memcached", "cache"),
    "beam.smp": ("Erlang / RabbitMQ", "messages"),
    "mosquitto": ("Mosquitto MQTT", "messages"),
    "nats-server": ("NATS", "messages"),
    "master": ("Postfix", "mail"),
    "exim4": ("Exim", "mail"),
    "dovecot": ("Dovecot", "mail"),
    "named": ("BIND", "dns"),
    "dnsmasq": ("dnsmasq", "dns"),
    "unbound": ("Unbound", "dns"),
    "systemd-resolved": ("systemd-resolved", "dns"),
    "systemd-resolve": ("systemd-resolved", "dns"),
    "openvpn": ("OpenVPN", "vpn"),
    "charon": ("strongSwan", "vpn"),
    "tailscaled": ("Tailscale", "vpn"),
    "smbd": ("Samba", "files"),
    "nmbd": ("Samba", "files"),
    "vsftpd": ("vsftpd", "files"),
    "proftpd": ("ProFTPD", "files"),
    "rpcbind": ("rpcbind", "files"),
    "chronyd": ("chrony", "time"),
    "ntpd": ("NTP", "time"),
    "systemd-timesyncd": ("systemd-timesyncd", "time"),
    "systemd-networkd": ("systemd-networkd", "network"),
    "dhclient": ("DHCP", "network"),
    "dhcpd": ("DHCP", "network"),
    "avahi-daemon": ("Avahi", "network"),
    "snmpd": ("SNMP", "monitoring"),
    "node_exporter": ("Prometheus node exporter", "monitoring"),
    "prometheus": ("Prometheus", "monitoring"),
    "grafana": ("Grafana", "monitoring"),
    "zabbix_agentd": ("Zabbix agent", "monitoring"),
    "zabbix_agent": ("Zabbix agent", "monitoring"),
    "dockerd": ("Docker", "containers"),
    "docker-proxy": ("Docker", "containers"),
    "containerd": ("containerd", "containers"),
    "kubelet": ("Kubernetes", "containers"),
    "slapd": ("OpenLDAP", "directory"),
    "cupsd": ("CUPS", "printing"),
}
# Only a hint when the program itself says nothing.
PORTS = {
    ("tcp", 21): ("FTP", "files"),
    ("tcp", 22): ("SSH", "remote_access"),
    ("tcp", 23): ("Telnet", "remote_access"),
    ("tcp", 25): ("SMTP", "mail"),
    ("tcp", 53): ("DNS", "dns"),
    ("udp", 53): ("DNS", "dns"),
    ("udp", 67): ("DHCP", "network"),
    ("udp", 68): ("DHCP", "network"),
    ("udp", 69): ("TFTP", "files"),
    ("tcp", 80): ("HTTP", "web"),
    ("tcp", 111): ("rpcbind", "files"),
    ("udp", 111): ("rpcbind", "files"),
    ("udp", 123): ("NTP", "time"),
    ("udp", 161): ("SNMP", "monitoring"),
    ("tcp", 389): ("LDAP", "directory"),
    ("tcp", 443): ("HTTPS", "web"),
    ("udp", 443): ("HTTP/3", "web"),
    ("tcp", 445): ("SMB", "files"),
    ("tcp", 465): ("SMTPS", "mail"),
    ("udp", 500): ("IPsec", "vpn"),
    ("tcp", 512): ("rexec", "remote_access"),
    ("tcp", 513): ("rlogin", "remote_access"),
    ("tcp", 514): ("rsh", "remote_access"),
    ("tcp", 587): ("SMTP", "mail"),
    ("tcp", 993): ("IMAPS", "mail"),
    ("udp", 1194): ("OpenVPN", "vpn"),
    ("tcp", 1433): ("Microsoft SQL Server", "database"),
    ("tcp", 1521): ("Oracle Database", "database"),
    ("tcp", 1883): ("MQTT", "messages"),
    ("tcp", 2049): ("NFS", "files"),
    ("tcp", 2375): ("Docker API", "containers"),
    ("tcp", 3306): ("MySQL", "database"),
    ("tcp", 3389): ("RDP", "remote_access"),
    ("udp", 4500): ("IPsec", "vpn"),
    ("tcp", 5432): ("PostgreSQL", "database"),
    ("tcp", 5672): ("RabbitMQ", "messages"),
    ("tcp", 5900): ("VNC", "remote_access"),
    ("tcp", 6379): ("Redis", "cache"),
    ("tcp", 9042): ("Cassandra", "database"),
    ("tcp", 9092): ("Kafka", "messages"),
    ("tcp", 9200): ("Elasticsearch", "database"),
    ("tcp", 11211): ("Memcached", "cache"),
    ("udp", 11211): ("Memcached", "cache"),
    ("tcp", 27017): ("MongoDB", "database"),
    ("udp", 51820): ("WireGuard", "vpn"),
}
# A name proves something only for a program from these directories.
SYSTEM_DIRECTORIES = ("/usr/", "/opt/", "/bin/", "/sbin/", "/lib/", "/snap/")
WRITABLE_DIRECTORIES = ("/tmp/", "/var/tmp/", "/dev/shm/")
SHELLS = {"sh", "bash", "dash", "zsh", "ksh", "ash", "fish", "busybox"}
RELAYS = {"nc", "nc.openbsd", "nc.traditional", "ncat", "netcat", "socat"}
# Not a proof: any program may use them, so only a program nobody knows is marked.
BACKDOOR_PORTS = {1337, 4444, 6666, 12345, 27374, 31337, 54321}
UNENCRYPTED = {("tcp", 21), ("tcp", 23), ("udp", 69), ("tcp", 512), ("tcp", 513), ("tcp", 514)}
NOT_FOR_EVERYBODY = {"database", "cache"}

# Reported as an event at once; the other risks are only shown, or make the
# quieter event "port_exposed".
DANGERS = {"memory_only", "writable_directory", "program_deleted", "shell"}
EXPOSURES = {"exposed_service", "unencrypted"}


@dataclass
class Socket:
    protocol: str
    address: str
    port: int
    remote: str
    remote_port: int
    state: str
    uid: int
    inode: int


@dataclass
class Process:
    pid: int
    name: str
    path: str | None
    unit: str | None = None
    deleted: bool = False
    replaced: bool = False  # deleted, but a new version lies in the same place
    others: int = field(default=0)  # more processes with the same socket


def clean(text: str, length: int) -> str:
    """Names are chosen by whoever runs the program: no control or invisible characters."""
    return "".join(character if character.isprintable() else "?" for character in text[:length])


def decode_address(text: str) -> str:
    """The kernel prints addresses as 32-bit words in its own byte order."""
    raw = bytes.fromhex(text)
    if sys.byteorder == "little":
        raw = b"".join(raw[i : i + 4][::-1] for i in range(0, len(raw), 4))
    address = ipaddress.ip_address(raw)
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return str(address)


def parse_sockets(text: str, protocol: str) -> list[Socket]:
    sockets = []
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 10:
            continue
        address, _, port = parts[1].partition(":")
        remote, _, remote_port = parts[2].partition(":")
        sockets.append(
            Socket(
                protocol,
                decode_address(address),
                int(port, 16),
                decode_address(remote),
                int(remote_port, 16),
                parts[3],
                int(parts[7]),
                int(parts[9]),
            )
        )
    return sockets


def read_sockets() -> list[Socket]:
    sockets = parse_sockets((PROC / "net/tcp").read_text(encoding="ascii"), "tcp")
    sockets += parse_sockets((PROC / "net/udp").read_text(encoding="ascii"), "udp")
    for name in ("tcp6", "udp6"):
        try:
            sockets += parse_sockets((PROC / "net" / name).read_text(encoding="ascii"), name[:3])
        except FileNotFoundError:  # IPv6 is switched off
            continue
    return sockets


def read_process(pid: int) -> Process:
    directory = PROC / str(pid)
    try:
        name = (directory / "comm").read_text(encoding="utf-8", errors="replace").strip()
        name = clean(name, 64)
    except OSError:
        name = ""
    process = Process(pid, name, None)
    try:
        path = os.readlink(directory / "exe")
    except OSError:  # it has just ended, or belongs to the kernel
        return process
    if path.endswith(" (deleted)"):
        path = path.removesuffix(" (deleted)")
        process.deleted = True
        # Seen from the process: it may live in a container.
        process.replaced = os.path.exists(f"{directory}/root{path}")
    process.path = clean(path, 512)
    try:
        groups = (directory / "cgroup").read_text(encoding="utf-8", errors="replace")
        units = re.findall(r"([^/\n]+\.(?:service|scope))(?=/|$)", groups, re.MULTILINE)
        process.unit = clean(units[-1], 255) if units else None
    except OSError:
        pass
    return process


def find_owners(wanted: set[int]) -> tuple[dict[int, list[int]], dict[int, int]]:
    """Return ({inode: pids}, {shell pid: inode of its standard input or output})."""
    owners: dict[int, list[int]] = {}
    shells: dict[int, int] = {}
    for entry in os.scandir(PROC):
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        try:
            descriptors = os.listdir(f"{entry.path}/fd")
            shell = os.path.basename(os.readlink(f"{entry.path}/exe").removesuffix(" (deleted)")) in SHELLS
        except OSError:  # ended meanwhile, or a kernel thread
            continue
        for descriptor in descriptors:
            try:
                target = os.readlink(f"{entry.path}/fd/{descriptor}")
            except OSError:
                continue
            if not target.startswith("socket:["):
                continue
            inode = int(target[8:-1])
            if inode in wanted and pid not in owners.setdefault(inode, []):
                owners[inode].append(pid)
            if shell and descriptor in ("0", "1", "2"):
                shells[pid] = inode
    return owners, shells


def choose_process(pids: list[int]) -> Process | None:
    if not pids:
        return None
    # With socket activation systemd (1) holds the port together with the service.
    services = [pid for pid in sorted(pids) if pid != 1] or [1]
    process = read_process(services[0])
    process.others = len(services) - 1
    return process


def username(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def ephemeral_ports() -> range:
    """Ports the kernel gives to programs that did not ask for a certain one."""
    try:
        low, high = (PROC / "sys/net/ipv4/ip_local_port_range").read_text(encoding="ascii").split()
        return range(int(low), int(high) + 1)
    except (OSError, ValueError):
        return range(32768, 61000)


def exposure_of(address: str) -> str:
    """Who can reach this address if no firewall forbids it."""
    ip = ipaddress.ip_address(address)
    if ip.is_unspecified:
        return "all"
    if ip.is_loopback:
        return "local"
    return "internet" if ip.is_global else "network"


def identify(protocol: str, port: int, process: Process | None) -> tuple[str | None, str | None, str | None]:
    """Return (service, purpose, what tells it: "program", "port" or None)."""
    if (
        process
        and process.path
        and process.path.startswith(SYSTEM_DIRECTORIES)
        and (process.replaced or not process.deleted)
    ):
        name = os.path.basename(process.path)
        known = PROGRAMS.get(name) or PROGRAMS.get(re.sub(r"[-.\d]+$", "", name))
        # docker-proxy only passes the port on to a container.
        if name == "docker-proxy" and (protocol, port) in PORTS:
            return *PORTS[protocol, port], "port"
        if known:
            return *known, "program"
    if (protocol, port) in PORTS:
        return *PORTS[protocol, port], "port"
    try:
        return socket.getservbyport(port, protocol), "other", "port"
    except OSError:
        return None, None, None


def find_risks(record: dict, process: Process | None) -> list[str]:
    risks = []
    path = record["path"] or ""
    name = os.path.basename(path)
    if path.startswith("/memfd:"):
        risks.append("memory_only")
    elif process and process.deleted:
        risks.append("program_updated" if process.replaced else "program_deleted")
    if path.startswith(WRITABLE_DIRECTORIES):
        risks.append("writable_directory")
    if name in SHELLS | RELAYS:
        risks.append("shell")
    if name.startswith("."):
        risks.append("hidden_file")
    reachable = record["exposure"] != "local"
    if reachable and record["port"] in BACKDOOR_PORTS and record["purpose_source"] != "program":
        risks.append("backdoor_port")
    if record["exposure"] in ("all", "internet") and (
        record["purpose"] in NOT_FOR_EVERYBODY or (record["protocol"], record["port"]) == ("tcp", 2375)
    ):
        risks.append("exposed_service")
    if reachable and (record["protocol"], record["port"]) in UNENCRYPTED:
        risks.append("unencrypted")
    # The kernel itself opens UDP ports (WireGuard) and NFS: they have no process.
    # Without root nobody's processes are visible except one's own.
    if process is None and record["protocol"] == "tcp" and record["port"] != 2049 and os.geteuid() == 0:
        risks.append("unknown_owner")
    return risks


def analyze(sockets: list[Socket]) -> tuple[dict[str, dict], dict, list[dict], list[dict]]:
    """Return ({key: port}, totals, reverse shells, floods)."""
    open_sockets = [s for s in sockets if s.state == (LISTEN if s.protocol == "tcp" else UNCONNECTED)]
    owners, shells = find_owners({s.inode for s in open_sockets})
    processes = {s.inode: choose_process(owners.get(s.inode, [])) for s in open_sockets}
    ephemeral = ephemeral_ports()

    ports: dict[str, dict] = {}
    listeners: dict[tuple[str, int], dict] = {}
    for item in sorted(open_sockets, key=lambda s: (s.protocol, s.port, ":" in s.address, s.address, s.inode)):
        process = processes[item.inode]
        exposure = exposure_of(item.address)
        # The same program on IPv4 and IPv6 is one line; another program never hides behind it.
        place = exposure if exposure in ("all", "local") else item.address
        path = process.path if process else None
        key = f"{item.protocol}|{place}|{item.port}"
        if key in ports and ports[key]["path"] != path:
            key += f"|{path or ''}"
        record = ports.get(key)
        if record is None:
            service, purpose, source = identify(item.protocol, item.port, process)
            record = {
                "protocol": item.protocol,
                "port": item.port,
                "addresses": [],
                "exposure": exposure,
                "program": (process.name if process else "") or None,
                "path": path,
                "pid": process.pid if process else None,
                "processes": process.others + 1 if process else 0,
                "user": username(item.uid),
                "unit": process.unit if process else None,
                "service": service,
                "purpose": purpose,
                "purpose_source": source,
                "temporary": item.protocol == "udp" and item.port in ephemeral and source != "program",
                "connections": 0,
                "clients": 0,
            }
            record["risks"] = find_risks(record, process)
            ports[key] = record
        if item.address not in record["addresses"] and len(record["addresses"]) < MAX_ADDRESSES:
            record["addresses"].append(item.address)
        if item.protocol == "tcp":
            listeners.setdefault((item.address, item.port), record)

    connected = [s for s in sockets if s.protocol == "tcp" and s.state == ESTABLISHED]
    clients: dict[int, Counter] = {}
    incoming = 0
    for item in connected:
        record = (
            listeners.get((item.address, item.port))
            or listeners.get(("0.0.0.0", item.port))
            or listeners.get(("::", item.port))
        )
        if record is not None:
            incoming += 1
            clients.setdefault(id(record), Counter())[item.remote] += 1
    floods = []
    for record in ports.values():
        counter = clients.get(id(record), Counter())
        record["connections"], record["clients"] = counter.total(), len(counter)
        for address, number in counter.items():
            if number >= CLIENT_FLOOD and ipaddress.ip_address(address).is_global:
                floods.append({"kind": "client", "port": record["port"], "source_ip": address, "connections": number})

    states = Counter(s.state for s in sockets if s.protocol == "tcp")
    if states[SYN_RECV] >= SYN_FLOOD:
        floods.append({"kind": "syn", "connections": states[SYN_RECV]})
    totals = {
        "tcp": sum(r["protocol"] == "tcp" for r in ports.values()),
        "udp": sum(r["protocol"] == "udp" for r in ports.values()),
        "established": len(connected),
        "incoming": incoming,
        "outgoing": len(connected) - incoming,
        "half_open": states[SYN_RECV],
        "time_wait": states[TIME_WAIT],
        "close_wait": states[CLOSE_WAIT],
    }

    # A shell that talks to another computer directly: how a reverse shell looks.
    by_inode = {s.inode: s for s in connected}
    reverse_shells = []
    for pid, inode in shells.items():
        connection = by_inode.get(inode)
        if connection is None or ipaddress.ip_address(connection.remote).is_loopback:
            continue
        process = read_process(pid)
        reverse_shells.append(
            {
                "pid": pid,
                "inode": inode,
                "program": process.name,
                "path": process.path,
                "username": username(connection.uid),
                "source_ip": connection.remote,
                "remote_port": connection.remote_port,
                "local_port": connection.port,
                "unit": process.unit,
            }
        )
    return ports, totals, reverse_shells, floods


def describe(record: dict) -> dict:
    """What an event says about a port."""
    names = ("protocol", "port", "addresses", "exposure", "program", "path", "unit", "service")
    details = {name: record[name] for name in names if record.get(name) is not None}
    details["username"] = record["user"]
    return details


class Ports(Module):
    title = "Открытые порты"

    def __init__(self, name: str, context: Context) -> None:
        super().__init__(name, context)
        self.appeared: dict[str, int] = {}
        self.missing: dict[str, int] = {}
        self.floods: set[tuple] = set()

    def forget_state(self) -> None:
        super().forget_state()
        self.appeared, self.missing, self.floods = {}, {}, set()

    def run(self) -> None:
        ports, totals, shells, floods = analyze(read_sockets())
        state = self.load_state()
        first = not isinstance(state, dict) or not isinstance(state.get("ports"), dict)
        previous: dict = {"ports": {}, "shells": []} if first else state
        known = {key: dict(old) for key, old in previous["ports"].items()}

        events = self.compare(known, ports, first)
        current_shells = [f"{shell['pid']}:{shell.pop('inode')}" for shell in shells]
        events += [
            ("reverse_shell", shell)
            for identity, shell in zip(current_shells, shells, strict=True)
            if identity not in previous.get("shells", [])
        ]
        current_floods = {(flood["kind"], flood.get("port"), flood.get("source_ip")): flood for flood in floods}
        events += [("connection_flood", flood) for key, flood in current_floods.items() if key not in self.floods]
        self.floods = set(current_floods)

        self.context.events.add("ports", events)
        new_state = {"ports": known, "shells": current_shells}
        if new_state != state:
            self.save_state(new_state)
        self.send(ports, known, totals)

    def compare(self, known: dict[str, dict], ports: dict[str, dict], first: bool) -> list[tuple[str, dict]]:
        """Update ``known`` and return the events."""
        opened, closed, events = [], [], []
        now = time.time()
        for key, record in ports.items():
            old = known.get(key)
            dangers = [risk for risk in record["risks"] if risk in DANGERS]
            if old is None:
                self.appeared[key] = self.appeared.get(key, 0) + 1
                if not (first or dangers or record["temporary"] or self.appeared[key] >= PASSES_BEFORE_REPORT):
                    continue
                old = known[key] = {"since": None if first else now, "reported": []}
                if not first and not record["temporary"]:
                    opened.append(record)
            elif (
                record["path"]
                and old.get("path")
                and record["path"] != old["path"]
                # systemd opens a port for a service that starts later.
                and 1 not in (record["pid"], old.get("pid"))
                and not record["temporary"]
            ):
                events.append(("port_owner_changed", {**describe(record), "previous_path": old["path"]}))

            new = [risk for risk in record["risks"] if risk not in old["reported"]]
            if found := [risk for risk in new if risk in DANGERS]:
                events.append(("port_suspicious", {**describe(record), "reasons": found}))
            if found := [risk for risk in new if risk in EXPOSURES]:
                events.append(("port_exposed", {**describe(record), "reasons": found}))
            old["reported"] = [risk for risk in record["risks"] if risk in DANGERS | EXPOSURES]
            if record["path"]:  # not known for a moment is not a change
                old["path"], old["pid"] = record["path"], record["pid"]
            old["last"] = {**describe(record), "temporary": record["temporary"]}
        self.appeared = {key: count for key, count in self.appeared.items() if key in ports and key not in known}

        gone = known.keys() - ports.keys()
        self.missing = {key: self.missing.get(key, 0) + 1 for key in gone}
        for key in sorted(gone):
            if self.missing[key] >= PASSES_BEFORE_REPORT:
                last = known.pop(key)["last"]
                del self.missing[key]
                if not last.pop("temporary"):
                    closed.append(last)
        return self.group("port_opened", [describe(r) for r in opened]) + events + self.group("port_closed", closed)

    @staticmethod
    def group(event_type: str, items: list[dict]) -> list[tuple[str, dict]]:
        if len(items) <= MAX_SEPARATE_EVENTS:
            return [(event_type, item) for item in items]
        names = [f"{item['protocol']}/{item['port']}" for item in items]
        return [(event_type, {"count": len(items), "ports": names[:MAX_PORTS]})]

    def send(self, ports: dict[str, dict], known: dict[str, dict], totals: dict) -> None:
        def importance(item: tuple[str, dict]) -> tuple:
            record = item[1]
            danger = any(risk in DANGERS for risk in record["risks"])
            return not danger, not record["risks"], record["temporary"], record["port"], record["protocol"]

        chosen = sorted(ports.items(), key=importance)[:MAX_PORTS]
        payload = {
            "collected_at": time.time(),
            "interval": self.interval(),
            "count": len(ports),
            "totals": totals,
            "ports": [{**record, "since": known.get(key, {}).get("since")} for key, record in chosen],
        }
        try:
            self.context.central.call("/api/v1/agents/ports", payload)
        except urllib.error.HTTPError as error:
            if error.code == 404:
                raise RuntimeError("Central is too old to show ports: update it.") from None
            raise
