#!/usr/bin/env python3
"""Agent Relay v2, stage 4: the trials of the task on real containers of the lab.

    Central   host, 10.77.0.1 (relay_central.py, its own database)   internet: yes   relay: no
    relay-a   new container                                          internet: yes   relay: yes
    relay-b   new container                                          internet: no    relay: yes
    relay-c   new container, isolated: talks to relay-b only         internet: no    relay: yes
    D         an existing empty container (--d, default central-dev)  internet: no   relay: yes

The network of each server is cut with nftables inside its container
(/etc/nftables.conf, so it survives a reboot). Events are real: a Linux user
created on a server is noticed by its agent (security.users).

Run from the repository with its .venv (psycopg); the lab gives the Incus certificate:

    .venv/bin/python serverguard-lab/tests/relay_v2.py --lab ~/serverguard-lab \\
        --dsn postgresql://user:password@127.0.0.1:55432/postgres [--keep]

Without --keep everything made here is removed at the end: the three new
containers, and on D the agent, its files, the users and the firewall.
"""

# ruff: noqa: UP031 - %-templates of Python code run in the containers: their braces stay as they are
from __future__ import annotations

import argparse
import io
import json
import shlex
import ssl
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
import uuid
from pathlib import Path

REPOSITORY = Path(__file__).resolve().parents[2]
INSTALLER = REPOSITORY / "installer"
CENTRAL_ADDRESS, CENTRAL_PORT, RELAY_PORT = "10.77.0.1", 58443, 51821
LAB_NET = "10.77.0.0/24"
NEW = ("relay-a", "relay-b", "relay-c")
RESULTS: list[tuple[str, bool, str]] = []
UNIT = """[Unit]
Description=ServerGuard telemetry agent
After=network-online.target nftables.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 /usr/local/lib/serverguard_agent.py
Restart=always
RestartSec=5
User=root
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
"""


def say(text: str) -> None:
    print(time.strftime("%H:%M:%S"), text, flush=True)


def check(title: str, condition: bool, detail: str = "") -> bool:
    RESULTS.append((title, bool(condition), detail))
    say(f"[{'OK' if condition else 'FAIL'}] {title}{' - ' + detail if detail else ''}")
    return bool(condition)


def wait(what: str, probe, seconds: float, every: float = 5):
    """The first true answer of probe() within the time, else None."""
    end = time.time() + seconds
    while True:
        value = probe()
        if value:
            return value
        if time.time() > end:
            say(f"... gave up waiting for {what} after {seconds:.0f} s")
            return None
        time.sleep(every)


class Lab:
    def __init__(self, lab: Path, d_name: str, dsn: str, work: Path) -> None:
        sys.path.insert(0, str(lab))
        from sglab import config, servers
        from sglab.incus_api import Incus

        self.incus, self.servers = Incus(project="sglab"), servers
        # The limits of the lab are its owner's: this run only checks that they leave room.
        self.settings = config.load()
        self.names = {"a": NEW[0], "b": NEW[1], "c": NEW[2], "d": d_name}
        self.ip: dict[str, str] = {}
        self.dsn, self.work = dsn, work
        self.central: subprocess.Popen | None = None
        self.boss_token = ""
        self.users: dict[str, list[str]] = {key: [] for key in self.names}
        self.d_cpus: int | None = None

    # ------------------------------------------------------------ containers

    def run(self, key: str, script: str, stdin: bytes | None = None, timeout: float = 300, check_code=True) -> str:
        code, out, err = self.incus.exec(self.names[key], ["sh", "-c", script], timeout=timeout, stdin=stdin)
        if check_code and code != 0:
            raise RuntimeError(f"{self.names[key]}: {script[:80]!r} -> {code}: {(err or out)[-400:]}")
        return out

    def containers(self) -> None:
        instances = {i["name"]: i for i in self.incus.get("/1.0/instances?recursion=1")}
        running = [
            i for n, i in instances.items() if i["status"] == "Running" and n not in NEW and n != self.names["d"]
        ]
        need_running = len(running) + 4
        need_ram = 512 * 4 + sum(
            int(str(i["config"].get("limits.memory", "512MiB")).removesuffix("MiB")) for i in running
        )
        if self.settings.max_running < need_running or self.settings.lab_ram_total_mib < need_ram:
            raise RuntimeError(
                f"the lab settings leave no room: {need_running} running servers and {need_ram} MiB are needed "
                f"(now max_running={self.settings.max_running}, lab_ram_total_mib={self.settings.lab_ram_total_mib}). "
                "Raise them in the lab, or stop the other servers for the trials."
            )
        existing = set(instances)
        if self.names["d"] not in existing:
            raise RuntimeError(f"container {self.names['d']} does not exist")
        # The project allows 6 CPUs in all: D runs on one during the trials, its own value comes back in clean().
        cpus = int(instances[self.names["d"]]["config"].get("limits.cpu") or 1)
        if cpus > 1:
            self.d_cpus = cpus
            self.servers.set_limits(self.incus, self.settings, self.names["d"], cpus=1)
            say(f"{self.names['d']}: limits.cpu {cpus} -> 1 for the trials")
        for name in NEW:
            if name not in existing:
                say(f"creating {name}")
                self.servers.create(self.incus, self.settings, name, "24.04", ram_mib=512, cpus=1, disk_gib=2)
        for key, name in self.names.items():
            state = self.incus.get(f"/1.0/instances/{name}")["status"]
            if state != "Running":
                self.servers.start(self.incus, self.settings, name)
            self.ip[key] = self.servers.wait_ip(self.incus, name, timeout=90)
        say("addresses: " + ", ".join(f"{self.names[k]}={v}" for k, v in self.ip.items()))

    def install_agent(self, key: str, token: str, pin: str) -> None:
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as archive:
            archive.add(INSTALLER / "serverguard_agent.py", "serverguard_agent.py")
            archive.add(INSTALLER / "sg_agent", "sg_agent", filter=lambda t: None if "__pycache__" in t.name else t)
        self.run(
            key,
            "DEBIAN_FRONTEND=noninteractive apt-get -qq update && "
            "DEBIAN_FRONTEND=noninteractive apt-get -qq install -y python3-cryptography nftables >/dev/null",
            timeout=900,
        )
        self.run(
            key,
            "systemctl stop serverguard-agent 2>/dev/null; rm -rf /usr/local/lib/sg_agent "
            "/etc/serverguard-agent /var/lib/serverguard-agent; tar -x -C /usr/local/lib",
            stdin=buffer.getvalue(),
        )
        config = {
            "central_api_url": f"https://{CENTRAL_ADDRESS}:{CENTRAL_PORT}",
            "certificate_sha256": pin,
            "agent_token": token,
            "agent_token_since": int(time.time()),
            "interval_seconds": 5,
            "security_scan_interval": 5,
        }
        modules = {"security.ports": False, "security.ssh_logins": False, "connections": False, "relay": False}
        self.run(
            key,
            "mkdir -p -m 0750 /etc/serverguard-agent && umask 077 && "
            f"printf %s {shlex.quote(json.dumps(config))} > /etc/serverguard-agent/config.json && "
            f"printf %s {shlex.quote(json.dumps(modules))} > /etc/serverguard-agent/modules.json && "
            f"printf %s {shlex.quote(UNIT)} > /etc/systemd/system/serverguard-agent.service && "
            "systemctl daemon-reload && systemctl enable --now serverguard-agent >/dev/null 2>&1",
        )

    def fetch_configuration(self, keys: list[str]) -> None:
        """Wait until these agents had a heartbeat after now: they carry the newest relay configuration.

        A server cut off from Central cannot learn a changed configuration of its own
        (neighbours pass on only the trust list): the trial opens the way for this moment.
        """
        since = self.sql("SELECT NOW()")[0][0]
        wait(
            "heartbeats with the new configuration",
            lambda: all(
                self.sql(
                    """SELECT a.last_heartbeat_at > %s FROM server_agents a JOIN servers s ON s.id=a.server_id
                        WHERE s.name=%s""",
                    since,
                    self.names[k],
                )[0][0]
                for k in keys
            ),
            120,
            3,
        )
        time.sleep(12)  # and a tick of the relay module after it

    def agent(self, key: str, action: str) -> None:
        self.run(key, f"systemctl {action} serverguard-agent")

    def queue(self, key: str) -> dict:
        return json.loads(self.run(key, "python3 /usr/local/lib/serverguard_agent.py queue --json"))

    def firewall(self, key: str, internet: bool, to: list[tuple[str, int]] = (), inbound: bool = True) -> None:
        """Outgoing: only to (address, port); incoming: the relay port from the lab network only."""
        if internet:
            rules = "flush ruleset\n"
        else:
            allowed = "".join(f"    ip daddr {ip} tcp dport {port} accept\n" for ip, port in to)
            rules = f"""flush ruleset
table inet sgrelay {{
  chain output {{
    type filter hook output priority 0; policy drop;
    oif lo accept
    ct state established,related accept
    udp dport 67 accept
{allowed}  }}
  chain input {{
    type filter hook input priority 0; policy drop;
    iif lo accept
    ct state established,related accept
    udp sport 67 accept
    {"ip saddr " + LAB_NET + f" tcp dport {RELAY_PORT} accept" if inbound else ""}
  }}
}}
"""
        self.run(
            key,
            "umask 022 && cat > /etc/nftables.conf && systemctl enable nftables >/dev/null 2>&1 && "
            "nft -f /etc/nftables.conf",
            stdin=rules.encode(),
        )

    def held_from(self, key: str, source: str) -> int:
        """Envelopes of that source's agent held in transit by this server."""
        agent = self.sql(
            "SELECT a.public_id::text FROM server_agents a JOIN servers s ON s.id=a.server_id WHERE s.name=%s",
            self.names[source],
        )[0][0]
        out = self.run(
            key,
            "python3 -c \"import sqlite3;print(sqlite3.connect('/var/lib/serverguard-agent/outbox.sqlite3')"
            f".execute('SELECT COUNT(*) FROM transit WHERE source=?', ('{agent}',)).fetchone()[0])\"",
        )
        return int(out.strip())

    def agent_id(self, key: str) -> str:
        return self.sql(
            "SELECT a.public_id::text FROM server_agents a JOIN servers s ON s.id=a.server_id WHERE s.name=%s",
            self.names[key],
        )[0][0]

    def peer_flag(self, key: str, peer: str, flag: str) -> bool:
        """What the configuration this server last trusted says about a neighbour."""
        out = self.run(
            key,
            "python3 -c \"import json;c=json.load(open('/etc/serverguard-agent/relay/config.json'))"
            "['config'];print(json.dumps(c.get('peers',[])))\"",
            check_code=False,
        )
        try:
            return any(p.get("agent") == peer and p.get(flag) for p in json.loads(out or "[]"))
        except ValueError:
            return False

    def reaches(self, key: str, ip: str, port: int) -> bool:
        out = self.run(
            key,
            f"python3 -c \"import socket;socket.create_connection(('{ip}',{port}),timeout=4);"
            "print('yes')\" 2>/dev/null || echo no",
            check_code=False,
        )
        return out.strip() == "yes"

    def add_user(self, key: str) -> str:
        name = f"rt{uuid.uuid4().hex[:8]}"
        self.run(key, f"useradd --no-create-home {name}")
        self.users[key].append(name)
        return name

    # --------------------------------------------------------------- Central

    def start_central(self) -> None:
        servers = ",".join(f"{self.names[k]}={self.ip[k]}" for k in self.names)
        log = open(self.work / "central.log", "w")  # noqa: SIM115 - lives as long as the process
        self.central = subprocess.Popen(
            [
                str(REPOSITORY / ".venv/bin/python"),
                str(Path(__file__).with_name("relay_central.py")),
                "--dsn",
                self.dsn,
                "--work",
                str(self.work),
                "--servers",
                servers,
                "--address",
                CENTRAL_ADDRESS,
                "--port",
                str(CENTRAL_PORT),
            ],
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        if not wait("Central", lambda: (self.work / "ready").exists() and self._answers(), 120, 2):
            raise RuntimeError("Central did not start: see " + str(self.work / "central.log"))
        self.pin = (self.work / "pin").read_text()
        self.tokens = json.loads((self.work / "tokens.json").read_text())

    def _answers(self) -> bool:
        try:
            self.api("GET", "/api/v1/server/certificate", auth=False)
            return True
        except Exception:  # noqa: BLE001 - not up yet
            return False

    def api(self, method: str, path: str, body=None, auth: bool = True, token: str | None = None):
        context = ssl.create_default_context()
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE  # the host itself, by its pin below
        request = urllib.request.Request(
            f"https://{CENTRAL_ADDRESS}:{CENTRAL_PORT}{path}",
            method=method,
            data=json.dumps(body).encode() if body is not None else None,
            headers={
                "Content-Type": "application/json",
                "X-Real-IP": "127.0.0.1",
                **({"Authorization": "Bearer " + (token or self.boss_token)} if auth else {}),
            },
        )
        try:
            with urllib.request.urlopen(request, context=context, timeout=30) as answer:
                return json.loads(answer.read() or b"{}")
        except urllib.error.HTTPError as error:
            if path.endswith("/certificate") and not auth:
                return {}
            raise RuntimeError(f"{method} {path}: HTTP {error.code} {error.read()[:300]!r}") from error

    def sign_in(self) -> None:
        boss = (self.work / "boss").read_text()
        answer = self.api("POST", "/api/v1/auth/login", {"username": "boss", "password": boss}, auth=False)
        self.boss_token = answer["token"]

    def public(self, key: str) -> str:
        return self.sql("SELECT public_id::text FROM servers WHERE name=%s", self.names[key])[0][0]

    def sql(self, query: str, *parameters):
        import psycopg

        with psycopg.connect(self.dsn, dbname="sg_relay_lab") as conn:
            return conn.execute(query, parameters).fetchall()

    def event(self, username: str):
        rows = self.sql(
            """SELECT e.delivery_path, s.name FROM security_events e JOIN servers s ON s.id=e.server_id
               WHERE e.event_type='user_created' AND e.details->>'username'=%s""",
            username,
        )
        return rows

    def path_of(self, username: str) -> list[str] | None:
        rows = self.event(username)
        if not rows:
            return None
        return [hop["name"] for hop in rows[0][0]] if rows[0][0] else ["direct"]

    def link(self, sender: str, receiver: str, **options) -> None:
        self.api(
            "PUT",
            "/api/v1/admin/relay/links",
            {"from_server": self.public(sender), "to_server": self.public(receiver), **options},
        )

    def register(self, key: str) -> None:
        token = self.api("POST", "/api/v1/admin/relay/registrations", {"server": self.public(key)})["token"]
        csr = self.run(key, "python3 /usr/local/lib/serverguard_agent.py relay-init")
        answer = self.api("POST", "/api/v1/agents/relay/register", {"token": token, "csr": csr}, auth=False)
        out = self.run(
            key, "python3 /usr/local/lib/serverguard_agent.py relay-install", stdin=json.dumps(answer).encode()
        )
        say(f"{self.names[key]}: {out.strip()}")

    # --------------------------------------------------------------- cleanup

    def clean(self) -> None:
        say("cleaning up")
        d = self.names["d"]
        try:
            users = " ".join(self.users["d"])
            self.run(
                "d",
                "systemctl disable --now serverguard-agent >/dev/null 2>&1; "
                "rm -f /etc/systemd/system/serverguard-agent.service; systemctl daemon-reload; "
                "rm -rf /usr/local/lib/sg_agent /usr/local/lib/serverguard_agent.py /etc/serverguard-agent "
                "/var/lib/serverguard-agent; printf 'flush ruleset\\n' > /etc/nftables.conf; nft flush ruleset; "
                "systemctl disable nftables >/dev/null 2>&1; "
                f"for u in {users}; do userdel $u 2>/dev/null; done; true",
                check_code=False,
            )
        except Exception as error:  # noqa: BLE001 - go on with the rest
            say(f"cleaning {d}: {error}")
        for name in NEW:
            try:
                self.servers.stop(self.incus, name, force=True)
            except Exception:  # noqa: BLE001 - perhaps already stopped
                pass
            try:
                self.servers.delete(self.incus, name, confirm=name)
            except Exception as error:  # noqa: BLE001
                say(f"deleting {name}: {error}")
        # After the new containers are gone: the project allows 6 CPUs in all.
        if self.d_cpus:
            try:
                self.servers.set_limits(self.incus, self.settings, d, cpus=self.d_cpus)
                say(f"{d}: limits.cpu back to {self.d_cpus}")
            except Exception as error:  # noqa: BLE001
                say(f"restoring limits.cpu of {d}: {error}")
        if self.central:
            self.central.terminate()
            self.central.wait(20)


# =============================================================== the trials


def setup(lab: Lab) -> None:
    lab.containers()
    lab.start_central()
    lab.sign_in()
    for key in lab.names:  # everything still has the internet: packages first
        lab.install_agent(key, lab.tokens[lab.names[key]], lab.pin)
    lab.api("PUT", "/api/v1/admin/relay/settings", {"enabled": True, "port": RELAY_PORT})
    for key in lab.names:
        transit = key != "c"
        lab.api(
            "PUT",
            f"/api/v1/admin/relay/nodes/{lab.public(key)}",
            {
                "enabled": True,
                "accept_transit": transit,
                "forward_transit": transit,
                "port": RELAY_PORT,
                "listen_addresses": [lab.ip[key]],
                "allowed_networks": [LAB_NET],
            },
        )
        lab.register(key)
    for sender, receiver in (("c", "b"), ("b", "a"), ("d", "b")):
        lab.link(sender, receiver)
    for key in lab.names:
        lab.agent(key, "restart")
    lab.fetch_configuration(list(lab.names))
    central = (CENTRAL_ADDRESS, CENTRAL_PORT)
    lab.firewall("a", internet=True)
    lab.firewall("b", internet=False, to=[central, (lab.ip["a"], RELAY_PORT)])  # trial 1: B still reaches Central
    lab.firewall("c", internet=False, to=[(lab.ip["b"], RELAY_PORT)], inbound=False)
    lab.firewall("d", internet=False, to=[(lab.ip["b"], RELAY_PORT), (lab.ip["a"], RELAY_PORT)])
    time.sleep(15)


def trials(lab: Lab) -> None:
    central = (CENTRAL_ADDRESS, CENTRAL_PORT)
    b_cut = [(lab.ip["a"], RELAY_PORT), (lab.ip["d"], RELAY_PORT)]

    # 1. Server B sends straight to Central.
    user = lab.add_user("b")
    check(
        "1. B -> Central directly",
        wait("event of B", lambda: lab.path_of(user), 120) == ["direct"],
        str(lab.path_of(user)),
    )

    # 2-4. B loses Central but reaches A: B -> A -> Central.
    lab.firewall("b", internet=False, to=b_cut)
    check("   B cannot reach Central any more", not lab.reaches("b", *central))
    user = lab.add_user("b")
    path = wait("event of B through A", lambda: lab.path_of(user), 300)
    check("2-4. B -> A -> Central", path == [lab.names["a"]], str(path))

    # 5-8. A is down: B keeps the event; A is back: it arrives.
    lab.agent("a", "stop")
    user = lab.add_user("b")
    time.sleep(60)
    queued = lab.queue("b")
    check("5-6. A down: event stays with B", lab.path_of(user) is None and queued["events"] >= 1, json.dumps(queued))
    lab.agent("a", "start")
    path = wait("event of B after A is back", lambda: lab.path_of(user), 900, 10)
    check("7-8. A back: event delivered", path == [lab.names["a"]], str(path))

    # Isolated server C: only B, never A or Central.
    check("   C cannot reach A", not lab.reaches("c", lab.ip["a"], RELAY_PORT))
    check("   C cannot reach Central", not lab.reaches("c", *central))
    user = lab.add_user("c")
    path = wait("event of isolated C", lambda: lab.path_of(user), 600, 10)
    check("isolated C -> B -> A -> Central", path == [lab.names["b"], lab.names["a"]], str(path))
    receipt = wait("receipt back at C", lambda: lab.queue("c")["events"] == 0 or None, 300, 10)
    check("   C forgets the event only after the receipt of Central", bool(receipt), json.dumps(lab.queue("c")))

    # 11. Reboot while events wait.
    lab.agent("a", "stop")
    users = [lab.add_user("c"), lab.add_user("b")]
    time.sleep(40)
    for key in ("b", "c"):
        lab.servers.restart(lab.incus, lab.settings, lab.names[key])
    time.sleep(20)
    check("11. after reboot C still cannot reach Central (firewall kept)", not lab.reaches("c", *central))
    lab.agent("a", "start")
    done = wait("events after reboots", lambda: all(lab.path_of(u) for u in users), 900, 10)
    check("11. events queued before reboots delivered", bool(done), str([lab.path_of(u) for u in users]))

    # 9. No duplicates, no false gaps.
    duplicates = lab.sql("""SELECT details->>'username', COUNT(*) FROM security_events
                            WHERE event_type='user_created' GROUP BY 1 HAVING COUNT(*) > 1""")
    check("9. no event stored twice", not duplicates, str(duplicates))
    gaps = lab.sql("""SELECT s.name, q.gaps::text FROM agent_relay_sequences q JOIN server_agents a ON a.id=q.agent_id
                      JOIN servers s ON s.id=a.server_id WHERE q.gaps <> '{}'""")
    check("9. no missing numbers", not gaps, str(gaps))

    # 10. Loop: B <-> D, A down. C's event ends at D and goes on to A when A is back.
    # New links decided in Central while B and D cannot reach it: they learn them from A (docs 3.10).
    lab.link("b", "d")
    lab.link("d", "a")
    d_agent = lab.agent_id("d")
    learnt = wait(
        "new links through neighbours",
        lambda: lab.peer_flag("b", d_agent, "send") and lab.peer_flag("d", lab.agent_id("a"), "send"),
        300,
        10,
    )
    check("new links reach B and D through A, without Central", bool(learnt))
    lab.agent("a", "stop")
    user = lab.add_user("c")
    time.sleep(120)
    held = {k: lab.held_from(k, "c") for k in ("b", "d")}  # D's own messages may wait at B as well
    check(
        "10. loop ends: the event of C is held once", sum(held.values()) == 1 and lab.path_of(user) is None, str(held)
    )
    lab.agent("a", "start")
    path = wait("event after the loop", lambda: lab.path_of(user), 900, 10)
    check(
        "10. then delivered, without coming back to B", path is not None and path.count(lab.names["b"]) == 1, str(path)
    )

    # 12. Unknown agent: a certificate of another authority.
    out = lab.run(
        "a",
        r"""python3 - <<'EOF'
import socket, ssl, sys, tempfile, uuid
sys.path.insert(0, "/usr/local/lib")
from sg_agent.core import relay_crypto as rc
ca_key, ca = rc.new_ca("not ServerGuard")
key = rc.new_identity()
cert = rc.issue_agent(ca_key, ca, key.public_key(), str(uuid.uuid4()), str(uuid.uuid4()))
d = tempfile.mkdtemp()
open(d + "/c", "wb").write(rc.certificate_pem(cert)); open(d + "/k", "wb").write(rc.private_pem(key))
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
ctx.load_cert_chain(d + "/c", d + "/k")
try:
    with socket.create_connection(("%s", %d), timeout=5) as raw, ctx.wrap_socket(raw) as s:
        s.sendall(b"\x00\x00\x00\x02{}"); print("answer:", s.recv(100))
except Exception as e:
    print("refused:", type(e).__name__)
EOF"""
        % (lab.ip["b"], RELAY_PORT),
        check_code=False,
    )
    check("12. unknown agent refused by B", "refused" in out or "answer: b''" in out, out.strip())
    out = lab.run(
        "a",
        r"""python3 - <<'EOF'
import sys; sys.path.insert(0, "/usr/local/lib")
import tempfile
from pathlib import Path
from sg_agent.relay2 import identity, node
from sg_agent.core.outbox import Outbox
from sg_agent.core.events import make_event
me = identity.load()
class NoCentral:  # this check runs beside the agent: no way to Central of its own
    failures, last_success, relay2 = 99, None, None
n = node.RelayNode(me, Outbox(Path(tempfile.mkdtemp()) / "o.sqlite3"), NoCentral(), me.root, make_event)
peer = {"agent": "%s", "address": "%s", "port": %d}
n.config.config = {**n.config.config, "peers": [{**peer, "send": True}]}
print("result:", n.exchange(peer, "PING"))
EOF"""
        % (
            lab.sql(
                "SELECT a.public_id::text FROM server_agents a JOIN servers s ON s.id=a.server_id WHERE s.name=%s",
                lab.names["b"],
            )[0][0],
            lab.ip["b"],
            RELAY_PORT,
        ),
        check_code=False,
    )
    check("12. registered agent that is no neighbour of B refused", "result: None" in out, out.strip()[-200:])

    # 13. Compromised B: changes an event of C and invents one, towards A.
    c_agent = lab.sql(
        "SELECT a.public_id::text FROM server_agents a JOIN servers s ON s.id=a.server_id WHERE s.name=%s",
        lab.names["c"],
    )[0][0]
    out = lab.run(
        "b",
        r"""python3 - <<'EOF'
import sys, tempfile, time; sys.path.insert(0, "/usr/local/lib")
from pathlib import Path
from sg_agent.core import relay_crypto as rc
from sg_agent.core.events import make_event
from sg_agent.core.outbox import Outbox
from sg_agent.relay2 import identity, node
me = identity.load()
class NoCentral:  # this check runs beside the agent: no way to Central of its own
    failures, last_success, relay2 = 99, None, None
n = node.RelayNode(me, Outbox(Path(tempfile.mkdtemp()) / "o.sqlite3"), NoCentral(), me.root, make_event)
key = n.config.event_key()
fake = make_event("user_management", "user_created", {"username": "forged-by-b"})
forged = rc.seal(fake, agent="%s", server="x", seq=1, identity=me.key, certificate_der=me.certificate_der,
                 kid=key[0], event_key=key[1], now=time.time())
own = rc.seal(make_event("user_management", "user_created", {"username": "changed-by-b"}), agent=me.agent,
              server=me.server, seq=10**9, identity=me.key, certificate_der=me.certificate_der, kid=key[0],
              event_key=key[1], now=time.time())
ct = bytearray(rc.unb64(own["enc"]["ct"])); ct[0] ^= 1
changed = {**own, "enc": {**own["enc"], "ct": rc.b64(bytes(ct))}}
peer = next(p for p in n.config.peers("send") if p["address"] == "%s")
print("results:", n.exchange(peer, "EVENTS", envelopes=[forged, changed]))
EOF"""
        % (c_agent, lab.ip["a"]),
        check_code=False,
    )
    check(
        "13. A refuses what compromised B changed or invented",
        out.count("rejected") == 2 and not lab.event("forged-by-b") and not lab.event("changed-by-b"),
        out.strip()[-300:],
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--lab", type=Path, required=True, help="folder of ServerGuard Agent Lab with data/")
    parser.add_argument("--dsn", required=True)
    parser.add_argument("--d", default="central-dev", help="existing empty container used as server D")
    parser.add_argument("--keep", action="store_true")
    options = parser.parse_args()
    work = Path(tempfile.mkdtemp(prefix="relay-lab-"))
    lab = Lab(options.lab.expanduser(), options.d, options.dsn, work)
    say(f"work folder {work}")
    try:
        setup(lab)
        trials(lab)
    except Exception as error:  # noqa: BLE001 - report, then clean up
        check("trial run finished without error", False, f"{type(error).__name__}: {error}")
    finally:
        report = work / "report.json"
        report.write_text(
            json.dumps([{"title": t, "ok": ok, "detail": d} for t, ok, d in RESULTS], ensure_ascii=False, indent=1)
        )
        if not options.keep:
            lab.clean()
    failed = [r for r in RESULTS if not r[1]]
    say(f"{len(RESULTS) - len(failed)} of {len(RESULTS)} checks passed; report {report}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
