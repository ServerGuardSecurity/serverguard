"""Local web UI: http://127.0.0.1:8765 only.

Security model
  * binds to 127.0.0.1 and refuses any other address;
  * Host and Origin headers must be 127.0.0.1/localhost:PORT (DNS rebinding);
  * access needs a random token stored in data/ui-token (mode 0600): the
    launcher opens /?t=TOKEN once, the server sets an HttpOnly SameSite=Strict
    cookie, and every API call must also send the token in X-SGLab-Token
    (CSRF protection);
  * the API is a fixed whitelist of routes, every parameter is validated;
  * nothing is ever executed on the host: all work goes to Incus over its API,
    and commands run only inside the selected container.
"""
from __future__ import annotations

import hmac
import json
import os
import re
import secrets
import sys
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from . import agent, config, jobs, lab, limits, ports, servers, software, ssh
from .config import DATA_DIR
from .incus_api import IncusError

HOST = "127.0.0.1"
PORT = int(os.environ.get("SGLAB_PORT", "8765"))
STATIC = Path(__file__).resolve().parent / "static"
TOKEN_FILE = DATA_DIR / "ui-token"
MAX_BODY = 64 * 1024


def load_token() -> str:
    DATA_DIR.mkdir(mode=0o700, exist_ok=True)
    if not TOKEN_FILE.exists():
        fd = os.open(TOKEN_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(secrets.token_urlsafe(32))
    os.chmod(TOKEN_FILE, 0o600)
    return TOKEN_FILE.read_text().strip()


TOKEN = ""


class BadRequest(ValueError):
    pass


def _int(body: dict, key: str, lo: int, hi: int, default: int | None = None) -> int:
    v = body.get(key, default)
    if isinstance(v, str) and v.isdigit():
        v = int(v)
    if not isinstance(v, int) or isinstance(v, bool) or not lo <= v <= hi:
        raise BadRequest(f"{key} must be an integer {lo}..{hi}")
    return v


def _groups(body: dict) -> list[str]:
    g = body.get("groups", [])
    if not isinstance(g, list) or not all(isinstance(x, str) and x in software.PACKAGES for x in g):
        raise BadRequest(f"groups must be a subset of {sorted(software.PACKAGES)}")
    return g


def _name(v) -> str:
    try:
        return servers.check_name(v)
    except ValueError as e:
        raise BadRequest(str(e)) from None


def _running(name: str) -> None:
    if servers.api().get(f"/1.0/instances/{name}")["status"] != "Running":
        raise BadRequest(f"{name} is not running")


# ---------------------------------------------------------------- handlers
def h_overview(q, b):
    return lab.overview()


def h_settings_get(q, b):
    from dataclasses import asdict
    return asdict(config.load())


def h_settings_set(q, b):
    from dataclasses import asdict, fields
    s = config.load()
    for f in fields(config.Settings):
        if f.name in b:
            setattr(s, f.name, _int(b, f.name, -10**9, 10**9))
    try:
        config.save(s)
    except ValueError as e:
        raise BadRequest(str(e)) from None
    jobs.log("settings changed: " + json.dumps({k: b[k] for k in b if k in asdict(s)}))
    return asdict(s)


def h_create(q, b):
    s = config.load()
    name = _name(b.get("name"))
    version = b.get("version", "24.04")
    if version not in config.UBUNTU_IMAGES:
        raise BadRequest("version must be 22.04 or 24.04")
    ram = _int(b, "ram_mib", s.container_ram_min_mib, s.container_ram_max_mib, s.container_ram_mib)
    cpus = _int(b, "cpus", 1, 4, s.container_cpus)
    disk = _int(b, "disk_gib", 2, 32, s.container_disk_gib)
    groups = _groups(b) if "groups" in b else lab.BASE_GROUPS
    a = servers.api()
    ip = b.get("ip") or None
    if ip is not None:
        if not isinstance(ip, str):
            raise BadRequest("ip must be a string")
        ip = servers.check_ip(a, ip.strip())
    if any(i["name"] == name for i in limits.instances(a)):
        raise BadRequest(f"{name} already exists")
    limits.check_create(a, s, ram, cpus, disk)     # fail fast, before the job
    return {"job": jobs.submit(f"create {name}", name, lab.create, name, version, ram, cpus, disk, groups, ip)}


def h_action(q, b, name, action):
    name = _name(name)
    s = config.load()
    a = servers.api()
    if jobs.busy(name):
        raise BadRequest(f"{name}: another operation is running")
    if action == "start":
        servers.start(a, s, name)
    elif action == "stop":
        servers.stop(a, name, force=bool(b.get("force")))
    elif action == "restart":
        servers.restart(a, s, name)
    elif action == "reset":
        if b.get("confirm") != name:
            raise BadRequest("type the server name to confirm the reset")
        return {"job": jobs.submit(f"reset {name}", name, lab.reset, name)}
    elif action == "delete":
        if b.get("confirm") != name:
            raise BadRequest("type the server name to confirm the deletion")
        return {"job": jobs.submit(f"delete {name}", name, lab.delete, name, b["confirm"])}
    elif action == "limits":
        kw = {}
        if "ram_mib" in b:
            kw["ram_mib"] = _int(b, "ram_mib", s.container_ram_min_mib, s.container_ram_max_mib)
        if "cpus" in b:
            kw["cpus"] = _int(b, "cpus", 1, 4)
        if "disk_gib" in b:
            kw["disk_gib"] = _int(b, "disk_gib", 2, 32)
        return servers.set_limits(a, s, name, **kw)
    elif action == "ip":
        ip = b.get("ip")
        if not isinstance(ip, str):
            raise BadRequest("ip must be a string")
        servers.pin_ip(a, name, ip.strip())
    elif action == "install":
        _running(name)
        return {"job": jobs.submit(f"install on {name}", name, lab.install, name, _groups(b))}
    else:
        raise BadRequest("unknown action")
    jobs.log(f"{action} {name}", name)
    return servers.info(a, name)


def h_info(q, b, name):
    name = _name(name)
    a = servers.api()
    info = servers.info(a, name)
    if info["status"] == "Running":
        info.update(lab.services(name))
        info["ssh_command"] = " ".join(ssh.command(info["ip"])) if info["ip"] else None
    return info


def h_versions(q, b, name):
    name = _name(name)
    _running(name)
    return software.versions(servers.api(), name)


def h_ports(q, b, name):
    name = _name(name)
    _running(name)
    a = servers.api()
    try:
        ufw = ports.ufw_status(a, name)
    except Exception as e:  # noqa: BLE001
        ufw = f"ufw unavailable: {e}"
    return {"listening": ports.listening(a, name), "connections": ports.connections(a, name), "ufw": ufw}


def h_port_change(q, b, name, op):
    name = _name(name)
    _running(name)
    port = _int(b, "port", 1, 65535)
    proto = b.get("proto")
    if proto not in ports.PROTOS:
        raise BadRequest("proto must be tcp or udp")
    a = servers.api()
    if op == "open":
        ports.open_port(a, name, port, proto)
    elif op == "close":
        ports.close_port(a, name, port, proto)
    elif op == "probe":
        ip = servers.ipv4(a.state(name))
        ok = ports.probe_tcp(ip, port) if proto == "tcp" else ports.probe_udp(ip, port)
        return {"port": port, "proto": proto, "reachable_from_host": ok}
    else:
        raise BadRequest("unknown op")
    jobs.log(f"{op} {port}/{proto} on {name}", name)
    return {"ok": True}


def h_exec(q, b, name):
    name = _name(name)
    _running(name)
    argv = b.get("argv")
    if not isinstance(argv, list):
        raise BadRequest("argv must be a list of strings")
    try:
        rc, out, err = software.user_command(servers.api(), name, argv, timeout=120)
    except ValueError as e:
        raise BadRequest(str(e)) from None
    jobs.log(f"exec on {name}: {' '.join(argv)[:200]} -> {rc}", name)
    return {"rc": rc, "stdout": out[-20000:], "stderr": err[-20000:]}


def h_agent(q, b, name):
    name = _name(name)
    _running(name)
    return agent.inspect(servers.api(), name)


def h_agents(q, b):
    a = servers.api()
    out = []
    for inst in limits.instances(a):
        row = {"name": inst["name"], "status": inst["status"]}
        if inst["status"] == "Running" and not jobs.busy(inst["name"]):
            try:
                d = agent.inspect(a, inst["name"])
                row.update(health=d["health"], version=d.get("version"), installed=d["installed"],
                           service=d.get("service", {}), process=d.get("process", {}),
                           installed_at=d.get("installed_at"), disk_bytes=d.get("disk_bytes"),
                           central=d.get("config", {}).get("central_api_url"),
                           central_reachable=d.get("config", {}).get("central_reachable"),
                           events_pending=d.get("events_pending"))
            except Exception as e:  # noqa: BLE001
                row["error"] = str(e)
        out.append(row)
    return out


def h_agent_control(q, b, name, action):
    name = _name(name)
    _running(name)
    state = agent.control(servers.api(), name, action)
    jobs.log(f"agent {action} on {name} -> {state}", name)
    return {"state": state}


def h_agent_logs(q, b, name):
    name = _name(name)
    _running(name)
    lines = int(q.get("lines", ["200"])[0]) if q.get("lines", ["200"])[0].isdigit() else 0
    return {"text": agent.logs(servers.api(), name, lines, q.get("level", ["all"])[0],
                               q.get("since", [None])[0])}


def h_agent_module(q, b, name):
    name = _name(name)
    _running(name)
    enabled = b.get("enabled")
    if not isinstance(enabled, bool):
        raise BadRequest("enabled must be true or false")
    out = agent.set_module(servers.api(), name, b.get("module"), enabled)
    jobs.log(f"agent module {b.get('module')} {'on' if enabled else 'off'} on {name}", name)
    return {"output": out}


def h_agent_uninstall(q, b, name):
    name = _name(name)
    _running(name)
    if b.get("confirm") != name:
        raise BadRequest("type the server name to confirm the agent removal")

    def job(say):
        for line in agent.uninstall(servers.api(), name, b["confirm"]):
            say(line)
    return {"job": jobs.submit(f"remove agent from {name}", name, job)}


def h_job(q, b, job_id):
    if not re.fullmatch(r"[0-9a-f]{12}", job_id) or job_id not in jobs.JOBS:
        raise BadRequest("no such job")
    return jobs.JOBS[job_id]


def h_jobs(q, b):
    return sorted(jobs.JOBS.values(), key=lambda j: -j["started"])[:20]


def h_log(q, b):
    return list(jobs.LOG)[-300:]


N = r"([a-z][a-z0-9-]{1,30}[a-z0-9])"
ROUTES = [
    ("GET", r"/api/overview", h_overview),
    ("GET", r"/api/settings", h_settings_get),
    ("POST", r"/api/settings", h_settings_set),
    ("POST", r"/api/servers", h_create),
    ("GET", rf"/api/servers/{N}", h_info),
    ("GET", rf"/api/servers/{N}/versions", h_versions),
    ("GET", rf"/api/servers/{N}/ports", h_ports),
    ("POST", rf"/api/servers/{N}/ports/(open|close|probe)", h_port_change),
    ("POST", rf"/api/servers/{N}/exec", h_exec),
    ("POST", rf"/api/servers/{N}/(start|stop|restart|reset|delete|limits|install|ip)", h_action),
    ("GET", r"/api/agents", h_agents),
    ("GET", rf"/api/servers/{N}/agent", h_agent),
    ("GET", rf"/api/servers/{N}/agent/logs", h_agent_logs),
    ("POST", rf"/api/servers/{N}/agent/(start|stop|restart|enable|disable)", h_agent_control),
    ("POST", rf"/api/servers/{N}/agent/module", h_agent_module),
    ("POST", rf"/api/servers/{N}/agent/uninstall", h_agent_uninstall),
    ("GET", r"/api/jobs", h_jobs),
    ("GET", r"/api/jobs/([0-9a-f]{12})", h_job),
    ("GET", r"/api/log", h_log),
]
ROUTES = [(m, re.compile(p + r"$"), f) for m, p, f in ROUTES]


class Handler(BaseHTTPRequestHandler):
    server_version = "sglab"
    sys_version = ""

    def log_message(self, fmt, *args):  # quiet: no per-request noise
        pass

    def _send(self, code: int, body: bytes, ctype: str, extra: dict | None = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; script-src 'self'; style-src 'self'; style-src-attr 'unsafe-inline'; img-src 'self' data:; "
                         "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, obj) -> None:
        self._send(code, json.dumps(obj, default=str).encode(), "application/json")

    def _host_ok(self) -> bool:
        allowed = {f"127.0.0.1:{PORT}", f"localhost:{PORT}"}
        if self.headers.get("Host") not in allowed:
            return False
        origin = self.headers.get("Origin")
        return origin is None or origin in {f"http://{h}" for h in allowed}

    def _cookie_ok(self) -> bool:
        c = SimpleCookie(self.headers.get("Cookie") or "")
        v = c.get("sglab")
        return v is not None and hmac.compare_digest(v.value, TOKEN)

    def _dispatch(self, method: str) -> None:
        if not self._host_ok():
            return self._send(403, b"forbidden host/origin", "text/plain")
        url = urlsplit(self.path)
        if not url.path.startswith("/api/"):
            if method != "GET":
                return self._send(405, b"", "text/plain")
            return self._static(url)
        tok = self.headers.get("X-SGLab-Token", "")
        if not (self._cookie_ok() and hmac.compare_digest(tok, TOKEN)):
            return self._json(401, {"error": "not authorized: open the lab with its launcher"})
        body = {}
        if method == "POST":
            n = int(self.headers.get("Content-Length") or 0)
            if n > MAX_BODY:
                return self._json(413, {"error": "request too large"})
            if self.headers.get("Content-Type", "").split(";")[0] != "application/json":
                return self._json(415, {"error": "JSON only"})
            try:
                body = json.loads(self.rfile.read(n) or b"{}")
            except json.JSONDecodeError:
                return self._json(400, {"error": "bad JSON"})
            if not isinstance(body, dict):
                return self._json(400, {"error": "JSON object expected"})
        for m, rx, fn in ROUTES:
            mt = rx.match(url.path)
            if m == method and mt:
                try:
                    return self._json(200, fn(parse_qs(url.query), body, *mt.groups()))
                except (BadRequest, limits.LimitError, ValueError) as e:
                    return self._json(400, {"error": str(e)})
                except IncusError as e:
                    return self._json(502, {"error": f"Incus: {e}"})
                except Exception as e:  # noqa: BLE001
                    jobs.log(f"internal error: {e!r}", level="error")
                    return self._json(500, {"error": f"internal error: {e}"})
        return self._json(404, {"error": "no such API route"})

    def _static(self, url) -> None:
        q = parse_qs(url.query)
        if url.path == "/" and "t" in q:
            if not hmac.compare_digest(q["t"][0], TOKEN):
                return self._send(403, b"wrong token", "text/plain")
            return self._send(303, b"", "text/plain", {
                "Location": "/",
                "Set-Cookie": f"sglab={TOKEN}; HttpOnly; SameSite=Strict; Path=/"})
        files = {"/": ("index.html", "text/html; charset=utf-8"),
                 "/app.js": ("app.js", "text/javascript; charset=utf-8"),
                 "/style.css": ("style.css", "text/css; charset=utf-8")}
        if url.path not in files:
            return self._send(404, b"not found", "text/plain")
        if not self._cookie_ok():
            return self._send(401, "Откройте лабораторию через ярлык ServerGuard Agent Lab "
                              "(или python3 -m sglab.web --open).".encode(), "text/plain; charset=utf-8")
        fname, ctype = files[url.path]
        data = (STATIC / fname).read_bytes()
        if fname == "index.html":
            data = data.replace(b"__TOKEN__", TOKEN.encode())
        self._send(200, data, ctype)

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")


def main() -> None:
    global TOKEN
    TOKEN = load_token()
    srv = ThreadingHTTPServer((HOST, PORT), Handler)
    assert srv.server_address[0] == "127.0.0.1"
    url = f"http://127.0.0.1:{PORT}/?t={TOKEN}"
    print(f"ServerGuard Agent Lab UI on http://127.0.0.1:{PORT}", flush=True)
    if "--open" in sys.argv:
        import webbrowser
        webbrowser.open(url)
    if "--print-url" in sys.argv:
        print(url, flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
