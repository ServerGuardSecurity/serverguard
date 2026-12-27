"""ServerGuard Agent inside a mini-server: inspection, service control, logs,
module switches and removal.

The agent is installed by the ServerGuard desktop app ("Загрузить и запустить
новый агент"), which needs an enrollment token from Central. The lab does not
change ~/serverguard; it only looks at what that installer put in place:

    /usr/local/lib/serverguard_agent.py         entry point started by systemd
    /usr/local/lib/sg_agent/                    package (core + modules)
    /etc/serverguard-agent/config.json          Central URL, agent token (secret)
    /etc/serverguard-agent/modules.json         module switches
    /var/lib/serverguard-agent/                 state (pending events, ...)
    /etc/systemd/system/serverguard-agent.service
"""
from __future__ import annotations

import json
import re

from .incus_api import Incus
from .software import run

UNIT = "serverguard-agent"
ENTRY = "/usr/local/lib/serverguard_agent.py"
PATHS = {
    "entry": ENTRY,
    "package": "/usr/local/lib/sg_agent",
    "config": "/etc/serverguard-agent",
    "state": "/var/lib/serverguard-agent",
    "unit": f"/etc/systemd/system/{UNIT}.service",
}
MODULE_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$")

# Runs inside the container with python3 (the agent needs it anyway). It only
# reads; secrets from config.json are reduced to "present / absent".
INSPECT = r'''
import json, os, re, socket, subprocess, time
from urllib.parse import urlsplit
P = __PATHS__
UNIT = __UNIT__
def sh(*a, t=20):
    try:
        r = subprocess.run(a, capture_output=True, text=True, timeout=t)
        return r.stdout
    except Exception as e:
        return ""
def size(p):
    total = 0
    if os.path.isfile(p):
        return os.path.getsize(p)
    for root, dirs, files in os.walk(p):
        for f in files:
            try: total += os.lstat(os.path.join(root, f)).st_size
            except OSError: pass
    return total
def mtime(p):
    try: return os.path.getmtime(p)
    except OSError: return None
out = {"paths": {}, "installed": os.path.exists(P["entry"]) and os.path.isdir(P["package"])}
for k, p in P.items():
    out["paths"][k] = {"path": p, "exists": os.path.exists(p), "bytes": size(p) if os.path.exists(p) else 0,
                       "mtime": mtime(p)}
out["disk_bytes"] = sum(v["bytes"] for v in out["paths"].values())
out["installed_at"] = mtime(P["entry"])
v = None
try:
    m = re.search(r'VERSION\s*=\s*["\']([^"\']+)', open(os.path.join(P["package"], "__init__.py")).read())
    v = m.group(1) if m else None
except OSError: pass
out["version"] = v
keys = ["ActiveState", "SubState", "UnitFileState", "MainPID", "ActiveEnterTimestamp",
        "ExecMainStartTimestamp", "InactiveEnterTimestamp", "NRestarts", "MemoryCurrent", "MemoryPeak",
        "CPUUsageNSec", "TasksCurrent", "Result"]
svc = {}
for line in sh("env", "TZ=UTC", "systemctl", "show", UNIT, "-p", ",".join(keys)).splitlines():
    k, _, val = line.partition("=")
    svc[k] = val
def epoch(v):
    from datetime import datetime, timezone
    try:
        return datetime.strptime(v.split(" ", 1)[1], "%Y-%m-%d %H:%M:%S %Z").replace(tzinfo=timezone.utc).timestamp()
    except (ValueError, IndexError):
        return None
for k in ("ActiveEnterTimestamp", "ExecMainStartTimestamp", "InactiveEnterTimestamp"):
    svc[k + "Epoch"] = epoch(svc.get(k, ""))
out["service"] = svc
pid = int(svc.get("MainPID") or 0)
proc = {}
if pid:
    try:
        for line in open(f"/proc/{pid}/status"):
            if line.startswith(("VmRSS", "VmHWM", "Threads")):
                k, val = line.split(":", 1); proc[k] = val.strip()
        proc["cmdline"] = open(f"/proc/{pid}/cmdline").read().replace("\0", " ").strip()
    except OSError: pass
out["process"] = proc
cfg = {}
try:
    raw = json.load(open(os.path.join(P["config"], "config.json")))
    url = raw.get("central_api_url", "")
    cfg = {"central_api_url": url, "enrolled": bool(raw.get("agent_token")),
           "enrollment_pending": bool(raw.get("enrollment_token")),
           "agent_token_since": raw.get("agent_token_since"),
           "certificate_pinned": any(k.startswith("certificate") and raw.get(k) for k in raw),
           "interval_seconds": raw.get("interval_seconds"), "security_scan_interval": raw.get("security_scan_interval"),
           "keys": sorted(k for k in raw if "token" not in k)}
    u = urlsplit(url)
    if u.hostname:
        t0 = time.time()
        try:
            socket.create_connection((u.hostname, u.port or 443), timeout=4).close()
            cfg["central_reachable"] = True
            cfg["central_connect_ms"] = round((time.time() - t0) * 1000)
        except OSError as e:
            cfg["central_reachable"] = False
            cfg["central_error"] = str(e)
except (OSError, ValueError):
    pass
out["config"] = cfg
try:
    out["switches"] = json.load(open(os.path.join(P["config"], "modules.json")))
except (OSError, ValueError):
    out["switches"] = {}
ev = None
queue = None
if out["installed"] and os.path.exists(os.path.join(P["state"], "outbox.sqlite3")):
    try:  # agents since the SQLite queue know best themselves
        queue = json.loads(sh("python3", P["entry"], "queue", "--json", t=30) or "null")
    except ValueError: pass
if isinstance(queue, dict):
    out["events_pending"] = queue.get("events", 0)
    out["events_queue"] = queue
else:
    try:
        ev = json.load(open(os.path.join(P["state"], "events.json")))
    except (OSError, ValueError): pass
    out["events_pending"] = len(ev) if isinstance(ev, list) else (len(ev.get("pending", [])) if isinstance(ev, dict) else 0)
mods = []
if out["installed"]:
    for line in sh("python3", P["entry"], "modules", t=30).splitlines():
        if line.strip():
            mods.append(line.rstrip())
out["modules"] = mods
log = sh("journalctl", "-u", UNIT, "--no-pager", "-o", "short-iso", "-n", "400")
hb = {"last_failure": None, "last_recovery": None, "last_enroll": None, "last_config": None, "warnings": 0}
for line in log.splitlines():
    ts = line.split(" ", 1)[0]
    if "heartbeat failed" in line: hb["last_failure"] = {"t": ts, "text": line.split("heartbeat failed:", 1)[-1].strip()}
    elif "heartbeat recovered" in line: hb["last_recovery"] = ts
    elif "Enrolled with Central" in line: hb["last_enroll"] = ts
    elif "Applied configuration" in line: hb["last_config"] = {"t": ts, "text": line.rsplit("|", 1)[-1].strip()}
    if "| WARNING" in line or "| ERROR" in line: hb["warnings"] += 1
out["heartbeat"] = hb
out["now"] = time.time()
print(json.dumps(out))
'''


def inspect(a: Incus, name: str) -> dict:
    code = INSPECT.replace("__PATHS__", json.dumps(PATHS)).replace("__UNIT__", repr(UNIT))
    rc, out, err = a.exec(name, ["python3", "-I", "-c", code], timeout=60)
    if rc != 0:
        if "No such file" in err or "not found" in err:
            return {"installed": False, "error": "python3 is not installed in this server"}
        raise RuntimeError(f"agent inspection failed: {(err or out).strip()[-300:]}")
    data = json.loads(out)
    hb = data["heartbeat"]
    svc = data["service"]
    failing = hb["last_failure"] and (not hb["last_recovery"] or hb["last_recovery"] < hb["last_failure"]["t"])
    data["health"] = (
        "not-installed" if not data["installed"] else
        "stopped" if svc.get("ActiveState") != "active" else
        "no-central" if data["config"].get("central_reachable") is False else
        "heartbeat-failing" if failing else
        "enrolling" if data["config"].get("enrollment_pending") else
        "ok")
    return data


def control(a: Incus, name: str, action: str) -> str:
    if action not in ("start", "stop", "restart", "enable", "disable"):
        raise ValueError("action must be start, stop, restart, enable or disable")
    run(a, name, ["systemctl", action, UNIT], timeout=60)
    return run(a, name, ["systemctl", "is-active", UNIT], check=False).strip()


def logs(a: Incus, name: str, lines: int = 200, level: str = "all", since: str | None = None) -> str:
    if not isinstance(lines, int) or not 10 <= lines <= 5000:
        raise ValueError("lines must be 10..5000")
    argv = ["journalctl", "-u", UNIT, "--no-pager", "-o", "short-iso", "-n", str(lines)]
    if level == "warnings":
        argv += ["-p", "warning"]
    elif level != "all":
        raise ValueError("level must be all or warnings")
    if since is not None:
        if since not in ("10min", "1h", "24h", "boot"):
            raise ValueError("since must be 10min, 1h, 24h or boot")
        argv += ["-b"] if since == "boot" else ["--since", {"10min": "-10min", "1h": "-1h", "24h": "-24h"}[since]]
    return run(a, name, argv, check=False)


def set_module(a: Incus, name: str, module: str, enabled: bool) -> str:
    if not isinstance(module, str) or not MODULE_RE.match(module) or len(module) > 100:
        raise ValueError("bad module name")
    return run(a, name, ["python3", ENTRY, "enable" if enabled else "disable", module])


def uninstall(a: Incus, name: str, confirm: str) -> list[str]:
    """Removes exactly the files the ServerGuard installer creates. The server
    record in Central is not touched: delete it there if it is no longer needed."""
    if confirm != name:
        raise ValueError("type the server name to confirm the agent removal")
    done = []
    run(a, name, ["systemctl", "disable", "--now", UNIT], check=False, timeout=60)
    done.append(f"service {UNIT} stopped and disabled")
    for key in ("unit", "entry", "package", "config", "state"):
        path = PATHS[key]
        run(a, name, ["rm", "-rf", "--one-file-system", "--", path])
        done.append(f"removed {path}")
    run(a, name, ["systemctl", "daemon-reload"])
    run(a, name, ["systemctl", "reset-failed", UNIT], check=False)
    return done
