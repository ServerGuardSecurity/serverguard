"""High-level lab operations used by the web UI (and usable from scripts)."""
from __future__ import annotations

import json
import time

from . import config, limits, ports, servers, software, ssh
from .config import GIB, MIB
from .incus_api import Incus

BASE_GROUPS = ["python", "ssh", "ufw", "git", "net-tools"]
_cpu_prev: dict[str, tuple[float, int]] = {}


def provision(a: Incus, name: str, groups: list[str], say=print) -> None:
    say(f"installing: {', '.join(groups)}")
    pk = software.install(a, name, groups)
    say(f"installed {len(pk)} packages")
    if "ssh" in groups:
        ssh.setup(a, name)
        say("ssh: key installed, password login disabled")
    if "ufw" in groups:
        ports.ufw_enable(a, name)
        say("ufw: enabled (deny incoming, allow 22/tcp)")
    cfg = a.get(f"/1.0/instances/{name}")["config"]
    done = sorted(set(json.loads(cfg.get("user.sglab.provision", "[]"))) | set(groups))
    a.request("PATCH", f"/1.0/instances/{name}", {"config": {"user.sglab.provision": json.dumps(done)}})


def create(say, name: str, version: str, ram: int, cpus: int, disk: int, groups: list[str],
           ip: str | None = None) -> dict:
    s = config.load()
    a = servers.api()
    say(f"creating {name}: Ubuntu {version}, {ram} MiB, {cpus} CPU, {disk} GiB")
    servers.create(a, s, name, version, ram, cpus, disk, ip)
    say(f"static IP {a.get(f'/1.0/instances/{name}')['config']['user.sglab.ip']}")
    say("starting")
    servers.start(a, s, name)
    ip = servers.wait_ip(a, name)
    say(f"IPv4 {ip}")
    _wait_network(a, name)
    if groups:
        provision(a, name, groups, say)
    return servers.info(a, name)


def _wait_network(a: Incus, name: str, timeout: float = 60) -> None:
    end = time.time() + timeout
    while time.time() < end:
        rc, out, _ = a.exec(name, ["systemctl", "is-system-running"], timeout=20)
        if out.strip() in ("running", "degraded"):
            return
        time.sleep(1)


def _host_keys(a: Incus, name: str) -> dict[str, bytes]:
    rc, out, _ = a.exec(name, ["sh", "-c", "ls /etc/ssh/ssh_host_*_key /etc/ssh/ssh_host_*_key.pub 2>/dev/null"])
    return {path: a.pull_file(name, path) for path in out.split() if path.startswith("/etc/ssh/ssh_host_")}


def _restore_host_keys(a: Incus, name: str, keys: dict[str, bytes]) -> None:
    for path, data in keys.items():
        a.push_file(name, path, data, mode=0o644 if path.endswith(".pub") else 0o600)


def reset(say, name: str) -> dict:
    """Return a server to a clean state: delete it and recreate it from the
    cached image with the same name, IP, version, limits and software groups.
    The SSH host keys are carried over (in memory only), so SSH clients such as
    ServerGuard do not see a "host key changed" error. Nothing is downloaded
    again and no snapshot is kept."""
    s = config.load()
    a = servers.api()
    inst = a.get(f"/1.0/instances/{name}")
    cfg = inst["config"]
    version = cfg.get("user.sglab.version", "24.04")
    ram = limits.parse_size(cfg.get("limits.memory")) // MIB or s.container_ram_mib
    cpus = int(cfg.get("limits.cpu") or s.container_cpus)
    disk = int(limits.parse_size((inst["devices"].get("root") or {}).get("size")) // GIB or s.container_disk_gib)
    groups = json.loads(cfg.get("user.sglab.provision", "[]"))
    was_running = inst["status"] == "Running"
    ip = cfg.get("user.sglab.ip") or (servers.ipv4(a.state(name)) if was_running else None)
    keys = {}
    if was_running and "ssh" in groups:
        keys = _host_keys(a, name)
        say(f"saved {len(keys)} SSH host key files")
    say(f"reset {name}: deleting (Ubuntu {version}, {ram} MiB, {cpus} CPU, {disk} GiB, IP {ip}, {groups})")
    servers.delete(a, name, confirm=name)
    servers.create(a, s, name, version, ram, cpus, disk, ip)
    say(f"recreated from cached image, IP {a.get(f'/1.0/instances/{name}')['config']['user.sglab.ip']}")
    if groups or was_running:
        servers.start(a, s, name)
        say(f"IPv4 {servers.wait_ip(a, name)}")
        _wait_network(a, name)
    if groups:
        provision(a, name, groups, say)
    if keys:
        _restore_host_keys(a, name, keys)
        software.run(a, name, ["systemctl", "restart", "ssh"])
        say("SSH host keys restored")
    else:
        ssh.forget(ip)
    if not was_running:
        servers.stop(a, name)
    return servers.info(a, name)


def delete(say, name: str, confirm: str) -> None:
    a = servers.api()
    ip = servers.ipv4(a.state(name))
    servers.delete(a, name, confirm)
    ssh.forget(ip)
    say(f"{name} deleted with its disk")


def install(say, name: str, groups: list[str]) -> None:
    provision(servers.api(), name, groups, say)


# -- monitoring (on demand only; nothing runs when the UI is closed) -------
def overview() -> dict:
    s = config.load()
    a = servers.api()
    m = limits.meminfo()
    pool = limits.pool_space(a)
    rows = []
    alloc_ram = used_ram = alloc_disk = 0
    for inst in limits.instances(a):
        name = inst["name"]
        st = a.state(name)
        cfg = inst.get("expanded_config") or {}
        root = (inst.get("expanded_devices") or {}).get("root", {})
        ram_lim = limits.parse_size(cfg.get("limits.memory"))
        mem = (st.get("memory") or {}).get("usage", 0)
        disk_lim = limits.parse_size(root.get("size"))
        disk_used = ((st.get("disk") or {}).get("root") or {}).get("usage", 0)
        cpu_ns = (st.get("cpu") or {}).get("usage", 0)
        now = time.time()
        cpu_pct = None
        if name in _cpu_prev and inst["status"] == "Running":
            t0, c0 = _cpu_prev[name]
            if now > t0 and cpu_ns >= c0:
                cpu_pct = round((cpu_ns - c0) / 1e9 / (now - t0) * 100, 1)
        _cpu_prev[name] = (now, cpu_ns)
        net = (st.get("network") or {}).get("eth0", {}).get("counters", {})
        alloc_disk += disk_lim
        if inst["status"] == "Running":
            alloc_ram += ram_lim
            used_ram += mem
        rows.append({
            "id": cfg.get("volatile.uuid", "")[:8], "name": name, "status": inst["status"],
            "version": cfg.get("user.sglab.version"), "ip": servers.ipv4(st),
            "ip_fixed": cfg.get("user.sglab.ip"),
            "ram_limit_mib": ram_lim // MIB, "ram_used_mib": round(mem / MIB, 1),
            "ram_free_mib": round((ram_lim - mem) / MIB, 1) if inst["status"] == "Running" else None,
            "cpus": cfg.get("limits.cpu"), "cpu_pct": cpu_pct,
            "disk_gib": disk_lim / GIB, "disk_used_mib": round(disk_used / MIB, 1),
            "net_rx_mib": round(net.get("bytes_received", 0) / MIB, 2),
            "net_tx_mib": round(net.get("bytes_sent", 0) / MIB, 2),
            "processes": st.get("processes") if inst["status"] == "Running" else None,
            "uptime_s": _uptime(inst, st),
            "provision": json.loads(cfg.get("user.sglab.provision", "[]")),
        })
    return {
        "servers": rows,
        "lab": {
            "running": sum(r["status"] == "Running" for r in rows), "max_running": s.max_running,
            "ram_allocated_mib": alloc_ram // MIB, "ram_used_mib": round(used_ram / MIB, 1),
            "lab_ram_limit_mib": s.lab_ram_total_mib,
            "host_mem_total_mib": m["MemTotal"] // MIB, "host_mem_avail_mib": m["MemAvailable"] // MIB,
            "host_ram_reserve_mib": s.host_ram_reserve_mib,
            "disk_allocated_gib": round(alloc_disk / GIB, 1),
            "pool_used_mib": pool.used // MIB, "pool_total_gib": round(pool.total / GIB, 1),
            "root_free_gib": round(limits.root_free() / GIB, 1),
            "disk_headroom_gib": round(limits.disk_headroom(a, s) / GIB, 1),
        },
    }


def _uptime(inst: dict, st: dict) -> int | None:
    if inst["status"] != "Running":
        return None
    try:
        from datetime import datetime
        t = datetime.fromisoformat((inst.get("last_used_at") or "").replace("Z", "+00:00"))
        return int(time.time() - t.timestamp())
    except ValueError:
        return None


def services(name: str) -> dict:
    """SSH / agent state; one exec per call."""
    a = servers.api()
    rc, out, _ = a.exec(name, ["systemctl", "is-active", "ssh", "serverguard-agent"], timeout=15)
    states = (out.split() + ["unknown", "unknown"])[:2]
    return {"ssh": states[0], "agent": states[1]}
