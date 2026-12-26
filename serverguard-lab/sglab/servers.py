"""Mini-server lifecycle. Every operation validates its input and goes through
the admission checks in limits.py before touching Incus."""
from __future__ import annotations

import ipaddress
import re
import time

from . import limits
from .config import GIB, MIB, POOL, PROJECT, UBUNTU_IMAGES, Settings
from .incus_api import Incus, IncusError

NAME_RE = re.compile(r"^[a-z][a-z0-9-]{1,30}[a-z0-9]$")
IMAGE_SERVER = "https://images.linuxcontainers.org"


def api() -> Incus:
    return Incus(project=PROJECT)


def check_name(name: str) -> str:
    if not isinstance(name, str) or not NAME_RE.match(name):
        raise ValueError("name: 3-32 chars, a-z 0-9 '-', starts with a letter")
    return name


# Static addresses: 10.77.0.10-10.77.0.199 for lab servers. The bridge itself is
# 10.77.0.1. Each server keeps its address (a DHCP reservation in Incus' dnsmasq)
# for its whole life, including resets.
NET = ipaddress.ip_network("10.77.0.0/24")
IP_FIRST, IP_LAST = ipaddress.ip_address("10.77.0.10"), ipaddress.ip_address("10.77.0.199")


def nic(ip: str) -> dict:
    return {"type": "nic", "network": "sglab0", "name": "eth0", "ipv4.address": ip}


def used_ips(a: Incus, exclude: str | None = None) -> set[str]:
    used = set()
    for inst in limits.instances(a):
        if inst["name"] == exclude:
            continue
        cfg = inst.get("config") or {}
        dev = (inst.get("expanded_devices") or {}).get("eth0", {})
        for v in (cfg.get("user.sglab.ip"), dev.get("ipv4.address")):
            if v:
                used.add(v)
        if inst["status"] == "Running":
            ip = ipv4(a.state(inst["name"]))
            if ip:
                used.add(ip)
    return used


def check_ip(a: Incus, ip: str, name: str | None = None) -> str:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        raise ValueError(f"bad IPv4 address: {ip!r}") from None
    if addr.version != 4 or addr not in NET or addr in (NET.network_address, NET.broadcast_address) \
            or str(addr) == "10.77.0.1":
        raise ValueError("IP must be inside 10.77.0.2-10.77.0.254 (10.77.0.1 is the bridge)")
    if str(addr) in used_ips(a, exclude=name):
        raise ValueError(f"{ip} is already used by another server")
    return str(addr)


def allocate_ip(a: Incus) -> str:
    used = used_ips(a)
    for n in range(int(IP_FIRST), int(IP_LAST) + 1):
        ip = str(ipaddress.ip_address(n))
        if ip not in used:
            return ip
    raise limits.LimitError("no free static IP left in 10.77.0.10-199")


def pin_ip(a: Incus, name: str, ip: str) -> None:
    """Give an existing server a fixed address. Applied on the next start (or
    restart) when the address changes; if it is the current one, nothing breaks."""
    check_name(name)
    ip = check_ip(a, ip, name)
    inst = a.get(f"/1.0/instances/{name}")
    a.request("PATCH", f"/1.0/instances/{name}", {
        "config": {**inst["config"], "user.sglab.ip": ip},
        "devices": {**inst["devices"], "eth0": nic(ip)},
    })


def create(a: Incus, s: Settings, name: str, version: str = "24.04", ram_mib: int | None = None,
           cpus: int | None = None, disk_gib: int | None = None, ip: str | None = None) -> dict:
    check_name(name)
    ip = check_ip(a, ip) if ip else allocate_ip(a)
    if version not in UBUNTU_IMAGES:
        raise ValueError(f"version must be one of {sorted(UBUNTU_IMAGES)}")
    ram_mib = ram_mib or s.container_ram_mib
    cpus = cpus or s.container_cpus
    disk_gib = disk_gib or s.container_disk_gib
    limits.check_create(a, s, ram_mib, cpus, disk_gib)
    a.request("POST", "/1.0/instances", {
        "name": name,
        "type": "container",
        "profiles": ["default"],
        # Image is downloaded once and cached; later servers of the same
        # version are btrfs snapshots of it (copy-on-write).
        "source": {"type": "image", "mode": "pull", "server": IMAGE_SERVER,
                   "protocol": "simplestreams", "alias": UBUNTU_IMAGES[version]},
        "config": {
            "limits.memory": f"{ram_mib}MiB",
            "limits.cpu": str(cpus),
            "user.sglab.version": version,
            "user.sglab.created": str(int(time.time())),
            "user.sglab.ip": ip,
        },
        "devices": {"root": {"type": "disk", "path": "/", "pool": POOL, "size": f"{disk_gib}GiB"},
                    "eth0": nic(ip)},
    }, timeout=900)
    return info(a, name)


def set_limits(a: Incus, s: Settings, name: str, ram_mib: int | None = None,
               cpus: int | None = None, disk_gib: int | None = None) -> dict:
    check_name(name)
    inst = a.get(f"/1.0/instances/{name}")
    patch: dict = {}
    if ram_mib is not None:
        if not s.container_ram_min_mib <= ram_mib <= s.container_ram_max_mib:
            raise limits.LimitError(f"RAM must be {s.container_ram_min_mib}..{s.container_ram_max_mib} MiB")
        if inst["status"] == "Running":
            others = [i for i in limits.instances(a) if i["status"] == "Running" and i["name"] != name]
            total = sum(limits.ram_limit(i) for i in others) + ram_mib * MIB
            if total > s.lab_ram_total_mib * MIB:
                raise limits.LimitError("lab RAM limit would be exceeded")
        patch.setdefault("config", {})["limits.memory"] = f"{ram_mib}MiB"
    if cpus is not None:
        if not 1 <= cpus <= 4:
            raise limits.LimitError("CPU must be 1..4")
        patch.setdefault("config", {})["limits.cpu"] = str(cpus)
    if disk_gib is not None:
        if not 2 <= disk_gib <= 32:
            raise limits.LimitError("disk must be 2..32 GiB")
        others = [i for i in limits.instances(a) if i["name"] != name]
        limits.check_disk(a, s, disk_gib, others)
        dev = dict(inst["devices"].get("root") or {"type": "disk", "path": "/", "pool": POOL})
        dev["size"] = f"{disk_gib}GiB"
        patch["devices"] = {**inst["devices"], "root": dev}
    if patch:
        if "config" in patch:
            patch["config"] = {**inst["config"], **patch["config"]}
        a.request("PATCH", f"/1.0/instances/{name}", patch)
    return info(a, name)


def start(a: Incus, s: Settings, name: str) -> None:
    check_name(name)
    limits.check_start(a, s, name)
    a.set_state(name, "start")


def stop(a: Incus, name: str, force: bool = False) -> None:
    a.set_state(check_name(name), "stop", force=force, timeout=30)


def restart(a: Incus, s: Settings, name: str) -> None:
    check_name(name)
    a.set_state(name, "restart", timeout=30)


def delete(a: Incus, name: str, confirm: str) -> None:
    """Deletes the container and its root volume. `confirm` must repeat the name."""
    check_name(name)
    if confirm != name:
        raise ValueError("deletion not confirmed: type the server name to confirm")
    inst = a.get(f"/1.0/instances/{name}")
    ips = {inst["config"].get("user.sglab.ip")}
    if inst["status"] == "Running":
        ips.add(ipv4(a.state(name)))
        a.set_state(name, "stop", force=True)
    a.request("DELETE", f"/1.0/instances/{name}")
    from . import ssh  # local import: ssh imports software, which is fine, but keep servers light
    for ip in ips:
        ssh.forget(ip)


def ipv4(state: dict) -> str | None:
    for nic, data in (state.get("network") or {}).items():
        if nic == "lo":
            continue
        for addr in data.get("addresses") or []:
            if addr.get("family") == "inet" and addr.get("scope") == "global":
                return addr["address"]
    return None


def wait_ip(a: Incus, name: str, timeout: float = 60) -> str:
    end = time.time() + timeout
    while time.time() < end:
        ip = ipv4(a.state(name))
        if ip:
            return ip
        time.sleep(1)
    raise IncusError(f"{name}: no IPv4 address after {timeout:.0f}s")


def info(a: Incus, name: str) -> dict:
    inst = a.get(f"/1.0/instances/{name}")
    st = a.state(name)
    cfg = inst.get("expanded_config") or {}
    root = (inst.get("expanded_devices") or {}).get("root", {})
    disk_used = ((st.get("disk") or {}).get("root") or {}).get("usage", 0)
    mem = st.get("memory") or {}
    return {
        "id": cfg.get("volatile.uuid"),
        "name": name,
        "version": cfg.get("user.sglab.version") or cfg.get("image.version"),
        "status": inst["status"],
        "ip": ipv4(st),
        "ram_limit_mib": limits.parse_size(cfg.get("limits.memory")) // MIB,
        "ram_used_mib": round(mem.get("usage", 0) / MIB, 1),
        "cpus": cfg.get("limits.cpu"),
        "disk_gib": limits.parse_size(root.get("size")) / GIB,
        "disk_used_mib": round(disk_used / MIB, 1),
        "processes": st.get("processes"),
    }
