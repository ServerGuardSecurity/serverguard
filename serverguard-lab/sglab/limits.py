"""Resource admission control.

Every create/start/resize goes through these checks first. They are on top of
the limits Incus enforces itself (project limits, cgroups, btrfs qgroups).

ENOSPC model: the btrfs pool lives in a *sparse* loop file on /. The file can
grow up to pool_size while / might be filled by other programs, and a loop
device whose backing file hits ENOSPC turns the btrfs read-only (or worse).
So we keep this invariant:

    free(/) - (pool_size - pool_used)  >=  host_disk_reserve

i.e. even if the pool grew to its full size right now, / keeps the reserve.
Pool creation is refused if the invariant can't hold from the start, and
create/start operations are refused if it is violated later (e.g. the user
filled / with downloads).
"""
from __future__ import annotations

import os
from dataclasses import dataclass

from .config import GIB, MIB, POOL, Settings
from .incus_api import Incus


class LimitError(RuntimeError):
    pass


def meminfo() -> dict[str, int]:
    out = {}
    with open("/proc/meminfo") as f:
        for line in f:
            k, v = line.split(":", 1)
            out[k] = int(v.split()[0]) * 1024
    return out


def root_free() -> int:
    st = os.statvfs("/")
    return st.f_bavail * st.f_frsize


def parse_size(value: str | None) -> int:
    if not value:
        return 0
    units = {"KiB": 1024, "MiB": MIB, "GiB": GIB, "TiB": 1024 * GIB,
             "kB": 1000, "MB": 10**6, "GB": 10**9, "B": 1}
    v = value.strip()
    for u in sorted(units, key=len, reverse=True):
        if v.endswith(u):
            return int(float(v[: -len(u)]) * units[u])
    return int(v)


@dataclass
class PoolSpace:
    total: int
    used: int


def pool_space(api: Incus) -> PoolSpace:
    r = api.get(f"/1.0/storage-pools/{POOL}/resources", project=False)
    return PoolSpace(total=r["space"]["total"], used=r["space"]["used"])


def disk_headroom(api: Incus, s: Settings) -> int:
    """Bytes / would have left beyond the reserve if the pool grew to full size."""
    p = pool_space(api)
    worst_growth = max(0, p.total - p.used)
    return root_free() - worst_growth - s.host_disk_reserve_gib * GIB


def check_pool_creation(s: Settings) -> None:
    need = s.pool_size_gib * GIB + s.host_disk_reserve_gib * GIB
    if root_free() < need:
        raise LimitError(f"/ has {root_free() / GIB:.1f} GiB free; a {s.pool_size_gib} GiB pool "
                         f"plus {s.host_disk_reserve_gib} GiB reserve needs {need / GIB:.1f} GiB")


def instances(api: Incus) -> list[dict]:
    return api.get("/1.0/instances?recursion=1") or []


def ram_limit(inst: dict) -> int:
    cfg = inst.get("expanded_config") or inst.get("config") or {}
    return parse_size(cfg.get("limits.memory"))


def check_disk(api: Incus, s: Settings, disk_gib: int, existing: list[dict]) -> None:
    if disk_headroom(api, s) < 0:
        raise LimitError("ENOSPC guard: free space on / no longer covers the pool's possible growth "
                         f"plus the {s.host_disk_reserve_gib} GiB reserve. Free some space on / first.")
    p = pool_space(api)
    allocated = sum(parse_size((i.get("expanded_devices") or {}).get("root", {}).get("size"))
                    for i in existing)
    if allocated + disk_gib * GIB > p.total:
        raise LimitError(f"pool {POOL}: {allocated / GIB:.0f} GiB already allocated of "
                         f"{p.total / GIB:.0f} GiB; {disk_gib} GiB more does not fit")


def check_create(api: Incus, s: Settings, ram_mib: int, cpus: int, disk_gib: int) -> None:
    if not s.container_ram_min_mib <= ram_mib <= s.container_ram_max_mib:
        raise LimitError(f"RAM must be {s.container_ram_min_mib}..{s.container_ram_max_mib} MiB")
    if not 1 <= cpus <= s.container_cpus * 4 or cpus > (os.cpu_count() or 1) // 2:
        raise LimitError("CPU count out of range")
    if not 2 <= disk_gib <= 32:
        raise LimitError("disk must be 2..32 GiB")
    check_disk(api, s, disk_gib, instances(api))


def check_start(api: Incus, s: Settings, name: str) -> None:
    all_inst = instances(api)
    target = next((i for i in all_inst if i["name"] == name), None)
    if target is None:
        raise LimitError(f"no such server: {name}")
    running = [i for i in all_inst if i["status"] == "Running" and i["name"] != name]
    if len(running) + 1 > s.max_running:
        raise LimitError(f"at most {s.max_running} servers may run at once")
    lab_ram = sum(ram_limit(i) for i in running) + ram_limit(target)
    if lab_ram > s.lab_ram_total_mib * MIB:
        raise LimitError(f"lab RAM limit {s.lab_ram_total_mib} MiB would be exceeded "
                         f"({lab_ram // MIB} MiB)")
    avail = meminfo()["MemAvailable"]
    if avail - ram_limit(target) < s.host_ram_reserve_mib * MIB:
        raise LimitError(f"host has {avail // MIB} MiB available; starting needs "
                         f"{ram_limit(target) // MIB} MiB and keeps {s.host_ram_reserve_mib} MiB reserve")
    if disk_headroom(api, s) < 0:
        raise LimitError("ENOSPC guard: not enough free space on / (see Settings → disk reserve)")
