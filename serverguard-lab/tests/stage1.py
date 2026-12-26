#!/usr/bin/env python3
"""Stage 1 acceptance test: one container, full lifecycle, real network tests.

    python3 tests/stage1.py [--keep]
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sglab import config, limits, ports, servers, software, ssh  # noqa: E402
from sglab.config import GIB, MIB  # noqa: E402

NAME = "sgl-test1"
RESULTS: list[tuple[str, bool, str]] = []


def check(title: str, cond: bool, detail: str = "") -> bool:
    RESULTS.append((title, bool(cond), detail))
    print(f"  [{'OK' if cond else 'FAIL'}] {title}{' — ' + detail if detail else ''}", flush=True)
    return cond


def host_snapshot(a) -> dict:
    m = limits.meminfo()
    p = limits.pool_space(a)
    return {"mem_avail_mib": m["MemAvailable"] // MIB, "root_free_gib": round(limits.root_free() / GIB, 2),
            "pool_used_mib": p.used // MIB, "pool_total_gib": p.total / GIB}


def ex(a, argv, **kw):
    return software.run(a, NAME, argv, **kw)


def main() -> int:
    keep = "--keep" in sys.argv
    s = config.load()
    a = servers.api()
    if any(i["name"] == NAME for i in limits.instances(a)):
        print(f"removing leftover {NAME}")
        servers.delete(a, NAME, confirm=NAME)
    before = host_snapshot(a)
    print("host before:", before)

    print("== admission checks")
    for bad, why in (({"ram_mib": 256}, "RAM < 512"), ({"ram_mib": 2048}, "RAM > 1 GiB"),
                     ({"disk_gib": 100}, "disk > 32 GiB")):
        try:
            servers.create(a, s, NAME, **bad)
            check(f"refuse {why}", False, "was created!")
        except (limits.LimitError, ValueError) as e:
            check(f"refuse {why}", True, str(e))
    for bad in ("Bad Name", "a", "x;rm -rf /", "../etc"):
        try:
            servers.check_name(bad)
            check(f"refuse name {bad!r}", False)
        except ValueError:
            check(f"refuse name {bad!r}", True)

    print("== create (Ubuntu 24.04, 512 MiB, 1 CPU, 4 GiB)")
    t = time.time()
    servers.create(a, s, NAME, "24.04")
    check("created", True, f"{time.time() - t:.0f}s")
    after_create = host_snapshot(a)
    print("  host:", after_create)

    print("== start / limits")
    servers.start(a, s, NAME)
    ip = servers.wait_ip(a, NAME)
    check("running with IPv4", ip.startswith("10.77.0."), ip)
    check("unprivileged (idmap)", "volatile.idmap.current" in a.get(f"/1.0/instances/{NAME}")["config"])
    mem_total = int(ex(a, ["awk", "/MemTotal/{print $2}", "/proc/meminfo"]).strip()) // 1024
    check("RAM limit visible inside (lxcfs)", 500 <= mem_total <= 512, f"MemTotal={mem_total} MiB")
    check("CPU limit", ex(a, ["nproc"]).strip() == "1", "nproc=" + ex(a, ["nproc"]).strip())
    # btrfs qgroup quotas are not reflected by df inside the container (it
    # shows the pool size), so test the quota by writing past it: shrink the
    # root quota to 1 GiB, write 1100 MiB of random data, restore 4 GiB.
    root = a.get(f"/1.0/instances/{NAME}")["expanded_devices"]["root"]
    check("root quota configured", root.get("size") == "4GiB", f"size={root.get('size')} pool={root.get('pool')}")
    a.request("PATCH", f"/1.0/instances/{NAME}", {"devices": {"root": {**root, "size": "1GiB"}}})
    try:
        rc, out, err = a.exec(NAME, ["dd", "if=/dev/urandom", "of=/root/fill", "bs=1M", "count=1100",
                                     "status=none"], timeout=120)
    except Exception as e:  # noqa: BLE001 — Incus keeps exec output on the same quota
        rc, err = 1, str(e)
    # stderr is often empty here: Incus cannot write it to the full volume.
    servers.set_limits(a, s, NAME, disk_gib=4)
    written = int(ex(a, ["stat", "-c", "%s", "/root/fill"]).strip() or 0) // MIB
    check("write past disk quota is refused", rc != 0 and written < 1024,
          f"dd rc={rc}, written {written} of 1100 MiB")
    ex(a, ["rm", "-f", "/root/fill"])
    check("disk quota restored to 4 GiB",
          a.get(f"/1.0/instances/{NAME}")["expanded_devices"]["root"]["size"] == "4GiB")
    check("kernel is the host's", ex(a, ["uname", "-r"]).strip() == __import__("os").uname().release,
          ex(a, ["uname", "-r"]).strip())

    print("== stop / start")
    servers.stop(a, NAME)
    check("stopped", servers.info(a, NAME)["status"] == "Stopped")
    servers.start(a, s, NAME)
    ip = servers.wait_ip(a, NAME)
    check("started again", servers.info(a, NAME)["status"] == "Running", ip)

    print("== software: python, venv, pip, ssh, ufw, git")
    t = time.time()
    pk = software.install(a, NAME, ["python", "ssh", "ufw", "git", "net-tools"])
    check("apt install", True, f"{len(pk)} packages, {time.time() - t:.0f}s")
    v = software.versions(a, NAME)
    for k, val in v.items():
        check(f"version {k}", val is not None, val or "missing")
    ex(a, ["python3", "-m", "venv", "/opt/venv-test"])
    check("venv works", "pip" in ex(a, ["/opt/venv-test/bin/pip", "--version"]))
    ex(a, ["rm", "-rf", "/opt/venv-test"])

    print("== RAM enforcement (try to allocate 800 MiB with 512 MiB limit)")
    mmax = ex(a, ["cat", "/sys/fs/cgroup/memory.max"]).strip()
    check("cgroup memory.max = 512 MiB", mmax == str(512 * MIB), mmax)
    # Allocate 800 MiB and report peak RAM (memory.peak) of the container's
    # cgroup: RAM must never exceed the limit; the rest is either reclaimed to
    # swap or the process is OOM-killed.
    rc, out, err = a.exec(NAME, ["python3", "-c",
                                 "b=[bytearray(50*2**20) for _ in range(16)]\n"
                                 "for x in b: x[::4096]=b'\\1'*len(x[::4096])\nprint('allocated')"], timeout=120)
    peak = ex(a, ["sh", "-c", "cat /sys/fs/cgroup/memory.peak 2>/dev/null || echo 0"]).strip()
    swap = ex(a, ["sh", "-c", "cat /sys/fs/cgroup/memory.swap.current 2>/dev/null || echo 0"]).strip()
    check("RAM never above limit", 0 < int(peak) <= 512 * MIB,
          f"rc={rc}, peak={int(peak) // MIB} MiB, swap now={int(swap) // MIB} MiB, "
          f"{'OOM-killed' if rc != 0 else 'excess went to swap'}")
    check("container survived", servers.info(a, NAME)["status"] == "Running")

    print("== resize RAM 512 -> 1024 -> 512 (live)")
    servers.set_limits(a, s, NAME, ram_mib=1024)
    time.sleep(1)
    mt = int(ex(a, ["awk", "/MemTotal/{print $2}", "/proc/meminfo"]).strip()) // 1024
    check("RAM 1024 MiB applied", 1000 <= mt <= 1024, f"MemTotal={mt}")
    try:
        servers.set_limits(a, s, NAME, ram_mib=1536)
        check("refuse 1536 MiB", False)
    except limits.LimitError as e:
        check("refuse 1536 MiB", True, str(e))
    servers.set_limits(a, s, NAME, ram_mib=512)

    print("== SSH")
    ssh.setup(a, NAME)
    out = ssh.test(ip)
    check("ssh root@ip with lab key", "Ubuntu" in out, out.replace("\n", " | "))
    pa = ex(a, ["sshd", "-T"])
    check("password auth disabled", "passwordauthentication no" in pa)

    print("== UFW inside unprivileged container + real TCP/UDP tests from host")
    ex(a, ["systemd-run", "--unit=sgl-tcp", "python3", "-m", "http.server", "18080"])
    ex(a, ["systemd-run", "--unit=sgl-udp", "python3", "-c",
           "import socket\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\ns.bind(('0.0.0.0',19090))\n"
           "while True:\n d,a=s.recvfrom(256); s.sendto(d,a)"])
    time.sleep(1.5)
    lst = ports.listening(a, NAME)
    check("ss sees tcp 18080", any(r["proto"] == "tcp" and r["local"].endswith(":18080") for r in lst))
    check("ss sees udp 19090", any(r["proto"] == "udp" and r["local"].endswith(":19090") for r in lst))
    check("before UFW: tcp reachable", ports.probe_tcp(ip, 18080))
    check("before UFW: udp reachable", ports.probe_udp(ip, 19090))
    ports.ufw_enable(a, NAME)
    st = ports.ufw_status(a, NAME)
    check("ufw active in container", "Status: active" in st)
    check("ufw on: tcp 18080 blocked", not ports.probe_tcp(ip, 18080))
    check("ufw on: udp 19090 blocked", not ports.probe_udp(ip, 19090))
    check("ufw on: ssh 22 still open", ports.probe_tcp(ip, 22))
    ports.open_port(a, NAME, 18080, "tcp")
    ports.open_port(a, NAME, 19090, "udp")
    check("allow 18080/tcp -> reachable", ports.probe_tcp(ip, 18080))
    check("allow 19090/udp -> reachable", ports.probe_udp(ip, 19090))
    check("udp rule does not open tcp 19090", not ports.probe_tcp(ip, 19090))
    ports.close_port(a, NAME, 18080, "tcp")
    ports.close_port(a, NAME, 19090, "udp")
    check("delete 18080/tcp -> blocked", not ports.probe_tcp(ip, 18080))
    check("delete 19090/udp -> blocked", not ports.probe_udp(ip, 19090))
    try:
        ports.close_port(a, NAME, 22, "tcp")
        check("refuse closing 22/tcp", False)
    except ValueError:
        check("refuse closing 22/tcp", True)
    conns = ports.connections(a, NAME)
    check("connections listed", isinstance(conns, list), f"{len(conns)} sockets")
    try:
        a.request("PATCH", f"/1.0/instances/{NAME}", {"devices": {"fwd": {
            "type": "proxy", "listen": "tcp:0.0.0.0:18080", "connect": "tcp:127.0.0.1:18080"}}})
        check("Incus refuses port-forward to host", False, "proxy device accepted!")
    except Exception as e:
        check("Incus refuses port-forward to host", True, str(e)[:90])
    try:
        a.request("PATCH", f"/1.0/instances/{NAME}", {"config": {"security.privileged": "true"}})
        check("Incus refuses privileged container", False)
    except Exception as e:
        check("Incus refuses privileged container", True, str(e)[:90])

    info = servers.info(a, NAME)
    print("  server:", json.dumps(info))
    running = host_snapshot(a)
    print("  host while running:", running)

    if keep:
        print("--keep: container left in place")
    else:
        print("== delete")
        try:
            servers.delete(a, NAME, confirm="wrong")
            check("delete without confirmation refused", False)
        except ValueError:
            check("delete without confirmation refused", True)
        servers.delete(a, NAME, confirm=NAME)
        ssh.forget(ip)
        names = [i["name"] for i in limits.instances(a)]
        check("deleted", NAME not in names)
        time.sleep(2)
        final = host_snapshot(a)
        print("  host after delete:", final)

    failed = [r for r in RESULTS if not r[1]]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
