"""Port management INSIDE a container (ss + UFW in the container's own netns).

Nothing here touches the host firewall or forwards ports: the lab project is
created with restricted.devices.proxy=block, so Incus itself refuses proxy
(port-forward) devices.
"""
from __future__ import annotations

import socket

from .incus_api import Incus
from .software import run

PROTOS = ("tcp", "udp")


def check_port(port: int, proto: str) -> tuple[int, str]:
    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("port must be 1..65535")
    if proto not in PROTOS:
        raise ValueError("proto must be tcp or udp")
    return port, proto


def _ss(a: Incus, name: str, flags: str) -> list[dict]:
    out = run(a, name, ["ss", "-H", flags])
    rows = []
    for line in out.splitlines():
        p = line.split()
        if len(p) < 5:
            continue
        rows.append({"proto": p[0], "state": p[1], "local": p[4], "peer": p[5] if len(p) > 5 else "",
                     "process": " ".join(p[6:]) if len(p) > 6 else ""})
    return rows


def listening(a: Incus, name: str) -> list[dict]:
    return _ss(a, name, "-tulnp")


def connections(a: Incus, name: str) -> list[dict]:
    return _ss(a, name, "-tunp")


def ufw_status(a: Incus, name: str) -> str:
    return run(a, name, ["ufw", "status", "verbose"])


def ufw_enable(a: Incus, name: str) -> None:
    # Keep SSH reachable before turning the firewall on.
    run(a, name, ["ufw", "default", "deny", "incoming"])
    run(a, name, ["ufw", "default", "allow", "outgoing"])
    run(a, name, ["ufw", "allow", "22/tcp"])
    run(a, name, ["ufw", "--force", "enable"])


def open_port(a: Incus, name: str, port: int, proto: str) -> None:
    port, proto = check_port(port, proto)
    run(a, name, ["ufw", "allow", f"{port}/{proto}"])


def close_port(a: Incus, name: str, port: int, proto: str) -> None:
    port, proto = check_port(port, proto)
    if (port, proto) == (22, "tcp"):
        raise ValueError("22/tcp keeps SSH access; close it from the container shell if you really mean it")
    run(a, name, ["ufw", "--force", "delete", "allow", f"{port}/{proto}"])


def probe_tcp(ip: str, port: int, timeout: float = 2.0) -> bool:
    """Real connect() from the host to the container."""
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def probe_udp(ip: str, port: int, timeout: float = 2.0) -> bool:
    """Sends a datagram and waits for an answer (needs an echoing service).
    UFW drops silently, so no answer = filtered or nothing listening."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        try:
            s.sendto(b"sglab-probe", (ip, port))
            data, _ = s.recvfrom(256)
            return data == b"sglab-probe"
        except OSError:
            return False
