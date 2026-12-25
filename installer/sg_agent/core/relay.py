"""Messages that reach Central through other agents.

A server that cannot reach Central asks a neighbour to pass a report on. The
neighbour tries itself and, if it cannot either, asks its own neighbours.

Every packet is one line of JSON over TCP:

* "mesh" proves that the sender belongs to this installation, so strangers
  are dropped before anything else happens;
* "mac" is made with the key only the reporting server and Central know: a
  neighbour can carry the report but not change or invent it;
* every hop adds its own entry, signed the same way, so Central knows the way.

The report holds no secrets: it travels unencrypted inside the network.
"""

from __future__ import annotations

import errno
import hashlib
import hmac
import json
import socket
import ssl
from urllib.parse import urlsplit

MAX_PACKET = 16 * 1024
MAX_HOPS = 4
CONNECT_SECONDS = 3
# Time for the whole chain; every hop keeps a part for its own answer.
BUDGET_SECONDS = 30
HOP_RESERVE_SECONDS = 4


def sign(key: str, value: object) -> str:
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hmac.new(bytes.fromhex(key), text.encode("ascii"), hashlib.sha256).hexdigest()


def verified(key: str, value: object, mac: object) -> bool:
    return isinstance(mac, str) and mac.isascii() and hmac.compare_digest(sign(key, value), mac)


def hop_entry(key: str, previous_mac: str, server: str, problem: dict | None) -> dict:
    entry = {"server": server, "problem": problem}
    return {**entry, "mac": sign(key, {**entry, "previous": previous_mac})}


def visited(packet: dict) -> set[str]:
    return {packet["report"]["server"], *(hop["server"] for hop in packet["hops"])}


def seal(mesh_key: str, body: dict) -> bytes:
    data = json.dumps({**body, "mesh": sign(mesh_key, body)}, separators=(",", ":")).encode() + b"\n"
    if len(data) > MAX_PACKET:
        raise ValueError("The relay packet is too large.")
    return data


def open_sealed(mesh_key: str, data: bytes) -> dict | None:
    """The content of a packet of this installation, or None."""
    try:
        body = json.loads(data)
        mac = body.pop("mesh")
    except (ValueError, KeyError, AttributeError, TypeError, RecursionError):
        return None
    return body if verified(mesh_key, body, mac) else None


def read_line(connection: socket.socket) -> bytes:
    data = b""
    while not data.endswith(b"\n") and len(data) <= MAX_PACKET:
        chunk = connection.recv(4096)
        if not chunk:
            break
        data += chunk
    return data if len(data) <= MAX_PACKET else b""


def ask(peer: dict, mesh_key: str, packet: dict, timeout: float) -> dict | None:
    """Hand the packet to a neighbour. None: it did not answer properly."""
    try:
        with socket.create_connection((peer["address"], int(peer["port"])), timeout=CONNECT_SECONDS) as connection:
            connection.settimeout(timeout)
            connection.sendall(seal(mesh_key, packet))
            answer = open_sealed(mesh_key, read_line(connection))
    except (OSError, ValueError, KeyError, TypeError):
        return None
    # An answer to another report must not count.
    return answer if answer and answer.get("id") == packet["report"]["id"] else None


def pass_on(config: dict, packet: dict, budget: float, clock) -> tuple[list[str] | None, list[dict]]:
    """Try the neighbours one after another.

    Returns (the servers the report went through, or None if nobody reached
    Central; what happened with each neighbour that was asked).
    """
    attempts: list[dict] = []
    if len(packet["hops"]) >= MAX_HOPS:
        return None, attempts
    deadline = clock() + budget
    for peer in config.get("peers", []):
        remaining = deadline - clock()
        if remaining < HOP_RESERVE_SECONDS:
            break
        if peer.get("id") in visited(packet):
            continue
        answer = ask(peer, config["mesh_key"], {**packet, "budget": remaining - HOP_RESERVE_SECONDS}, remaining)
        if answer is None:
            attempts.append({"server": peer.get("id"), "result": "no_answer"})
        elif answer.get("path"):
            return [str(item) for item in answer["path"]], attempts
        else:
            attempts.append({"server": peer.get("id"), "result": str(answer.get("result", "failed"))[:64]})
    return None, attempts


def diagnose(url: str, error: BaseException | None) -> dict:
    """Where the way to Central breaks: name, network, certificate or answer."""
    address = urlsplit(url)
    host, port = address.hostname or "", address.port or 443
    text = f"{type(error).__name__}: {error}"[:200] if error else ""
    try:
        socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError) as problem:
        return {"stage": "dns", "error": str(problem)[:200]}
    try:
        with socket.create_connection((host, port), timeout=CONNECT_SECONDS):
            pass
    except TimeoutError:
        return {"stage": "timeout", "error": text}
    except ConnectionRefusedError:
        return {"stage": "refused", "error": text}
    except OSError as problem:
        unreachable = problem.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH)
        return {"stage": "unreachable" if unreachable else "network", "error": str(problem)[:200]}
    reason = getattr(error, "reason", error)
    if isinstance(reason, ssl.SSLError):
        return {"stage": "certificate", "error": text}
    return {"stage": "no_response", "error": text}
