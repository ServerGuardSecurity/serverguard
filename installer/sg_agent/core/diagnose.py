"""Where the way to Central breaks: name, network, certificate or answer.

Used by Agent Relay v2 (sg_agent/relay2/node.py): the cause travels to Central
in the node's relay_status, and Central shows it (event central_unreachable,
connection map). Standard library only.
"""

from __future__ import annotations

import errno
import socket
import ssl
from urllib.parse import urlsplit

CONNECT_SECONDS = 3
STAGES = ("dns", "timeout", "refused", "unreachable", "network", "certificate", "no_response")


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
