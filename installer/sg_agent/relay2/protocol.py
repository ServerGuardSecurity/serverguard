"""Frames between agents (docs 3.6-3.7), always inside mutual TLS 1.3.

A frame is 4 bytes of length (big-endian) and that many bytes of JSON. These
types exist and no others; an unknown type, broken JSON or a frame above
MAX_FRAME ends the connection. There is nothing to run commands, move files
or open other connections: the relay is no tunnel.

    HELLO    both     protocol, config version, distance to Central, via
    EVENTS   client   up to MAX_BATCH envelopes
    CUSTODY  server   per event: stored / duplicate / loop / busy / rejected:<reason>
    RECEIPTS both     receipts of Central for agents behind the other side
    CONFIG   both     a newer trust list signed by Central
    PING     client   and PONG from the server: alive, distance, receipts follow
"""

from __future__ import annotations

import json
import ssl
import struct

MAX_FRAME = 256 * 1024
MAX_BATCH = 100
MAX_RECEIPTS = 50
TYPES = frozenset({"HELLO", "EVENTS", "CUSTODY", "RECEIPTS", "CONFIG", "PING", "PONG"})
HANDSHAKE_SECONDS = 5
IDLE_SECONDS = 30


class ProtocolError(ValueError):
    pass


def send(connection, kind: str, **fields) -> None:
    if kind not in TYPES:
        raise ProtocolError(f"unknown type {kind}")
    data = json.dumps({"type": kind, **fields}, separators=(",", ":")).encode()
    if len(data) > MAX_FRAME:
        raise ProtocolError("frame too large")
    connection.sendall(struct.pack(">I", len(data)) + data)


def _exactly(connection, size: int) -> bytes:
    data = b""
    while len(data) < size:
        chunk = connection.recv(size - len(data))
        if not chunk:
            raise ProtocolError("connection closed")
        data += chunk
    return data


def receive(connection, expected: set[str] | None = None) -> dict:
    (size,) = struct.unpack(">I", _exactly(connection, 4))
    if size > MAX_FRAME:
        raise ProtocolError("frame too large")
    try:
        message = json.loads(_exactly(connection, size))
    except (ValueError, RecursionError) as error:
        raise ProtocolError("not JSON") from error
    if not isinstance(message, dict) or message.get("type") not in TYPES:
        raise ProtocolError("unknown message")
    if expected is not None and message["type"] not in expected:
        raise ProtocolError(f"{message['type']} where {'/'.join(sorted(expected))} was expected")
    return message


def contexts(certificate: str, key: str, ca_pem: str) -> tuple[ssl.SSLContext, ssl.SSLContext]:
    """(server, client) contexts: TLS 1.3 only, both sides show a certificate of the Relay CA."""
    made = []
    for side in (ssl.PROTOCOL_TLS_SERVER, ssl.PROTOCOL_TLS_CLIENT):
        context = ssl.SSLContext(side)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.verify_mode = ssl.CERT_REQUIRED
        context.check_hostname = False  # the certificate names the agent, checked after the handshake
        context.load_verify_locations(cadata=ca_pem)
        context.load_cert_chain(certificate, key)
        made.append(context)
    return made[0], made[1]
