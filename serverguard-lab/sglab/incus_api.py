"""Minimal Incus REST client over the local unix socket.

Only the standard library. No shell is ever involved: every request is an
HTTP call to the Incus daemon, and commands inside containers are passed as
argv lists to the exec API (no /bin/sh -c on the host).
"""
from __future__ import annotations

import http.client
import json
import os
import socket
import ssl
import time
import urllib.parse
from typing import Any

SOCKET_PATHS = ("/var/lib/incus/unix.socket", "/run/incus/unix.socket")
HTTPS_HOST, HTTPS_PORT = "127.0.0.1", 8443
LAB_DATA = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")
CLIENT_CERT = os.path.join(LAB_DATA, "incus-client.crt")
CLIENT_KEY = os.path.join(LAB_DATA, "incus-client.key")
SERVER_CERT = os.path.join(LAB_DATA, "incus-server.crt")   # pinned on first use


class IncusError(RuntimeError):
    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


class _UnixConnection(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float):
        super().__init__("incus", timeout=timeout)
        self._path = path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._path)
        self.sock = sock


def _tls_context() -> ssl.SSLContext:
    if not os.path.exists(SERVER_CERT):
        # Trust on first use, from the local daemon's own certificate file
        # (world-readable), not from the network.
        with open("/var/lib/incus/server.crt", "rb") as src:
            data = src.read()
        fd = os.open(SERVER_CERT, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as dst:
            dst.write(data)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = False          # self-signed, pinned below instead
    ctx.load_verify_locations(SERVER_CERT)
    ctx.load_cert_chain(CLIENT_CERT, CLIENT_KEY)
    return ctx


def socket_path() -> str:
    for path in SOCKET_PATHS:
        if os.path.exists(path):
            return path
    raise IncusError("Incus socket not found: is incus-base installed and running?")


# The sglab project allows low-level keys only so that the profile can carry the
# AppArmor signal rule (see scripts/04-apparmor-signals.sh). The lab itself must
# never set such keys: this guard refuses them in every request it sends.
FORBIDDEN_PREFIXES = ("raw.", "security.", "linux.", "boot.host_shutdown")
READ_ONLY_PATHS = ("/1.0/profiles", "/1.0/projects", "/1.0/networks", "/1.0/storage-pools", "/1.0/certificates")


def guard_body(method: str, url: str, body) -> None:
    path = url.split("?", 1)[0]
    if method != "GET" and path.startswith(READ_ONLY_PATHS):
        raise IncusError(f"the lab is not allowed to change {path}")
    if not isinstance(body, dict):
        return
    for key in body.get("config") or {}:
        if key.startswith(FORBIDDEN_PREFIXES):
            raise IncusError(f"the lab refuses to set low-level key {key!r}")
    for dev in (body.get("devices") or {}).values():
        if not isinstance(dev, dict):
            continue
        if dev.get("type") not in ("disk", "nic"):
            raise IncusError(f"the lab refuses device type {dev.get('type')!r}")
        if dev.get("type") == "disk" and (dev.get("source") or dev.get("path") != "/"):
            raise IncusError("the lab refuses extra disks and host path mounts")
        if dev.get("type") == "nic" and dev.get("network") != "sglab0":
            raise IncusError("the lab only attaches servers to sglab0")


class Incus:
    def __init__(self, project: str = "default", timeout: float = 30.0):
        self.project = project
        self.timeout = timeout
        # Prefer the restricted loopback HTTPS endpoint (client cert valid
        # only for project sglab); fall back to the unix socket for admins.
        self.path = None
        self.ctx = None
        if os.path.exists(CLIENT_KEY):
            self.ctx = _tls_context()
        else:
            self.path = socket_path()

    def _conn(self, timeout: float) -> http.client.HTTPConnection:
        if self.ctx is not None:
            return http.client.HTTPSConnection(HTTPS_HOST, HTTPS_PORT, timeout=timeout, context=self.ctx)
        return _UnixConnection(self.path, timeout)

    # -- low level -------------------------------------------------------
    def request(self, method: str, url: str, body: Any = None, *, project: bool = True,
                raw: bool = False, timeout: float | None = None,
                headers: dict | None = None) -> Any:
        if project and self.project:
            sep = "&" if "?" in url else "?"
            url = f"{url}{sep}project={urllib.parse.quote(self.project)}"
        guard_body(method, url, body)
        conn = self._conn(timeout or self.timeout)
        hdrs = dict(headers or {})
        payload = None
        if body is not None:
            if isinstance(body, (bytes, bytearray)):
                payload = bytes(body)
            else:
                payload = json.dumps(body).encode()
                hdrs.setdefault("Content-Type", "application/json")
        try:
            conn.request(method, url, body=payload, headers=hdrs)
            resp = conn.getresponse()
            data = resp.read()
        finally:
            conn.close()
        if raw:
            if resp.status >= 400:
                raise IncusError(f"{method} {url}: HTTP {resp.status}", resp.status)
            return data
        doc = json.loads(data or b"{}")
        if doc.get("type") == "error" or resp.status >= 400:
            raise IncusError(doc.get("error") or f"HTTP {resp.status}", doc.get("error_code") or resp.status)
        if doc.get("type") == "async":
            return self.wait(doc["operation"])
        return doc.get("metadata")

    def wait(self, operation: str, timeout: float = 900) -> Any:
        op_id = operation.rsplit("/", 1)[-1]
        meta = self.request("GET", f"/1.0/operations/{op_id}/wait?timeout={int(timeout)}",
                            project=False, timeout=timeout + 10)
        if meta.get("status_code") != 200:
            raise IncusError(meta.get("err") or meta.get("status") or "operation failed")
        return meta

    def get(self, url: str, **kw) -> Any:
        return self.request("GET", url, **kw)

    # -- helpers ---------------------------------------------------------
    def exec(self, name: str, argv: list[str], *, timeout: float = 600,
             env: dict | None = None, stdin: bytes | None = None) -> tuple[int, str, str]:
        """Run argv inside container `name`. Returns (exit code, stdout, stderr).

        Output is captured by Incus into log files that we read back, so no
        websocket handling is needed.
        """
        if not argv or not all(isinstance(a, str) for a in argv):
            raise ValueError("argv must be a non-empty list of strings")
        body = {
            "command": argv,
            "environment": {"DEBIAN_FRONTEND": "noninteractive", "LANG": "C.UTF-8",
                            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                            **(env or {})},
            "wait-for-websocket": False,
            "record-output": True,
            "interactive": False,
        }
        if stdin is not None:
            # Incus exec without websockets has no stdin: push it as a file.
            tmp = f"/run/sglab-stdin-{int(time.time() * 1000)}"
            self.push_file(name, tmp, stdin, mode=0o600)
            body["command"] = ["sh", "-c", 'exec "$@" < "$SGLAB_STDIN"; ', "sglab", *argv]
            body["environment"]["SGLAB_STDIN"] = tmp
        meta = self.request("POST", f"/1.0/instances/{name}/exec", body, timeout=timeout + 10)
        md = meta.get("metadata") or {}
        rc = int(md.get("return", -1))
        out = err = ""
        output = md.get("output") or {}
        for fd, url in output.items():
            text = self.request("GET", url, raw=True).decode(errors="replace")
            self.request("DELETE", url, raw=True)
            if fd == "1":
                out = text
            elif fd == "2":
                err = text
        return rc, out, err

    def push_file(self, name: str, path: str, data: bytes, *, mode: int = 0o644,
                  uid: int = 0, gid: int = 0) -> None:
        q = urllib.parse.quote(path)
        self.request("POST", f"/1.0/instances/{name}/files?path={q}", bytes(data), raw=True, headers={
            "Content-Type": "application/octet-stream",
            "X-Incus-type": "file", "X-Incus-mode": oct(mode)[2:],
            "X-Incus-uid": str(uid), "X-Incus-gid": str(gid), "X-Incus-write": "overwrite",
        })

    def pull_file(self, name: str, path: str) -> bytes:
        q = urllib.parse.quote(path)
        return self.request("GET", f"/1.0/instances/{name}/files?path={q}", raw=True)

    def state(self, name: str) -> dict:
        return self.get(f"/1.0/instances/{name}/state")

    def set_state(self, name: str, action: str, *, force: bool = False, timeout: int = 60) -> None:
        if action not in ("start", "stop", "restart"):
            raise ValueError(action)
        self.request("PUT", f"/1.0/instances/{name}/state",
                     {"action": action, "force": force, "timeout": timeout})
