"""Connection to ServerGuard Central.

Central usually has a self-signed certificate, so the agent identifies it by
the SHA-256 fingerprint the client put into config.json ("certificate_sha256")
and by the announced next one ("certificate_sha256_next"). Nothing is sent
before the certificate was checked, and an unknown one is never accepted.
Without a fingerprint the certificate has to be signed by a known authority.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import socket
import ssl
import time
import urllib.error
import urllib.request
import uuid
from urllib.parse import urlsplit

from sg_agent import VERSION
from sg_agent.core import storage

logger = logging.getLogger("sg_agent.central")

TIMEOUT = 10
PIN_KEYS = ("certificate_sha256", "certificate_sha256_next")
TOKEN_LIFETIME = 30 * 24 * 3600  # seconds, then the agent asks for a new one


class UntrustedCentral(ssl.SSLCertVerificationError):
    """The server at the address of Central did not prove that it is Central."""


def normalize_pin(value: object) -> str | None:
    pin = re.sub(r"[:\s]", "", str(value or "")).lower()
    return pin if re.fullmatch(r"[0-9a-f]{64}", pin) else None


def pinned_context(host: str, port: int, pins: set[str]) -> tuple[ssl.SSLContext, str]:
    """Look at the certificate without sending anything; trust exactly this one.

    The returned context still verifies every connection, dates included.
    """
    look = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    look.check_hostname = False
    look.verify_mode = ssl.CERT_NONE
    with (
        socket.create_connection((host, port), timeout=TIMEOUT) as raw,
        look.wrap_socket(raw, server_hostname=host) as connection,
    ):
        certificate = connection.getpeercert(binary_form=True)
    fingerprint = hashlib.sha256(certificate).hexdigest()
    if fingerprint not in pins:
        raise UntrustedCentral("The certificate of Central has an unknown fingerprint.")

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False  # the fingerprint says more than the name
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    context.load_verify_locations(cadata=ssl.DER_cert_to_PEM_cert(certificate))
    return context, fingerprint


class NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *arguments, **keywords):
        return None  # the token must not follow to another address


class Central:
    def __init__(self) -> None:
        self.config = json.loads(storage.config_path().read_text(encoding="utf-8"))
        # Servers this one has to check as a controller, from the heartbeat.
        self.watch: dict = {}
        self.opener: urllib.request.OpenerDirector | None = None
        self.fingerprint: str | None = None
        # Attempts in a row that did not reach Central, and why (modules/relay.py).
        self.failures = 0
        self.last_error: BaseException | None = None
        self.relay: dict | None = None  # from the heartbeat
        self.relay2: dict | None = None  # Agent Relay v2: signed configuration and trust list
        self.last_success: float | None = None  # time of the last answer of Central

    def connect(self) -> urllib.request.OpenerDirector:
        address = urlsplit(self.config["central_api_url"])
        if address.scheme != "https" or not address.hostname:
            raise ValueError("central_api_url has to start with https://")
        configured = [self.config[key] for key in PIN_KEYS if self.config.get(key)]
        if configured:
            pins = {pin for pin in map(normalize_pin, configured) if pin}
            if not pins:
                raise ValueError("certificate_sha256 in config.json is damaged.")
            context, self.fingerprint = pinned_context(address.hostname, address.port or 443, pins)
        else:
            context = ssl.create_default_context()
        return urllib.request.build_opener(
            urllib.request.ProxyHandler({}), NoRedirects(), urllib.request.HTTPSHandler(context=context)
        )

    def call(self, path: str, payload: dict) -> dict:
        # Central writes the same identifier into its access log.
        request_id = uuid.uuid4().hex
        headers = {"Content-Type": "application/json", "Accept": "application/json", "X-Request-ID": request_id}
        logger.debug("POST %s request_id=%s", path, request_id)
        if self.config.get("agent_token"):
            headers["Authorization"] = "Bearer " + self.config["agent_token"]
        request = urllib.request.Request(
            self.config["central_api_url"].rstrip("/") + path,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            if self.opener is None:
                self.opener = self.connect()
            with self.opener.open(request, timeout=TIMEOUT) as response:
                result = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError:
            self.failures = 0  # Central answered, although with a refusal
            raise
        except OSError as error:
            self.opener = None  # the certificate may have been replaced: look again
            self.failures += 1
            self.last_error = error
            raise
        self.failures = 0
        self.last_success = time.time()
        if not result.get("success", False):
            raise RuntimeError(result.get("message", "Central rejected the request."))
        return result

    def enroll_if_needed(self) -> None:
        if self.config.get("agent_token"):
            return
        result = self.call(
            "/api/v1/agents/enroll",
            {
                "token": self.config["enrollment_token"],
                "agent_version": VERSION,
                "hostname": socket.gethostname(),
            },
        )
        self.config["agent_token"] = result["agent_token"]
        self.config["agent_token_since"] = int(time.time())
        self.config.pop("enrollment_token", None)
        self.save_config()
        logger.info("Enrolled with Central %s", self.config["central_api_url"])

    def save_config(self) -> None:
        storage.write_json(storage.config_path(), self.config, directory_mode=0o750)

    def heartbeat(self, state: dict) -> dict:
        answer = self.call(
            "/api/v1/agents/heartbeat",
            {
                # Not a secret. Older Central versions require at least 20
                # characters here; the Authorization header authenticates the agent.
                "token": "agent-heartbeat-placeholder",
                "agent_version": VERSION,
                "hostname": socket.gethostname(),
                "state": state,
            },
        )
        if isinstance(answer.get("relay"), dict):
            self.relay = answer["relay"]
        if isinstance(answer.get("relay2"), dict):
            self.relay2 = answer["relay2"]
        if isinstance(answer.get("watch"), dict):
            self.watch = answer["watch"]
        if isinstance(answer.get("certificate"), dict):
            self.learn_certificate(answer["certificate"])
            self.renew_token()  # only Central versions that announce certificates can do it
        return answer

    def learn_certificate(self, announced: dict) -> None:
        """Remember the next certificate, announced over the verified connection."""
        pins = [normalize_pin(announced.get(key)) for key in ("current", "next")]
        # Without the certificate in use the agent would lock itself out.
        if self.fingerprint is None or self.fingerprint not in pins:
            return
        values = dict(zip(PIN_KEYS, pins, strict=True))
        if any(normalize_pin(self.config.get(key)) != value for key, value in values.items()):
            self.config.update(values)
            self.save_config()

    def renew_token(self) -> None:
        since = self.config.get("agent_token_since")
        if isinstance(since, int) and 0 <= time.time() - since < TOKEN_LIFETIME:
            return
        token = self.call("/api/v1/agents/rotate-token", {})["agent_token"]
        previous = dict(self.config)
        self.config.update(agent_token=token, agent_token_since=int(time.time()))
        try:
            self.save_config()
        except OSError:
            self.config = previous  # the old token works until the new one is used
            raise
