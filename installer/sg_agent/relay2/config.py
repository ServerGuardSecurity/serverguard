"""What Central decided for this node, signed by its Relay Signer (docs 3.10).

Only the relay's own configuration travels this way (decision D3). The last
trusted version is kept on disk: it is needed exactly when Central cannot be
reached. A document with a lower version or a wrong signature is ignored.
After valid_until the node goes on sending its own events but stops taking
those of others.

A node without Central learns its configuration from its neighbours: each
node keeps the signed configurations of the nodes behind it (Central sends
them with its own) and hands a neighbour what is newer for it and for those
behind it. Nobody on the way can change them: they are signed by Central and
name the node they are for.
"""

from __future__ import annotations

import ipaddress
import json
import os
import threading
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from sg_agent.core import relay_crypto as rc

MAX_KEPT = 200  # configurations of other nodes kept for passing on
MAX_HANDED = 40  # handed to one neighbour in one HELLO


class TrustedConfig:
    def __init__(self, identity, path: Path) -> None:
        self.identity = identity
        self.path = path
        self.lock = threading.Lock()
        self.config: dict[str, Any] = {}
        self.trust: dict[str, Any] = {}
        self._signed: dict[str, Any] = {}
        # agent -> configuration signed by Central, of the nodes behind this one
        self.downstream: dict[str, dict] = {}
        self.downstream_path = path.with_name("downstream.json")
        saved = self._read()
        if saved:
            self.accept(saved, store=False)
        try:
            kept = json.loads(self.downstream_path.read_text())
        except (OSError, ValueError):
            kept = []
        self.accept_downstream(kept if isinstance(kept, list) else [], store=False)

    # -------------------------------------------------------------- loading

    def _read(self) -> dict | None:
        try:
            return json.loads(self.path.read_text())
        except (OSError, ValueError):
            return None

    def _store(self) -> None:
        temporary = self.path.with_name(self.path.name + ".tmp")
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(descriptor, "w") as stream:
            json.dump(self._signed, stream)
        os.replace(temporary, self.path)

    def _signer_key(self, documents: dict):
        """The signer named in the documents has to be certified by our CA."""
        signer = self.identity.signer
        named = (documents.get("config") or {}).get("trust", {}).get("signer_cert") or (
            documents.get("trust") or {}
        ).get("signer_cert")
        if named:
            signer = rc.load_certificate(rc.unb64(named))
        return rc.check_issued(signer, self.identity.ca)

    def accept(self, documents: Any, store: bool = True) -> bool:
        """Take newer signed documents ({config, trust}); False if nothing changed."""
        if not isinstance(documents, dict):
            return False
        try:
            key = self._signer_key(documents)
            config = rc.verify_document(documents["config"], "relay_config", key) if "config" in documents else None
            trust = rc.verify_document(documents["trust"], "relay_trust", key) if "trust" in documents else None
        except (rc.RelayCryptoError, KeyError, TypeError, ValueError):
            return False
        changed = False
        with self.lock:
            if (
                config
                and config.get("agent") == self.identity.agent
                and config["version"] > self.config.get("version", -1)
            ):
                self.config, self._signed["config"] = config, documents["config"]
                changed = True
                if config["trust"]["version"] > self.trust.get("version", -1):
                    self.trust = config["trust"]
            if trust and trust["version"] > self.trust.get("version", -1):
                self.trust, self._signed["trust"] = trust, documents["trust"]
                changed = True
            if changed and store:
                self._store()
        return changed

    # ---------------------------------------- configurations of other nodes

    def accept_downstream(self, documents: Iterable[Any], store: bool = True) -> int:
        """Keep the newer signed configurations of other nodes; returns how many were taken."""
        taken = 0
        with self.lock:
            for document in documents:
                try:
                    key = self._signer_key({"config": document})
                    body = rc.verify_document(document, "relay_config", key)
                except (rc.RelayCryptoError, KeyError, TypeError, ValueError):
                    continue
                agent = body.get("agent")
                if not isinstance(agent, str) or agent == self.identity.agent:
                    continue
                if body.get("version", -1) > self.downstream.get(agent, {}).get("version", -1):
                    self.downstream[agent] = document
                    taken += 1
            if len(self.downstream) > MAX_KEPT:
                newest = sorted(self.downstream.items(), key=lambda item: item[1].get("version", 0))[-MAX_KEPT:]
                self.downstream = dict(newest)
            if taken and store:
                temporary = self.downstream_path.with_name(self.downstream_path.name + ".tmp")
                descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(descriptor, "w") as stream:
                    json.dump(list(self.downstream.values()), stream)
                os.replace(temporary, self.downstream_path)
        return taken

    def known_versions(self) -> dict[str, int]:
        """What this node has, for the neighbour that might have newer."""
        with self.lock:
            known = {agent: int(doc.get("version", 0)) for agent, doc in self.downstream.items()}
            known[self.identity.agent] = int(self.config.get("version", -1))
        return known

    def documents_for(self, neighbour: str, known: Any) -> list[dict]:
        """Newer configurations for a neighbour and for the nodes behind it.

        "Behind" is read from the signed configurations themselves: a node is behind
        the neighbour if it may hand events to it, or to a node behind it.
        """
        known = known if isinstance(known, dict) else {}
        with self.lock:
            behind = {neighbour}
            growing = True
            while growing:
                growing = False
                for agent, doc in self.downstream.items():
                    if agent not in behind and any(
                        p.get("send") and p.get("agent") in behind for p in doc.get("peers", [])
                    ):
                        behind.add(agent)
                        growing = True
            handed = [
                doc
                for agent, doc in self.downstream.items()
                if agent in behind and doc.get("version", 0) > _number(known.get(agent))
            ]
        return sorted(handed, key=lambda doc: doc["agent"] != neighbour)[:MAX_HANDED]

    # ------------------------------------------------------------- answers

    @property
    def enabled(self) -> bool:
        return bool(self.config.get("enabled"))

    def fresh(self, now: float | None = None) -> bool:
        return (now or time.time()) <= self.config.get("valid_until", 0)

    @property
    def accept_transit(self) -> bool:
        return bool(self.config.get("accept_transit")) and self.fresh()

    @property
    def forward_transit(self) -> bool:
        return bool(self.config.get("forward_transit"))

    @property
    def direct_allowed(self) -> bool:
        return bool(self.config.get("direct_allowed", True))

    @property
    def max_hops(self) -> int:
        return int(self.config.get("max_hops", 4))

    @property
    def port(self) -> int:
        return int(self.config.get("port", 51821))

    @property
    def listen_addresses(self) -> list[str]:
        return list(self.config.get("listen_addresses") or [])

    def peers(self, direction: str) -> list[dict]:
        """Neighbours this node may "send" to or "receive" from."""
        return [peer for peer in self.config.get("peers", []) if peer.get(direction)]

    def peer(self, agent: str) -> dict | None:
        return next((p for p in self.config.get("peers", []) if p.get("agent") == agent), None)

    def address_allowed(self, address: str) -> bool:
        networks = self.config.get("allowed_networks") or []
        if not networks:
            return True  # only the named neighbours, by certificate
        try:
            ip = ipaddress.ip_address(address.partition("%")[0])
            if ip.version == 6 and ip.ipv4_mapped:
                ip = ip.ipv4_mapped
            return any(ip in ipaddress.ip_network(n, strict=False) for n in networks)
        except ValueError:
            return False

    def revoked(self, agent: str | None = None, serial: str | None = None) -> bool:
        return (agent is not None and agent in self.trust.get("revoked_agents", [])) or (
            serial is not None and serial in self.trust.get("revoked_serials", [])
        )

    def event_key(self) -> tuple[str, Any] | None:
        keys = self.trust.get("event_keys") or []
        if not keys:
            return None
        return keys[0]["kid"], rc.x25519_public(rc.unb64(keys[0]["x25519"]))

    def signed_trust(self) -> dict | None:
        """The trust list as Central signed it, to hand to a neighbour that has an older one."""
        return self._signed.get("trust")

    @property
    def signer_key(self):
        """Receipts are checked with the signer of the trust list, else the one from the registration."""
        named = self.trust.get("signer_cert")
        signer = rc.load_certificate(rc.unb64(named)) if named else self.identity.signer
        return rc.check_issued(signer, self.identity.ca)


def _number(value: Any) -> int:
    return value if type(value) is int else -1
