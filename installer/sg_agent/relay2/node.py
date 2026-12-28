"""One relay node: takes envelopes of trusted neighbours, carries them on, and
gets its own events to Central when the direct way is closed (docs 3.1-3.9).

Rules kept here:

* The direct way first, while it works and the policy allows it.
* A batch goes to one neighbour at a time, never to all of them.
* A neighbour storing an event (CUSTODY) is not delivery: own events leave the
  queue only with a receipt signed by Central (P1, P2).
* Every envelope is checked before it is stored: the source's signature and
  certificate, the neighbour that brought it, the number of hops, loops.
* Nothing but events, receipts and Central's trust list moves between agents.
"""

from __future__ import annotations

import json
import logging
import socket
import socketserver
import ssl
import threading
import time
import urllib.error
from pathlib import Path
from typing import Any

from sg_agent.core import relay_crypto as rc
from sg_agent.core.diagnose import diagnose
from sg_agent.core.outbox import SERVICE_TYPES
from sg_agent.relay2 import identity as identities
from sg_agent.relay2 import protocol
from sg_agent.relay2.config import TrustedConfig

logger = logging.getLogger("sg_agent.relay2")

FAILURES_BEFORE_RELAY = 3  # heartbeats in a row, as in relay v1
DIRECT_FRESH_SECONDS = 120
RECEIPT_TIMEOUT = 30 * 60
PING_SECONDS = 60
STATUS_SECONDS = 300
MAX_CONNECTIONS = 16
MAX_PER_PEER = 2
EVENTS_PER_MINUTE = 600
UNREACHABLE = 99
BACKOFF = (5, 10, 30, 60, 120, 300, 600)


class PeerState:
    def __init__(self) -> None:
        self.failures = 0
        self.next_try = 0.0
        self.distance: int | None = None
        self.via: str | None = None
        self.last_ok: float | None = None
        self.error: str | None = None
        self.last_ping = 0.0
        self.received: list[float] = []  # times of events taken from this neighbour, for the rate limit
        self.connections = 0

    def failed(self, error: str, now: float, jitter: float) -> None:
        self.failures += 1
        self.error = error[:200]
        self.next_try = now + BACKOFF[min(self.failures - 1, len(BACKOFF) - 1)] * jitter

    def worked(self, now: float) -> None:
        self.failures, self.error, self.last_ok, self.next_try = 0, None, now, 0.0


class RelayNode:
    def __init__(self, identity, outbox, central, root: Path, make_event, clock=time.time) -> None:
        self.identity = identity
        self.outbox = outbox
        self.central = central
        self.make_event = make_event
        self.clock = clock
        self.root = root
        self.config = TrustedConfig(identity, root / "config.json")
        self.peers: dict[str, PeerState] = {}
        self.lock = threading.Lock()
        self.slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        self.listeners: list[socketserver.ThreadingTCPServer] = []
        self.listening: tuple | None = None
        self._contexts: tuple[str, tuple[ssl.SSLContext, ssl.SSLContext]] | None = None
        self.last_status = 0.0
        self.random = __import__("random").Random()
        try:  # an outage that began before a restart goes on
            self.outage: dict | None = json.loads((root / "outage.json").read_text())
        except (OSError, ValueError):
            self.outage = None

    # ------------------------------------------------------------ state

    def peer_state(self, agent: str) -> PeerState:
        with self.lock:
            return self.peers.setdefault(agent, PeerState())

    @property
    def me(self) -> str:
        return self.identity.agent

    def direct_ok(self) -> bool:
        central = self.central
        success = getattr(central, "last_success", None)
        return (
            self.config.direct_allowed
            and central.failures < FAILURES_BEFORE_RELAY
            and success is not None
            and self.clock() - success < DIRECT_FRESH_SECONDS
        )

    def distance(self) -> tuple[int, str | None]:
        """(hops to Central, the neighbour that way); UNREACHABLE when there is none."""
        if self.direct_ok():
            return 0, None
        best: tuple[int, str | None] = (UNREACHABLE, None)
        for peer in self.config.peers("send"):
            state = self.peer_state(peer["agent"])
            if state.distance is None or state.distance >= UNREACHABLE or state.via == self.me:
                continue
            if state.failures == 0 and state.distance + 1 < best[0]:
                best = (state.distance + 1, peer["agent"])
        return best

    def contexts(self) -> tuple[ssl.SSLContext, ssl.SSLContext]:
        if self._contexts is None or self._contexts[0] != self.identity.serial:
            certificate, key, ca = self.identity.files
            pair = protocol.contexts(str(certificate), str(key), ca.read_text())
            self._contexts = (self.identity.serial, pair)
        return self._contexts[1]

    # ------------------------------------------------------------- tick

    def tick(self) -> None:
        documents = getattr(self.central, "relay2", None)
        if documents:
            self.config.accept(documents)
            self.config.accept_downstream(documents.get("downstream") or [])
        if not self.config.enabled:
            self.stop()
            return
        self.listen()
        self.outbox.back_to_pending(self.clock())
        self.renew_if_due()
        self.watch_central()
        self.report_status()
        if self.direct_ok():
            self.upload_to_central()
        else:
            self.send_to_neighbours()
        self.ping_neighbours()

    def stop(self) -> None:
        for listener in self.listeners:
            listener.shutdown()
            listener.server_close()
        self.listeners, self.listening = [], None

    # ------------------------------------------------------ own events

    def _service_waiting(self, kind: str) -> bool:
        return any(event.get("event_type") == kind for event in self.outbox.events()[:200])

    def renew_if_due(self) -> None:
        if not self.identity.renewal_due(self.clock()) or self._service_waiting("relay_cert_renew"):
            return
        csr = identities.begin_renewal(self.identity).decode("ascii")
        self.outbox.add_service(self.make_event("agent", "relay_cert_renew", {"csr": csr}))
        logger.info("Relay certificate %s: renewal asked for", self.identity.serial)

    def watch_central(self) -> None:
        """An outage of the direct way: reported at once (relay_status with its cause), and
        when it is over the log of it goes to Central as central_outage_log (as relay v1 did)."""
        now = self.clock()
        lost = self.config.direct_allowed and self.central.failures >= FAILURES_BEFORE_RELAY
        if lost and self.outage is None:
            self.outage = {"since": now, "attempts": []}
            self.last_status = 0.0  # tell Central through the neighbours now, not in five minutes
            self._store_outage()
        elif self.outage is not None and not lost and self.direct_ok():
            self.outbox.add(
                [
                    self.make_event(
                        "connection",
                        "central_outage_log",
                        {
                            "since": self.outage["since"],
                            "seconds": round(now - self.outage["since"]),
                            "attempts": self.outage["attempts"][-10:],
                        },
                    )
                ]
            )
            self.outage = None
            self._store_outage()

    def _store_outage(self) -> None:
        path = self.root / "outage.json"
        if self.outage is None:
            path.unlink(missing_ok=True)
        else:
            path.write_text(json.dumps(self.outage))

    def report_status(self) -> None:
        now = self.clock()
        if now - self.last_status < STATUS_SECONDS or self._service_waiting("relay_status"):
            return
        self.last_status = now
        distance, via = self.distance()
        summary = self.outbox.summary()
        neighbours = {
            agent: {"failures": s.failures, "distance": s.distance, "error": s.error, "last_ok": s.last_ok}
            for agent, s in list(self.peers.items())
        }
        details = {
            "distance": distance,
            "via": via,
            "queue": {k: summary[k] for k in ("events", "bytes", "in_custody", "transit", "lost_not_reported")},
            "neighbours": neighbours,
            "version": self.config.config.get("version"),
        }
        if self.outage is not None:
            problem = diagnose(
                self.central.config.get("central_api_url", ""), getattr(self.central, "last_error", None)
            )
            details["central"] = {**problem, "since": int(self.outage["since"])}
            self.outage["attempts"] = [
                *self.outage["attempts"],
                {"at": int(now), "stage": problem["stage"], "distance": distance},
            ][-40:]
            self._store_outage()
        self.outbox.add_service(self.make_event("agent", "relay_status", details))

    def seal(self, events: list[dict]) -> list[dict]:
        key = self.config.event_key()
        if key is None:
            return []
        kid, public = key
        sealed = []
        for event in events:
            content = {k: v for k, v in event.items() if k != "seq"}
            # Queued before this server was registered again after a compromise (docs 5).
            resealed = bool(
                self.identity.previous_registration
                and isinstance(content.get("detected_at"), (int, float))
                and content["detected_at"] < self.identity.registered_at
            )
            sealed.append(
                rc.seal(
                    content,
                    agent=self.me,
                    server=self.identity.server,
                    seq=event["seq"],
                    identity=self.identity.key,
                    certificate_der=self.identity.certificate_der,
                    kid=kid,
                    event_key=public,
                    max_hops=self.config.max_hops,
                    now=self.clock(),
                    resealed=resealed,
                )
            )
        return sealed

    # ------------------------------------------------- the way to Central

    def upload_to_central(self) -> None:
        """Carry what we hold, and our own relay messages, straight to Central."""
        own = [e for e in self.outbox.take(50, self.make_event, service=True) if e["event_type"] in SERVICE_TYPES]
        transit = self.outbox.transit_take(100 - len(own), self.clock()) if self.config.forward_transit else []
        envelopes = self.seal(own) + transit
        if not envelopes:
            return
        try:
            answer = self.central.call("/api/v1/agents/relay/events", {"envelopes": envelopes})
        except urllib.error.HTTPError as error:
            logger.warning("Central refused relayed events: HTTP %s", error.code)
            self.outbox.postpone([e["event_id"] for e in own], self.clock() + 300)
            self.outbox.transit_retry([e["header"]["event_id"] for e in transit], 300)
            return
        except (OSError, RuntimeError, ValueError) as error:
            logger.info("Relayed events wait: %s", error)
            return
        own_ids = {e["event_id"] for e in own}
        for item in answer.get("results", []):
            event_id, result = str(item.get("event_id")), str(item.get("result"))
            if event_id in own_ids:
                if result.startswith("rejected"):
                    logger.error("Central refused own relay message %s: %s", event_id, result)
                    self.outbox.postpone([event_id], self.clock() + 3600)
            else:
                self.outbox.transit_done([event_id])  # Central decided, whatever it was
                if result.startswith("rejected"):
                    logger.warning("Central refused envelope %s carried here: %s", event_id, result)
        for receipt in answer.get("receipts", []):
            self.take_receipt(receipt)

    def candidates(self, envelope: dict | None = None) -> list[dict]:
        now = self.clock()
        visited = set()
        if envelope is not None:
            visited = {envelope["header"]["origin"]["agent"], *(hop["agent"] for hop in envelope["hops"])}
        chosen = []
        for peer in self.config.peers("send"):
            state = self.peer_state(peer["agent"])
            if (
                peer["agent"] in visited
                or state.next_try > now
                or state.via == self.me  # split horizon: its way to Central is through us
                or self.config.revoked(agent=peer["agent"])
            ):
                continue
            chosen.append(peer)
        return sorted(
            chosen,
            key=lambda p: (
                p.get("priority", 100),
                self.peer_state(p["agent"]).distance if self.peer_state(p["agent"]).distance is not None else 50,
                p["agent"],
            ),
        )

    def send_to_neighbours(self) -> None:
        own = self.outbox.take(protocol.MAX_BATCH, self.make_event, service=True)
        envelopes = self.seal(own)
        transit = []
        if self.config.forward_transit:
            transit = self.outbox.transit_take(protocol.MAX_BATCH - len(envelopes), self.clock())
        if not envelopes and not transit:
            return
        waiting = envelopes + transit
        own_ids = {e["event_id"] for e in own}
        for peer in self.candidates():
            usable = [e for e in waiting if peer["agent"] not in self._visited(e) and self._hops_left(e) > 0]
            if not usable:
                continue
            results = self.exchange(peer, "EVENTS", envelopes=usable)
            if results is None:
                continue
            taken_own, taken_transit = [], []
            for item in results:
                result, event_id = str(item.get("result")), str(item.get("event_id"))
                if result in ("stored", "duplicate"):
                    (taken_own if event_id in own_ids else taken_transit).append(event_id)
                elif result.startswith("rejected") and event_id not in own_ids:
                    # Not genuine in the neighbour's eyes; the source still has it and sends it again.
                    logger.warning("Relay: %s refused envelope %s: %s", peer["agent"], event_id, result)
                    taken_transit.append(event_id)
            if taken_own:
                self.outbox.hand_over(taken_own, peer["agent"], self.clock() + RECEIPT_TIMEOUT)
            if taken_transit:
                self.outbox.transit_done(taken_transit)
            taken = set(taken_own) | set(taken_transit)
            waiting = [e for e in waiting if e["header"]["event_id"] not in taken]
            if not waiting:
                return
        # Nobody took them now: later, not at once.
        delay = BACKOFF[2] * self.random.uniform(0.8, 1.2)
        self.outbox.postpone(
            [e["header"]["event_id"] for e in waiting if e["header"]["event_id"] in own_ids], self.clock() + delay
        )
        self.outbox.transit_retry(
            [e["header"]["event_id"] for e in waiting if e["header"]["event_id"] not in own_ids], delay
        )

    @staticmethod
    def _visited(envelope: dict) -> set[str]:
        return {envelope["header"]["origin"]["agent"], *(hop["agent"] for hop in envelope["hops"])}

    def _hops_left(self, envelope: dict) -> int:
        return min(envelope["header"]["max_hops"], self.config.max_hops) - len(envelope["hops"])

    def ping_neighbours(self) -> None:
        """Keeps distances known and brings receipts back, also without new events."""
        now = self.clock()
        for peer in self.config.peers("send"):
            state = self.peer_state(peer["agent"])
            if now - state.last_ping >= PING_SECONDS and state.next_try <= now:
                state.last_ping = now
                self.exchange(peer, "PING")

    # ------------------------------------------------------ as a client

    def exchange(self, peer: dict, kind: str, **fields) -> list[dict] | None:
        """One session with a neighbour. Returns CUSTODY results (EVENTS), [] (PING), None on failure."""
        state = self.peer_state(peer["agent"])
        now = self.clock()
        try:
            _, client = self.contexts()
            with (
                socket.create_connection(
                    (peer["address"], int(peer["port"])), timeout=protocol.HANDSHAKE_SECONDS
                ) as raw,
                client.wrap_socket(raw) as connection,
            ):
                self.check_peer(connection, expected=peer["agent"], direction="send")
                connection.settimeout(protocol.IDLE_SECONDS)
                distance, via = self.distance()
                protocol.send(
                    connection,
                    "HELLO",
                    agent=self.me,
                    distance=distance,
                    via=via,
                    trust=self.config.trust.get("version"),
                    configs=self.config.known_versions(),
                )
                hello = protocol.receive(connection, {"HELLO"})
                self.learn(peer["agent"], hello)
                if kind == "EVENTS":
                    protocol.send(connection, "EVENTS", envelopes=fields["envelopes"])
                    answer = protocol.receive(connection, {"CUSTODY"})
                    results = answer.get("results") if isinstance(answer.get("results"), list) else []
                else:
                    protocol.send(connection, "PING")
                    self.learn(peer["agent"], protocol.receive(connection, {"PONG"}))
                    results = []
                self.read_receipts(connection)
        except (OSError, ssl.SSLError, protocol.ProtocolError, rc.RelayCryptoError, ValueError) as error:
            state.failed(f"{type(error).__name__}: {error}", now, self.random.uniform(0.8, 1.2))
            logger.info("Neighbour %s: %s", peer["agent"], state.error)
            return None
        state.worked(now)
        return results

    def learn(self, agent: str, message: dict) -> None:
        state = self.peer_state(agent)
        distance = message.get("distance")
        state.distance = distance if type(distance) is int and 0 <= distance <= UNREACHABLE else None
        state.via = message.get("via") if isinstance(message.get("via"), str) else None
        trust = message.get("trust_document")
        if isinstance(trust, dict):
            self.config.accept({"trust": trust})
        documents = message.get("config_documents")
        if isinstance(documents, list):  # each checked: signed by Central, for the agent it names
            own = [d for d in documents[:60] if isinstance(d, dict) and d.get("agent") == self.me]
            for document in own:
                if self.config.accept({"config": document}):
                    logger.info("Relay: configuration %s taken from neighbour %s", document.get("version"), agent)
            self.config.accept_downstream(d for d in documents[:60] if d not in own)

    def read_receipts(self, connection) -> None:
        message = protocol.receive(connection, {"RECEIPTS"})
        for receipt in (message.get("receipts") or [])[: protocol.MAX_RECEIPTS]:
            self.take_receipt(receipt)

    def take_receipt(self, receipt: Any) -> None:
        try:
            body = rc.verify_document(receipt, "receipt", self.config.signer_key)
        except rc.RelayCryptoError:
            logger.warning("A receipt not signed by Central was dropped")
            return
        identifiers = [str(e) for e in body.get("event_ids", [])]
        if body.get("agent") == self.me:
            mine = self.outbox.own_ids(identifiers)
            self.outbox.confirm(mine)
            for event_id, certificate in (body.get("renewed") or {}).items():
                if event_id in mine:
                    self.identity = identities.finish_renewal(self.identity, rc.unb64(certificate))
                    self.config.identity = self.identity
                    logger.info("Relay certificate renewed: %s", self.identity.serial)
            return
        self.outbox.transit_done(identifiers)
        for neighbour in self.outbox.came_from(identifiers):
            if neighbour != self.me:
                self.outbox.keep_receipt(neighbour, receipt)

    # ------------------------------------------------------ as a server

    def check_peer(self, connection, expected: str | None, direction: str) -> tuple[str, Any]:
        """The agent at the other end, if it is a neighbour in that direction and not revoked."""
        der = connection.getpeercert(binary_form=True)
        if not der:
            raise rc.RelayCryptoError("no certificate")
        certificate = rc.load_certificate(der)
        key = rc.check_issued(certificate, self.identity.ca)
        agent, _ = rc.identity_of(certificate)
        if expected is not None and agent != expected:
            raise rc.RelayCryptoError("another agent answered")
        if self.config.revoked(agent=agent, serial=rc.serial(certificate)):
            raise rc.RelayCryptoError("revoked")
        if not any(peer["agent"] == agent for peer in self.config.peers(direction)):
            raise rc.RelayCryptoError("not a neighbour")
        return agent, key

    def listen(self) -> None:
        wanted = (tuple(self.config.listen_addresses), self.config.port) if self.config.accept_transit else None
        if wanted == self.listening:
            return
        self.stop()
        if wanted is None:
            return
        if not wanted[0]:
            logger.warning("Relay: no address to listen on was given; taking no events of others")
            self.listening = wanted
            return
        for address in wanted[0]:
            family = socket.AF_INET6 if ":" in address else socket.AF_INET
            listener = _Listener((address, wanted[1]), self, family)
            threading.Thread(target=listener.serve_forever, name="relay2", daemon=True).start()
            self.listeners.append(listener)
        self.listening = wanted
        logger.info("Relay: listening on %s port %s", ", ".join(wanted[0]), wanted[1])

    def serve(self, raw: socket.socket, address: str) -> None:
        if not self.slots.acquire(blocking=False):
            return
        agent = None
        try:
            if not self.config.address_allowed(address):
                logger.warning("Relay: connection from %s refused (address not allowed)", address)
                return
            raw.settimeout(protocol.HANDSHAKE_SECONDS)
            server, _ = self.contexts()
            with server.wrap_socket(raw, server_side=True) as connection:
                agent, key = self.check_peer(connection, expected=None, direction="receive")
                state = self.peer_state(agent)
                with self.lock:
                    if state.connections >= MAX_PER_PEER:
                        return
                    state.connections += 1
                try:
                    connection.settimeout(protocol.IDLE_SECONDS)
                    self.session(connection, agent, key, state)
                finally:
                    with self.lock:
                        state.connections -= 1
        except (OSError, ssl.SSLError, protocol.ProtocolError, rc.RelayCryptoError, ValueError) as error:
            logger.info("Relay: connection from %s (%s) ended: %s", address, agent or "unknown", error)
        finally:
            self.slots.release()

    def session(self, connection, agent: str, key, state: PeerState) -> None:
        hello = protocol.receive(connection, {"HELLO"})
        self.learn(agent, hello)
        distance, via = self.distance()
        reply: dict[str, Any] = {
            "agent": self.me,
            "distance": distance,
            "via": via,
            "trust": self.config.trust.get("version"),
        }
        theirs = hello.get("trust")
        if self.config.signed_trust() and (type(theirs) is not int or theirs < self.config.trust.get("version", 0)):
            reply["trust_document"] = self.config.signed_trust()
        # A neighbour cut off from Central learns here what Central decided for it and for those behind it.
        documents = self.config.documents_for(agent, hello.get("configs"))
        if documents:
            reply["config_documents"] = documents
        protocol.send(connection, "HELLO", **reply)
        message = protocol.receive(connection, {"EVENTS", "PING"})
        if message["type"] == "PING":
            protocol.send(connection, "PONG", distance=distance, via=via)
        else:
            envelopes = message.get("envelopes")
            if not isinstance(envelopes, list) or len(envelopes) > protocol.MAX_BATCH:
                raise protocol.ProtocolError("bad batch")
            now = self.clock()
            state.received = [t for t in state.received if now - t < 60]
            results = []
            for envelope in envelopes:
                if len(state.received) >= EVENTS_PER_MINUTE:
                    results.append({"event_id": _event_id(envelope), "result": "busy"})
                    continue
                state.received.append(now)
                results.append({"event_id": _event_id(envelope), "result": self.take_envelope(envelope, agent, key)})
            protocol.send(connection, "CUSTODY", results=results)
        waiting = self.outbox.receipts_for(agent, protocol.MAX_RECEIPTS)
        protocol.send(connection, "RECEIPTS", receipts=[receipt for _, receipt in waiting])
        self.outbox.receipts_delivered([number for number, _ in waiting])

    def take_envelope(self, envelope: Any, sender: str, sender_key) -> str:
        if not self.config.accept_transit:
            return "rejected:transit_off"
        try:
            envelope = rc.check_shape(envelope)
            header = envelope["header"]
            origin = header["origin"]["agent"]
            hops = envelope["hops"]
            if origin == self.me or any(hop["agent"] == self.me for hop in hops):
                return "loop"
            if len(hops) + 1 > min(header["max_hops"], self.config.max_hops):
                return "loop"
            if (hops[-1]["agent"] if hops else origin) != sender:
                return "rejected:sender_mismatch"
            certificate = rc.load_certificate(rc.unb64(envelope["cert"]))
            source_key = rc.check_issued(certificate, self.identity.ca, header["sealed_at"])
            if rc.identity_of(certificate) != (origin, header["origin"]["server"]):
                return "rejected:certificate_of_another_agent"
            if self.config.revoked(agent=origin, serial=rc.serial(certificate)):
                return "rejected:revoked"
            rc.verify_source(envelope, source_key)
            if hops:
                rc.verify_hop(envelope, len(hops) - 1, sender_key)
        except rc.RelayCryptoError as error:
            logger.warning("Relay: envelope from %s refused: %s", sender, error)
            return f"rejected:{error}"
        carried = rc.add_hop(envelope, self.identity.key, self.me, self.clock())
        return self.outbox.accept_transit(header["event_id"], origin, carried, sender)


def _event_id(envelope: Any) -> str:
    try:
        return str(envelope["header"]["event_id"])[:64]
    except (KeyError, TypeError):
        return ""


class _Listener(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address: tuple[str, int], node: RelayNode, family: int) -> None:
        self.address_family = family
        self.node = node
        super().__init__(address, _Handler)


class _Handler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        self.server.node.serve(self.request, self.client_address[0])
