#!/usr/bin/env python3
"""Agent Relay v2 in Central (docs/02-architecture/agent-relay.md, section 4).

Agents
  POST /api/v1/agents/relay/register   one-time token + CSR -> certificate, CA, signer, configuration
  POST /api/v1/agents/relay/events     a carrier hands in envelopes; answer per event + signed receipts
  heartbeat answer "relay2"            signed configuration of the node and the trust of the organization

Administrators (rbac.py: agents.view / agents.enroll / agents.configure / agents.revoke)
  GET/PUT  /api/v1/admin/relay/settings
  GET      /api/v1/admin/relay/nodes            PUT /api/v1/admin/relay/nodes/{server}
  POST     /api/v1/admin/relay/registrations
  GET/PUT  /api/v1/admin/relay/links            DELETE /api/v1/admin/relay/links/{from}/{to}
  GET      /api/v1/admin/relay/status | undelivered | stats | errors
  POST     /api/v1/admin/relay/nodes/{server}/revoke

A neighbour only carries: what it brings is proven by the signature of the
source (relay_crypto.py) and read by Central alone. Revoking a relay
certificate only takes trust away (nothing signed with it counts from then
on, whatever time it claims), so the permission agents.revoke and the
audit record are enough; ending the trust in a whole agent stays the
protected operation of security_keys_api.py, and its certificates count as
revoked from then on.
"""

from __future__ import annotations

import hashlib
import ipaddress
import logging
import os
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID

from fastapi import FastAPI, Header, Request
from psycopg.types.json import Jsonb
from pydantic import BaseModel, Field, ValidationError

import psycopg

import audit_trail
from outage_reports import REPEAT_EVENT_MINUTES, STAGES, write_report
from rbac import authorizer, outside

logger = logging.getLogger("serverguard.relay2")

SETTINGS_KEY = "agent_relay"
DEFAULT_SETTINGS: dict[str, Any] = {
    "enabled": False,
    "port": 51821,
    "max_hops": 4,
    "certificate_days": 30,
    "config_valid_days": 14,
    "max_event_age_days": 7,
    "gap_timeout_minutes": 60,
}
REGISTRATION_MINUTES = 60
MAX_BODY = 1024 * 1024
MAX_ENVELOPES = 100
FUTURE_TOLERANCE = 600  # seconds the clock of a source may be ahead
# Inside the envelope, for Central and not for the journal.
SERVICE_EVENTS = ("relay_status", "relay_cert_renew")
# Configurations of nodes behind one node, carried along with its own (docs 3.10).
MAX_DOWNSTREAM = 40


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _iso(moment: datetime | None) -> str | None:
    return moment.isoformat() if moment else None


class RelaySettings(BaseModel):
    enabled: bool = False
    port: int = Field(default=51821, ge=1024, le=65535)
    max_hops: int = Field(default=4, ge=1, le=8)
    certificate_days: int = Field(default=30, ge=7, le=90)
    config_valid_days: int = Field(default=14, ge=1, le=60)
    max_event_age_days: int = Field(default=7, ge=1, le=90)
    gap_timeout_minutes: int = Field(default=60, ge=5, le=10080)


class NodeChange(BaseModel):
    enabled: bool | None = None
    accept_transit: bool | None = None
    forward_transit: bool | None = None
    direct_allowed: bool | None = None
    relay_only: bool | None = None
    port: int | None = Field(default=None, ge=1024, le=65535)
    listen_addresses: list[str] | None = Field(default=None, max_length=8)
    allowed_networks: list[str] | None = Field(default=None, max_length=32)
    max_hops: int | None = Field(default=None, ge=1, le=8)


class RegistrationRequest(BaseModel):
    server: UUID
    relay_only: bool = False


class AgentRegistration(BaseModel):
    token: str = Field(min_length=20, max_length=200)
    csr: str = Field(min_length=100, max_length=4096)


class LinkChange(BaseModel):
    from_server: UUID
    to_server: UUID
    priority: int = Field(default=100, ge=0, le=1000)
    enabled: bool = True
    approved: bool = True


class Revocation(BaseModel):
    reason: str = Field(min_length=3, max_length=500)
    compromised_since: datetime | None = None
    serial: str | None = Field(default=None, max_length=64)


@dataclass
class RelayHooks:
    documents: Callable[[Any, int], dict[str, Any] | None]  # (cur, agent_id), for the heartbeat
    note_direct: Callable[[Any, int, list[int]], None]  # (cur, agent_id, seq numbers), for security-events


class EnvelopeBatch(BaseModel):
    # Plain dictionaries: the signatures cover exactly what was sent.
    envelopes: list[dict[str, Any]] = Field(min_length=1, max_length=MAX_ENVELOPES)


def register_relay_v2_routes(
    app: FastAPI,
    *,
    get_database_connection: Callable[[], Any],
    verify_token: Callable[[str | None], Any],
    agent_from_token: Callable[[Any, str | None], Any],
    key_directory: Callable[[], Path],
    parse_event: Callable[[dict], Any],
    event_row: Callable[[Any], dict[str, Any]],
    error: Callable[[int, str], Any],
):
    """Register the routes; returns RelayHooks for the heartbeat and the direct way of events."""
    import relay_crypto as rc
    from relay_keys import KeyStore

    authorize = authorizer(get_database_connection, verify_token)
    stores: dict[Path, KeyStore] = {}

    def keys():
        directory = key_directory()
        store = stores.setdefault(directory, KeyStore(directory))
        loaded = store.get()
        return loaded

    published: set[int] = set()

    def publish_keys(cur, loaded) -> None:
        """Public parts into the database, for administrators and other tools; once per loading."""
        if id(loaded) in published:
            return
        rows = [
            ("ca", "ca", rc.raw_public(loaded.ca.public_key()), rc.certificate_der(loaded.ca)),
            ("signer", "signer", rc.raw_public(loaded.signer.public_key()), rc.certificate_der(loaded.signer)),
            *((kid, "event", rc.raw_public(key.public_key()), None) for kid, (key, _) in loaded.event_keys.items()),
        ]
        for kid, kind, public, certificate in rows:
            cur.execute(
                """INSERT INTO relay_central_keys (kid, kind, public_key, certificate)
                   VALUES (%s,%s,%s,%s) ON CONFLICT (kid) DO NOTHING""",
                (kid, kind, public, certificate),
            )
        published.add(id(loaded))

    def settings(cur) -> dict[str, Any]:
        cur.execute(
            "SELECT setting_value FROM system_settings WHERE organization_id IS NULL AND setting_key=%s",
            (SETTINGS_KEY,),
        )
        row = cur.fetchone()
        stored = row[0] if row and isinstance(row[0], dict) else {}
        return {**DEFAULT_SETTINGS, **{k: v for k, v in stored.items() if k in DEFAULT_SETTINGS}}

    # ------------------------------------------------------------ registry

    def node_of_server(cur, server_public_id: str, lock: bool = False):
        cur.execute(
            f"""SELECT a.id, a.public_id, s.id, s.public_id, s.organization_id, s.name, a.agent_status,
                      host(s.management_ip)
               FROM servers s JOIN server_agents a ON a.server_id=s.id
               WHERE s.public_id=%s AND s.deleted_at IS NULL {"FOR UPDATE OF a" if lock else ""}""",
            (server_public_id,),
        )
        return cur.fetchone()

    def ensure_node(cur, agent_id: int, relay_only: bool | None = None) -> None:
        cur.execute(
            "INSERT INTO agent_relay_nodes (agent_id, relay_only) VALUES (%s,%s) ON CONFLICT (agent_id) DO NOTHING",
            (agent_id, bool(relay_only)),
        )
        if relay_only is not None:
            cur.execute(
                "UPDATE agent_relay_nodes SET relay_only=%s, updated_at=NOW() WHERE agent_id=%s", (relay_only, agent_id)
            )

    def revoked_lists(cur, organization: int) -> tuple[list[str], list[str]]:
        cur.execute(
            """SELECT c.serial FROM agent_relay_certificates c JOIN server_agents a ON a.id=c.agent_id
               JOIN servers s ON s.id=a.server_id
               WHERE s.organization_id=%s AND c.revoked_at IS NOT NULL AND c.not_after > NOW()
               ORDER BY c.serial""",
            (organization,),
        )
        serials = [row[0] for row in cur.fetchall()]
        cur.execute(
            """SELECT a.public_id::text FROM server_agents a JOIN servers s ON s.id=a.server_id
               WHERE s.organization_id=%s AND a.agent_status IN ('revoked','disabled') ORDER BY 1""",
            (organization,),
        )
        return serials, [row[0] for row in cur.fetchall()]

    def trust_document(cur, loaded, organization: int, config: dict[str, Any], now: float) -> dict[str, Any]:
        serials, agents = revoked_lists(cur, organization)
        current = loaded.current_kid
        return {
            "version": int(now * 1000),
            "issued_at": int(now),
            "valid_until": int(now + config["config_valid_days"] * 86400),
            "revoked_serials": serials,
            "revoked_agents": agents,
            "event_keys": [
                {"kid": current, "x25519": rc.b64(rc.raw_public(loaded.event_keys[current][0].public_key()))}
            ],
            "signer_cert": rc.b64(rc.certificate_der(loaded.signer)),
            "ca_sha256": rc.fingerprint(loaded.ca),
        }

    def peer_address(row) -> str | None:
        addresses, management = row
        return str(addresses[0]) if addresses else management

    def node_config(cur, agent_id: int) -> dict[str, Any] | None:
        """The configuration of one node, unsigned; None: relay is off for it."""
        cur.execute(
            """SELECT n.enabled, n.accept_transit, n.forward_transit, n.direct_allowed, n.port, n.listen_addresses,
                      n.allowed_networks, n.max_hops, a.public_id::text, s.public_id::text, s.organization_id,
                      a.agent_status, host(s.management_ip)
               FROM agent_relay_nodes n JOIN server_agents a ON a.id=n.agent_id JOIN servers s ON s.id=a.server_id
               WHERE n.agent_id=%s AND s.deleted_at IS NULL""",
            (agent_id,),
        )
        row = cur.fetchone()
        if not row:
            return None
        (
            enabled,
            accept,
            forward,
            direct,
            port,
            listen,
            networks,
            max_hops,
            agent,
            server,
            organization,
            status,
            management,
        ) = row
        options = settings(cur)
        active = bool(options["enabled"] and enabled and status not in ("revoked", "disabled"))
        cur.execute(
            """SELECT l.from_agent=%(me)s AS send, other.public_id::text, os.public_id::text, n.listen_addresses,
                      host(os.management_ip), n.port, l.priority
               FROM agent_relay_links l
               JOIN server_agents other ON other.id = CASE WHEN l.from_agent=%(me)s THEN l.to_agent ELSE l.from_agent END
               JOIN servers os ON os.id=other.server_id
               JOIN agent_relay_nodes n ON n.agent_id=other.id
               WHERE (l.from_agent=%(me)s OR l.to_agent=%(me)s) AND l.enabled AND l.approved AND n.enabled
                 AND other.agent_status NOT IN ('revoked','disabled') AND os.deleted_at IS NULL
                 AND os.organization_id=%(organization)s
               ORDER BY l.priority, 2""",
            {"me": agent_id, "organization": organization},
        )
        peers: dict[str, dict[str, Any]] = {}
        for send, peer, peer_server, peer_listen, peer_management, peer_port, priority in cur.fetchall():
            entry = peers.setdefault(
                peer,
                {
                    "agent": peer,
                    "server": peer_server,
                    "address": peer_address((peer_listen, peer_management)),
                    "port": peer_port,
                    "priority": priority,
                    "send": False,
                    "receive": False,
                },
            )
            entry["send" if send else "receive"] = True
            entry["priority"] = min(entry["priority"], priority)
        return {
            "agent": agent,
            "server": server,
            "organization": organization,
            "enabled": active,
            "port": port,
            # Without addresses of its own the node listens on its management address only.
            "listen_addresses": [str(item) for item in listen] or ([management] if management else []),
            "accept_transit": bool(accept and active),
            "forward_transit": bool(forward and active),
            "direct_allowed": bool(direct),
            "max_hops": min(max_hops, options["max_hops"]),
            "allowed_networks": [str(item) for item in networks],
            "peers": sorted(peers.values(), key=lambda p: (p["priority"], p["agent"])),
            "settings": options,
        }

    def signed_config(cur, loaded, agent_id: int, now: float) -> tuple[dict, dict, int] | None:
        """(signed relay_config, trust, organization) of one node; None: it has no node."""
        config = node_config(cur, agent_id)
        if config is None:
            return None
        options, organization = config.pop("settings"), config.pop("organization")
        trust = trust_document(cur, loaded, organization, options, now)
        body = {
            **config,
            "version": trust["version"],
            "issued_at": trust["issued_at"],
            "valid_until": trust["valid_until"],
            "trust": trust,
        }
        return rc.sign_document(loaded.signer_key, "relay_config", body), trust, organization

    def downstream_of(cur, agent_id: int, depth: int) -> list[int]:
        """Nodes whose way to Central may lead through this one: who hands events to it, and so on.

        Their configurations travel with it, so that a node without Central learns
        what changed for it from its neighbours (docs 3.10).
        """
        found: list[int] = []
        level = [agent_id]
        for _ in range(depth):
            cur.execute(
                """SELECT DISTINCT l.from_agent FROM agent_relay_links l
                   JOIN agent_relay_nodes n ON n.agent_id=l.from_agent
                   WHERE l.to_agent = ANY(%s) AND l.enabled AND l.approved AND n.enabled""",
                (level,),
            )
            level = [row[0] for row in cur.fetchall() if row[0] != agent_id and row[0] not in found]
            if not level:
                break
            found += level
        return found[:MAX_DOWNSTREAM]

    def signed_documents(cur, agent_id: int) -> dict[str, Any] | None:
        if node_config(cur, agent_id) is None:  # most agents have no node: nothing else is done for them
            return None
        loaded = keys()
        if loaded is None:
            return None
        publish_keys(cur, loaded)
        now = time.time()
        own = signed_config(cur, loaded, agent_id, now)
        if own is None:
            return None
        config, trust, organization = own
        downstream = []
        for other in downstream_of(cur, agent_id, settings(cur)["max_hops"]):
            signed = signed_config(cur, loaded, other, now)
            if signed is not None and signed[2] == organization:
                downstream.append(signed[0])
        return {
            "config": config,
            "trust": rc.sign_document(loaded.signer_key, "relay_trust", {**trust, "organization": organization}),
            "downstream": downstream,
            "ca": rc.b64(rc.certificate_der(loaded.ca)),
        }

    def issue_certificate(cur, loaded, agent_row, public_key, replaces: str | None) -> Any:
        agent_id, agent_public, _, server_public = agent_row[:4]
        days = settings(cur)["certificate_days"]
        certificate = rc.issue_agent(loaded.ca_key, loaded.ca, public_key, str(agent_public), str(server_public), days)
        not_before, not_after = rc.validity(certificate)
        cur.execute(
            """INSERT INTO agent_relay_certificates
               (serial, agent_id, public_key, fingerprint, certificate, not_before, not_after, replaces)
               VALUES (%s,%s,%s,%s,%s,to_timestamp(%s),to_timestamp(%s),%s)""",
            (
                rc.serial(certificate),
                agent_id,
                rc.raw_public(public_key),
                rc.fingerprint(certificate),
                rc.certificate_der(certificate),
                not_before,
                not_after,
                replaces,
            ),
        )
        return certificate

    # ------------------------------------------------------- registration

    @app.post("/api/v1/agents/relay/register")
    def register(data: AgentRegistration):
        loaded = keys()
        if loaded is None:
            return error(503, "Relay keys of Central are not installed (relay_keys.py --init).")
        # The token burns now, also if the request below is refused.
        with get_database_connection() as conn, conn.cursor() as cur:
            cur.execute(
                """UPDATE agent_relay_registrations SET used_at=NOW()
                   WHERE token_sha256=%s AND used_at IS NULL AND expires_at > NOW()
                   RETURNING server_id, relay_only""",
                (_sha256(data.token),),
            )
            registration = cur.fetchone()
        if not registration:
            logger.warning("Relay registration refused: token invalid, used or expired")
            return error(401, "Registration token is invalid, used or expired.")
        try:
            public_key = rc.load_csr(data.csr.encode("ascii"))
        except (rc.RelayCryptoError, UnicodeError):
            return error(422, "The certificate request is not valid. Ask for a new registration token.")
        with get_database_connection() as conn, conn.cursor() as cur:
            cur.execute(
                """SELECT a.id, a.public_id, s.id, s.public_id, a.agent_status FROM servers s
                   JOIN server_agents a ON a.server_id=s.id WHERE s.id=%s AND s.deleted_at IS NULL FOR UPDATE OF a""",
                (registration[0],),
            )
            agent = cur.fetchone()
            if not agent or agent[4] in ("revoked", "disabled"):
                return error(409, "The server has no agent that may be registered.")
            publish_keys(cur, loaded)
            ensure_node(cur, agent[0], registration[1])
            certificate = issue_certificate(cur, loaded, agent, public_key, None)
            documents = signed_documents(cur, agent[0])
            audit_trail.record(cur, None, "relay.register", "server", str(agent[3]), {"serial": rc.serial(certificate)})
        logger.info("Relay certificate %s issued to agent %s", rc.serial(certificate), agent[1])
        return {
            "success": True,
            "agent": str(agent[1]),
            "server": str(agent[3]),
            "certificate": rc.b64(rc.certificate_der(certificate)),
            "ca": rc.b64(rc.certificate_der(loaded.ca)),
            "signer": rc.b64(rc.certificate_der(loaded.signer)),
            **(documents or {}),
        }

    # ------------------------------------------------------------- events

    def certificate_for(cur, agent_id: int, at: int, der: bytes | None = None):
        """(serial, key) of a certificate of the agent trusted at that moment, or a refusal."""
        if der is not None:
            cur.execute(
                """SELECT serial, certificate, revoked_at, compromised_since FROM agent_relay_certificates
                   WHERE agent_id=%s AND fingerprint=%s""",
                (agent_id, hashlib.sha256(der).hexdigest()),
            )
        else:
            cur.execute(
                """SELECT serial, certificate, revoked_at, compromised_since FROM agent_relay_certificates
                   WHERE agent_id=%s ORDER BY not_after DESC LIMIT 8""",
                (agent_id,),
            )
        rows = cur.fetchall()
        if not rows:
            return None, "unknown_certificate"
        loaded = keys()
        reason = "certificate_not_valid"
        for serial, certificate, revoked_at, _ in rows:
            # Times in an envelope are written by whoever holds the key, so a
            # stolen key could date anything before the compromise: after a
            # revocation nothing signed with it counts any more.
            if revoked_at is not None:
                reason = "revoked"
                continue
            try:
                key = rc.check_issued(rc.load_certificate(bytes(certificate)), loaded.ca, at)
            except rc.RelayCryptoError:
                continue
            return (serial, key), None
        return None, reason

    def agent_by_public(cur, public_id: str):
        try:
            UUID(public_id)
        except ValueError:
            return None
        cur.execute(
            """SELECT a.id, a.public_id::text, s.id, s.public_id::text, s.organization_id, a.agent_status, s.name,
                      n.enabled, n.accept_transit, n.forward_transit, n.max_hops
               FROM server_agents a JOIN servers s ON s.id=a.server_id
               LEFT JOIN agent_relay_nodes n ON n.agent_id=a.id
               WHERE a.public_id=%s AND s.deleted_at IS NULL""",
            (public_id,),
        )
        return cur.fetchone()

    def link_allowed(cur, sender: int, receiver: int) -> bool:
        cur.execute(
            "SELECT 1 FROM agent_relay_links WHERE from_agent=%s AND to_agent=%s AND enabled AND approved",
            (sender, receiver),
        )
        return cur.fetchone() is not None

    def check_envelope(cur, envelope: Any, carrier: tuple, options: dict, now: float):
        """(source row, serial, event, path) or raises RelayCryptoError with the reason."""
        envelope = rc.check_shape(envelope)
        header = envelope["header"]
        source = agent_by_public(cur, header["origin"]["agent"])
        if not source or source[3] != header["origin"]["server"]:
            raise rc.RelayCryptoError("unknown_source")
        if source[5] in ("revoked", "disabled"):
            raise rc.RelayCryptoError("source_revoked")
        if source[4] != carrier[4]:
            raise rc.RelayCryptoError("other_organization")
        if source[7] is not True:
            raise rc.RelayCryptoError("relay_off_for_source")
        sealed = header["sealed_at"]
        if sealed > now + FUTURE_TOLERANCE or sealed < now - options["max_event_age_days"] * 86400:
            raise rc.RelayCryptoError("too_old_or_in_future")
        der = rc.unb64(envelope["cert"])
        certificate = rc.load_certificate(der)
        if rc.identity_of(certificate) != (source[1], source[3]):
            raise rc.RelayCryptoError("certificate_of_another_agent")
        found, refusal = certificate_for(cur, source[0], sealed, der)
        if refusal:
            raise rc.RelayCryptoError(refusal)
        serial, source_key = found
        rc.verify_source(envelope, source_key)

        # The way: source -> hops[0] -> ... -> hops[-1], which is the carrier.
        hops = envelope["hops"]
        if len(hops) > min(header["max_hops"], options["max_hops"]):
            raise rc.RelayCryptoError("too_many_hops")
        names = [header["origin"]["agent"], *(hop["agent"] for hop in hops)]
        if len(set(names)) != len(names):
            raise rc.RelayCryptoError("loop")
        if names[-1] != carrier[1]:
            raise rc.RelayCryptoError("carrier_not_last_hop")
        previous = source
        path = []
        for number, hop in enumerate(hops):
            node = agent_by_public(cur, hop["agent"])
            if (
                not node
                or node[5] in ("revoked", "disabled")
                or node[4] != carrier[4]
                or node[7] is not True
                or not node[8]
                or not node[9]
            ):
                raise rc.RelayCryptoError("hop_not_allowed")
            if not link_allowed(cur, previous[0], node[0]):
                raise rc.RelayCryptoError("link_not_allowed")
            if hop["received_at"] > now + FUTURE_TOLERANCE:
                raise rc.RelayCryptoError("too_old_or_in_future")
            found, refusal = certificate_for(cur, node[0], hop["received_at"])
            if refusal:
                raise rc.RelayCryptoError("hop_" + refusal)
            rc.verify_hop(envelope, number, found[1])
            path.append({"agent": hop["agent"], "server": node[3], "name": node[6], "received_at": hop["received_at"]})
            previous = node
        loaded = keys()
        event = rc.open_content(envelope, loaded.decrypting())
        return source, serial, event, path

    def bump_stats(cur, agent_id: int, column: str, amount: int = 1) -> None:
        cur.execute(
            f"""INSERT INTO agent_relay_stats (agent_id, hour, {column}) VALUES (%s, date_trunc('hour', NOW()), %s)
                ON CONFLICT (agent_id, hour) DO UPDATE SET {column} = agent_relay_stats.{column} + EXCLUDED.{column}""",
            (agent_id, amount),
        )

    def note_sequence(cur, agent_id: int, seq: int, options: dict) -> None:
        """Record seq; numbers skipped and not seen within the time become one event."""
        cur.execute("""INSERT INTO agent_relay_sequences (agent_id) VALUES (%s) ON CONFLICT DO NOTHING""", (agent_id,))
        cur.execute(
            "SELECT max_seq, gaps, reported FROM agent_relay_sequences WHERE agent_id=%s FOR UPDATE", (agent_id,)
        )
        max_seq, gaps, reported = cur.fetchone()
        gaps = [list(r) for r in _ranges(gaps)]
        if seq > max_seq + 1 and max_seq > 0:
            gaps.append([max_seq + 1, seq, time.time()])
        elif seq <= max_seq:
            gaps = [g for part in gaps for g in _without(part, seq)]
        cur.execute(
            """UPDATE agent_relay_sequences SET max_seq=GREATEST(max_seq,%s), gaps=%s::int8multirange, updated_at=NOW()
               WHERE agent_id=%s""",
            (seq, _multirange(gaps), agent_id),
        )
        # When each gap opened is kept in agent_relay_nodes.state, the range type has no room for it.
        cur.execute("SELECT state FROM agent_relay_nodes WHERE agent_id=%s FOR UPDATE", (agent_id,))
        row = cur.fetchone()
        state = dict(row[0]) if row else {}
        opened = {key: value for key, value in (state.get("gaps_opened") or {}).items()}
        for start, end, *at in gaps:
            opened.setdefault(f"{start}-{end}", at[0] if at else time.time())
        live = {f"{start}-{end}" for start, end, *_ in gaps}
        opened = {key: value for key, value in opened.items() if key in live}
        overdue = [key for key, at in opened.items() if time.time() - at > options["gap_timeout_minutes"] * 60]
        state["gaps_opened"] = opened
        cur.execute("UPDATE agent_relay_nodes SET state=%s WHERE agent_id=%s", (Jsonb(state), agent_id))
        new = [key for key in overdue if key not in set(_keys(reported))]
        if new:
            cur.execute(
                """INSERT INTO security_events (organization_id, server_id, agent_id, event_type, severity, source,
                                                title, details)
                   SELECT s.organization_id, s.id, a.id, 'relay_events_missing', 'high', 'central', %s, %s
                   FROM server_agents a JOIN servers s ON s.id=a.server_id WHERE a.id=%s""",
                ("События сервера потерялись в пути", Jsonb({"missing": new}), agent_id),
            )
            cur.execute(
                "UPDATE agent_relay_sequences SET reported = reported + %s::int8multirange WHERE agent_id=%s",
                (_multirange([[int(k.split("-")[0]), int(k.split("-")[1])] for k in new]), agent_id),
            )

    def lost_central(cur, source: tuple, problem: dict, path: list, reports: list) -> None:
        """The server cannot reach Central and says why, through its neighbours (as relay v1 did):
        an event for people and notifications, the way on the connection map, a line in the report file."""
        stage = problem.get("stage")
        if stage not in STAGES:
            return
        server_name = source[6]
        chain = " → ".join([server_name, *(hop["name"] for hop in path), "Central"])
        since = problem.get("since") if type(problem.get("since")) is int else None
        details = {"chain": chain, "cause": STAGES[stage], "error": str(problem.get("error", ""))[:200]}
        if since is not None:
            details["no_answer_since"] = since
        cur.execute(
            """SELECT 1 FROM security_events WHERE server_id=%s AND event_type='central_unreachable'
               AND details->>'cause'=%s AND received_at > NOW() - make_interval(mins => %s)""",
            (source[2], STAGES[stage], REPEAT_EVENT_MINUTES),
        )
        if not cur.fetchone():
            cur.execute(
                """INSERT INTO security_events
                   (organization_id, server_id, agent_id, event_type, severity, source, title, details)
                   VALUES (%s,%s,%s,'central_unreachable','critical','relay','Сервер не может связаться с Central',%s)""",
                (source[4], source[2], source[0], Jsonb(details)),
            )
            reports.append(
                (
                    f"Сервер «{server_name}» не может связаться с Central",
                    [f"Причина: {details['cause']}", f"Ошибка агента: {details['error']}", f"Цепочка: {chain}"],
                )
            )
        # The connection map shows the way the word came (connection_map.py, route).
        route = {
            "path": [hop["server"] for hop in path],
            "stage": stage,
            "at": time.time(),
            "sent_at": int(time.time()),
        }
        cur.execute("UPDATE servers SET metadata = metadata || %s WHERE id=%s", (Jsonb({"relay": route}), source[2]))

    def tamper(cur, carrier: tuple, rejected: list[dict]) -> None:
        cur.execute(
            """INSERT INTO security_events (organization_id, server_id, agent_id, event_type, severity, source,
                                            title, details)
               VALUES (%s,%s,%s,'relay_tamper_detected','high','central',%s,%s)""",
            (
                carrier[4],
                carrier[2],
                carrier[0],
                "Через сервер пришли неподлинные события",
                Jsonb({"carrier": carrier[6], "rejected": rejected[:20], "count": len(rejected)}),
            ),
        )

    def store_event(cur, source: tuple, serial: str, event: dict, path: list, seq: int) -> str:
        try:
            parsed = parse_event(event)
        except ValidationError:
            return "rejected:event_damaged"
        row = event_row(parsed)
        cur.execute(
            """INSERT INTO security_events
               (public_id, organization_id, server_id, agent_id, event_type, severity, source, source_ip, title,
                details, occurred_at, delivery_path, origin_seq, signer_serial)
               SELECT %(public_id)s::uuid, %(organization_id)s, %(server_id)s, %(agent_id)s, %(event_type)s,
                      %(severity)s, 'agent', %(source_ip)s::inet, %(title)s, %(details)s::jsonb,
                      to_timestamp(%(occurred_at)s), %(path)s, %(seq)s, %(serial)s
               WHERE NOT EXISTS (SELECT 1 FROM purged_event_ids WHERE public_id=%(public_id)s::uuid)
               ON CONFLICT (public_id) DO NOTHING""",
            {
                **row,
                "organization_id": source[4],
                "server_id": source[2],
                "agent_id": source[0],
                "path": Jsonb([{k: hop[k] for k in ("agent", "server", "name", "received_at")} for hop in path])
                if path
                else None,
                "seq": seq,
                "serial": serial,
            },
        )
        return "stored" if cur.rowcount else "duplicate"

    def service_event(
        cur, loaded, source: tuple, serial: str, event: dict, path: list, reports: list
    ) -> tuple[str, dict]:
        details = event.get("details") if isinstance(event.get("details"), dict) else {}
        if event.get("event_type") == "relay_status":
            if isinstance(details.get("central"), dict):
                lost_central(cur, source, details["central"], path, reports)
            state = {k: details.get(k) for k in ("queue", "neighbours", "errors", "candidates", "version")}
            distance = details.get("distance")
            cur.execute(
                """UPDATE agent_relay_nodes SET state = state || %s, last_relay_seen_at=NOW(), updated_at=NOW(),
                          distance = %s WHERE agent_id=%s""",
                (
                    Jsonb({**state, "reported_at": time.time()}),
                    distance if type(distance) is int and 0 <= distance <= 99 else None,
                    source[0],
                ),
            )
            return "stored", {}
        # relay_cert_renew: a new key, asked for with the old one.
        try:
            public_key = rc.load_csr(str(details.get("csr", "")).encode("ascii"))
        except (rc.RelayCryptoError, UnicodeError):
            return "rejected:csr_invalid", {}
        cur.execute(
            "SELECT id, public_id, server_id, (SELECT public_id FROM servers WHERE id=server_id) FROM server_agents WHERE id=%s",
            (source[0],),
        )
        agent_row = cur.fetchone()
        certificate = issue_certificate(cur, loaded, agent_row, public_key, serial)
        audit_trail.record(
            cur,
            None,
            "relay.certificate_renewed",
            "server",
            source[3],
            {"serial": rc.serial(certificate), "replaces": serial},
        )
        return "stored", {"certificate": rc.b64(rc.certificate_der(certificate))}

    @app.post("/api/v1/agents/relay/events")
    def relayed_events(data: EnvelopeBatch, request: Request, authorization: str | None = Header(default=None)):
        loaded = keys()
        if loaded is None:
            return error(503, "Relay keys of Central are not installed.")
        length = request.headers.get("content-length", "")
        if not length.isdigit() or int(length) > MAX_BODY:
            return error(413, "The batch is too large.")
        now = time.time()
        results: list[dict[str, Any]] = []
        receipts: dict[str, dict[str, Any]] = {}
        with get_database_connection() as conn, conn.cursor() as cur:
            carrier_ids = agent_from_token(cur, authorization)
            if not carrier_ids:
                return error(401, "Agent token is invalid or revoked.")
            cur.execute("SELECT public_id::text FROM server_agents WHERE id=%s", (carrier_ids[0],))
            carrier = agent_by_public(cur, cur.fetchone()[0])
            options = settings(cur)
            if not options["enabled"]:
                return error(403, "Agent Relay is switched off in Central.")
            rejected = []
            reports: list[tuple[str, list[str]]] = []  # outage files, written after the transaction
            resealed: dict[tuple, list[str]] = {}
            carried = duplicates = 0
            for envelope in data.envelopes:
                event_id = (
                    str((envelope.get("header") or {}).get("event_id", ""))[:64] if isinstance(envelope, dict) else ""
                )
                try:
                    with conn.transaction():
                        source, serial, event, path = check_envelope(cur, envelope, carrier, options, now)
                        header = envelope["header"]
                        extra: dict[str, Any] = {}
                        if event.get("event_type") in SERVICE_EVENTS:
                            status, extra = service_event(cur, loaded, source, serial, event, path, reports)
                        else:
                            status = store_event(cur, source, serial, event, path, header["seq"])
                        if status.startswith("rejected"):
                            raise rc.RelayCryptoError(status.split(":", 1)[1])
                        note_sequence(cur, source[0], header["seq"], options)
                        bump_stats(cur, source[0], "originated")
                        receipt = receipts.setdefault(source[1], {"agent": source[1], "event_ids": [], "renewed": {}})
                        receipt["event_ids"].append(header["event_id"])
                        if extra.get("certificate"):
                            receipt["renewed"][header["event_id"]] = extra["certificate"]
                        if header.get("resealed") is True:
                            resealed.setdefault(source, []).append(header["event_id"])
                        if path:
                            carried += 1
                        duplicates += status == "duplicate"
                        results.append({"event_id": header["event_id"], "result": status})
                except (rc.RelayCryptoError, psycopg.Error, KeyError, TypeError, ValueError, AttributeError) as problem:
                    reason = str(problem) if isinstance(problem, rc.RelayCryptoError) else "damaged"
                    results.append({"event_id": event_id, "result": f"rejected:{reason}"})
                    rejected.append({"event_id": event_id, "reason": reason})
            for source, identifiers in resealed.items():
                # Signed again with the new key after the server was registered again (docs 5): people decide.
                cur.execute(
                    """INSERT INTO security_events (organization_id, server_id, agent_id, event_type, severity,
                                                    source, title, details)
                       VALUES (%s,%s,%s,'relay_events_resealed','medium','central',%s,%s)""",
                    (
                        source[4],
                        source[2],
                        source[0],
                        "События запечатаны заново после повторной регистрации",
                        Jsonb({"event_ids": identifiers[:50], "count": len(identifiers)}),
                    ),
                )
            if carried:
                bump_stats(cur, carrier[0], "carried", carried)
            if duplicates:
                bump_stats(cur, carrier[0], "duplicates", duplicates)
            if rejected:
                bump_stats(cur, carrier[0], "rejected", len(rejected))
                tamper(cur, carrier, rejected)
                logger.warning("%d relayed envelopes from carrier %s refused", len(rejected), carrier[1])
        while reports:  # written after the transaction, never inside it
            write_report(*reports.pop())
        issued = int(now)
        signed = [
            rc.sign_document(loaded.signer_key, "receipt", {**receipt, "issued_at": issued})
            for receipt in receipts.values()
        ]
        return {"success": True, "results": results, "receipts": signed}

    # ------------------------------------------------------ administrators

    def admin_node(cur, access, server: UUID, permission: str, lock: bool = False):
        row = node_of_server(cur, str(server), lock)
        if not row:
            return None, error(404, "Server was not found.")
        if not access.allows(permission, "server", row[2]):
            return None, outside("server")
        return row, None

    def node_view(cur, agent_id: int) -> dict[str, Any]:
        cur.execute(
            """SELECT n.enabled, n.accept_transit, n.forward_transit, n.direct_allowed, n.relay_only, n.port,
                      n.listen_addresses, n.allowed_networks, n.max_hops, n.distance, n.last_relay_seen_at, n.status,
                      n.state, s.public_id, s.name, a.public_id, a.agent_status
               FROM agent_relay_nodes n JOIN server_agents a ON a.id=n.agent_id JOIN servers s ON s.id=a.server_id
               WHERE n.agent_id=%s""",
            (agent_id,),
        )
        row = cur.fetchone()
        cur.execute(
            """SELECT serial, fingerprint, not_before, not_after, revoked_at, revoked_reason, compromised_since
               FROM agent_relay_certificates WHERE agent_id=%s ORDER BY not_before DESC LIMIT 5""",
            (agent_id,),
        )
        certificates = [
            {
                "serial": c[0],
                "fingerprint": c[1],
                "not_before": _iso(c[2]),
                "not_after": _iso(c[3]),
                "revoked_at": _iso(c[4]),
                "revoked_reason": c[5],
                "compromised_since": _iso(c[6]),
            }
            for c in cur.fetchall()
        ]
        state = dict(row[12] or {})
        state.pop("gaps_opened", None)
        return {
            "server": str(row[13]),
            "server_name": row[14],
            "agent": str(row[15]),
            "agent_status": row[16],
            "enabled": row[0],
            "accept_transit": row[1],
            "forward_transit": row[2],
            "direct_allowed": row[3],
            "relay_only": row[4],
            "port": row[5],
            "listen_addresses": [str(a) for a in row[6]],
            "allowed_networks": [str(n) for n in row[7]],
            "max_hops": row[8],
            "distance": row[9],
            "last_relay_seen_at": _iso(row[10]),
            "status": row[11],
            "state": state,
            "certificates": certificates,
        }

    def visible_nodes(cur, access) -> list[int]:
        cur.execute(
            """SELECT n.agent_id, a.server_id FROM agent_relay_nodes n JOIN server_agents a ON a.id=n.agent_id
               JOIN servers s ON s.id=a.server_id WHERE s.deleted_at IS NULL ORDER BY s.name, n.agent_id"""
        )
        return [agent for agent, server in cur.fetchall() if access.allows("agents.view", "server", server)]

    @app.get("/api/v1/admin/relay/settings")
    def get_settings(authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "agents.view")
        if denied:
            return denied
        with get_database_connection() as conn, conn.cursor() as cur:
            # Agents that still run relay v1: Central switches it off for them, Desktop names them.
            cur.execute(
                """SELECT s.id, s.name FROM server_agents a JOIN servers s ON s.id=a.server_id
                   WHERE s.deleted_at IS NULL AND a.agent_status NOT IN ('revoked','disabled')
                     AND a.metadata->'state'->'modules' @> '[{"name": "relay", "enabled": true}]'::jsonb
                   ORDER BY s.name"""
            )
            old = [name for server, name in cur.fetchall() if access.allows("agents.view", "server", server)]
            return {"success": True, "settings": settings(cur), "keys_installed": keys() is not None, "v1_servers": old}

    @app.put("/api/v1/admin/relay/settings")
    def put_settings(data: RelaySettings, authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "agents.configure")
        if denied:
            return denied
        if not access.full:
            return outside("installation")  # one setting for every server
        with get_database_connection() as conn, conn.cursor() as cur:
            value = data.model_dump()
            cur.execute(
                "UPDATE system_settings SET setting_value=%s, updated_by=%s, updated_at=NOW() "
                "WHERE organization_id IS NULL AND setting_key=%s",
                (Jsonb(value), access.user_id, SETTINGS_KEY),
            )
            if not cur.rowcount:
                cur.execute(
                    """INSERT INTO system_settings (setting_key, setting_value, description, updated_by)
                       VALUES (%s,%s,'Agent Relay v2.',%s)""",
                    (SETTINGS_KEY, Jsonb(value), access.user_id),
                )
            audit_trail.record(
                cur, access.user_id, "relay.settings", "system_setting", SETTINGS_KEY, value, access=access
            )
            return {"success": True, "settings": settings(cur)}

    @app.get("/api/v1/admin/relay/nodes")
    def list_nodes(authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "agents.view")
        if denied:
            return denied
        with get_database_connection() as conn, conn.cursor() as cur:
            return {"success": True, "nodes": [node_view(cur, agent) for agent in visible_nodes(cur, access)]}

    @app.put("/api/v1/admin/relay/nodes/{server}")
    def change_node(server: UUID, data: NodeChange, authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "agents.configure")
        if denied:
            return denied
        changes = data.model_dump(exclude_none=True)
        try:
            if "listen_addresses" in changes:
                changes["listen_addresses"] = [str(ipaddress.ip_address(a)) for a in changes["listen_addresses"]]
            if "allowed_networks" in changes:
                changes["allowed_networks"] = [
                    str(ipaddress.ip_network(n, strict=False)) for n in changes["allowed_networks"]
                ]
        except ValueError:
            return error(422, "An address or network is not valid.")
        with get_database_connection() as conn, conn.cursor() as cur:
            row, failed = admin_node(cur, access, server, "agents.configure", lock=True)
            if failed:
                return failed
            ensure_node(cur, row[0])
            for column, value in changes.items():
                cast = {"listen_addresses": "::inet[]", "allowed_networks": "::cidr[]"}.get(column, "")
                cur.execute(
                    f"UPDATE agent_relay_nodes SET {column}=%s{cast}, updated_at=NOW() WHERE agent_id=%s",
                    (value, row[0]),
                )
            cur.execute(
                """UPDATE agent_relay_nodes SET status = CASE WHEN NOT enabled THEN 'off'
                          WHEN status='off' THEN 'pending' ELSE status END WHERE agent_id=%s""",
                (row[0],),
            )
            audit_trail.record(cur, access.user_id, "relay.node", "server", str(server), changes, access=access)
            return {"success": True, "node": node_view(cur, row[0])}

    @app.post("/api/v1/admin/relay/registrations")
    def create_registration(data: RegistrationRequest, authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "agents.enroll")
        if denied:
            return denied
        token = secrets.token_urlsafe(32)
        with get_database_connection() as conn, conn.cursor() as cur:
            row, failed = admin_node(cur, access, data.server, "agents.enroll")
            if failed:
                return failed
            if row[6] in ("revoked", "disabled"):
                return error(409, "The agent of this server is revoked.")
            cur.execute(
                """UPDATE agent_relay_registrations SET used_at=NOW() WHERE server_id=%s AND used_at IS NULL""",
                (row[2],),
            )
            cur.execute(
                """INSERT INTO agent_relay_registrations (server_id, token_sha256, relay_only, created_by, expires_at)
                   VALUES (%s,%s,%s,%s,NOW() + make_interval(mins => %s))""",
                (row[2], _sha256(token), data.relay_only, access.user_id, REGISTRATION_MINUTES),
            )
            audit_trail.record(
                cur,
                access.user_id,
                "relay.registration",
                "server",
                str(data.server),
                {"relay_only": data.relay_only},
                access=access,
            )
        return {"success": True, "token": token, "expires_in_minutes": REGISTRATION_MINUTES}

    def link_rows(cur, access) -> list[dict[str, Any]]:
        cur.execute(
            """SELECT fs.public_id, fs.name, ts.public_id, ts.name, l.priority, l.enabled, l.origin, l.approved,
                      l.state, l.last_ok_at, l.last_error, l.last_checked_at, fs.id, ts.id
               FROM agent_relay_links l
               JOIN server_agents fa ON fa.id=l.from_agent JOIN servers fs ON fs.id=fa.server_id
               JOIN server_agents ta ON ta.id=l.to_agent JOIN servers ts ON ts.id=ta.server_id
               ORDER BY fs.name, ts.name"""
        )
        return [
            {
                "from_server": str(r[0]),
                "from_name": r[1],
                "to_server": str(r[2]),
                "to_name": r[3],
                "priority": r[4],
                "enabled": r[5],
                "origin": r[6],
                "approved": r[7],
                "state": r[8],
                "last_ok_at": _iso(r[9]),
                "last_error": r[10],
                "last_checked_at": _iso(r[11]),
            }
            for r in cur.fetchall()
            if access.allows("agents.view", "server", r[12]) and access.allows("agents.view", "server", r[13])
        ]

    @app.get("/api/v1/admin/relay/links")
    def list_links(authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "agents.view")
        if denied:
            return denied
        with get_database_connection() as conn, conn.cursor() as cur:
            return {"success": True, "links": link_rows(cur, access)}

    @app.put("/api/v1/admin/relay/links")
    def put_link(data: LinkChange, authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "agents.configure")
        if denied:
            return denied
        with get_database_connection() as conn, conn.cursor() as cur:
            sender, failed = admin_node(cur, access, data.from_server, "agents.configure")
            if failed:
                return failed
            receiver, failed = admin_node(cur, access, data.to_server, "agents.configure")
            if failed:
                return failed
            if sender[0] == receiver[0]:
                return error(422, "A server cannot be its own neighbour.")
            if sender[4] != receiver[4]:
                return error(422, "Neighbours have to belong to the same organization.")
            ensure_node(cur, sender[0])
            ensure_node(cur, receiver[0])
            cur.execute(
                """INSERT INTO agent_relay_links (from_agent, to_agent, priority, enabled, approved, origin)
                   VALUES (%s,%s,%s,%s,%s,'admin')
                   ON CONFLICT (from_agent, to_agent) DO UPDATE SET priority=EXCLUDED.priority,
                       enabled=EXCLUDED.enabled, approved=EXCLUDED.approved""",
                (sender[0], receiver[0], data.priority, data.enabled, data.approved),
            )
            audit_trail.record(
                cur,
                access.user_id,
                "relay.link",
                "server",
                str(data.from_server),
                {**data.model_dump(mode="json")},
                access=access,
            )
            return {"success": True, "links": link_rows(cur, access)}

    @app.delete("/api/v1/admin/relay/links/{from_server}/{to_server}")
    def delete_link(from_server: UUID, to_server: UUID, authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "agents.configure")
        if denied:
            return denied
        with get_database_connection() as conn, conn.cursor() as cur:
            sender, failed = admin_node(cur, access, from_server, "agents.configure")
            if failed:
                return failed
            receiver, failed = admin_node(cur, access, to_server, "agents.configure")
            if failed:
                return failed
            cur.execute("DELETE FROM agent_relay_links WHERE from_agent=%s AND to_agent=%s", (sender[0], receiver[0]))
            if not cur.rowcount:
                return error(404, "There is no such link.")
            audit_trail.record(
                cur,
                access.user_id,
                "relay.link_deleted",
                "server",
                str(from_server),
                {"to_server": str(to_server)},
                access=access,
            )
            return {"success": True}

    @app.get("/api/v1/admin/relay/status")
    def relay_status(authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "agents.view")
        if denied:
            return denied
        with get_database_connection() as conn, conn.cursor() as cur:
            nodes = [node_view(cur, agent) for agent in visible_nodes(cur, access)]
            return {
                "success": True,
                "settings": settings(cur),
                "nodes": [
                    {k: n[k] for k in ("server", "server_name", "enabled", "status", "distance", "last_relay_seen_at")}
                    for n in nodes
                ],
                "links": link_rows(cur, access),
            }

    @app.get("/api/v1/admin/relay/undelivered")
    def undelivered(authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "agents.view")
        if denied:
            return denied
        with get_database_connection() as conn, conn.cursor() as cur:
            answer = []
            for agent in visible_nodes(cur, access):
                view = node_view(cur, agent)
                cur.execute("SELECT max_seq, gaps::text FROM agent_relay_sequences WHERE agent_id=%s", (agent,))
                row = cur.fetchone()
                answer.append(
                    {
                        "server": view["server"],
                        "server_name": view["server_name"],
                        "queue": view["state"].get("queue"),
                        "max_seq": row[0] if row else 0,
                        "missing": row[1] if row else "{}",
                    }
                )
            return {"success": True, "servers": answer}

    @app.get("/api/v1/admin/relay/stats")
    def stats(hours: int = 24, authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "agents.view")
        if denied:
            return denied
        hours = max(1, min(hours, 24 * 31))
        with get_database_connection() as conn, conn.cursor() as cur:
            cur.execute(
                """SELECT s.public_id, s.name, s.id, SUM(t.carried), SUM(t.originated), SUM(t.duplicates), SUM(t.rejected)
                   FROM agent_relay_stats t JOIN server_agents a ON a.id=t.agent_id JOIN servers s ON s.id=a.server_id
                   WHERE t.hour > NOW() - make_interval(hours => %s) GROUP BY s.public_id, s.name, s.id ORDER BY s.name""",
                (hours,),
            )
            rows = [
                {
                    "server": str(r[0]),
                    "server_name": r[1],
                    "carried": r[3],
                    "originated": r[4],
                    "duplicates": r[5],
                    "rejected": r[6],
                }
                for r in cur.fetchall()
                if access.allows("agents.view", "server", r[2])
            ]
            return {"success": True, "hours": hours, "servers": rows}

    @app.get("/api/v1/admin/relay/errors")
    def errors(authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "security.events.view")
        if denied:
            return denied
        with get_database_connection() as conn, conn.cursor() as cur:
            cur.execute(
                """SELECT e.public_id, e.event_type, e.severity, e.title, e.details, e.occurred_at, s.public_id, s.name, s.id
                   FROM security_events e LEFT JOIN servers s ON s.id=e.server_id
                   WHERE e.event_type IN ('relay_tamper_detected','relay_events_missing')
                   ORDER BY e.occurred_at DESC LIMIT 200"""
            )
            events = [
                {
                    "public_id": str(r[0]),
                    "event_type": r[1],
                    "severity": r[2],
                    "title": r[3],
                    "details": r[4],
                    "occurred_at": _iso(r[5]),
                    "server": str(r[6]) if r[6] else None,
                    "server_name": r[7],
                }
                for r in cur.fetchall()
                if r[8] is None or access.allows("security.events.view", "server", r[8])
            ]
            failing = [link for link in link_rows(cur, access) if link["last_error"]]
            return {"success": True, "events": events, "links": failing}

    @app.post("/api/v1/admin/relay/nodes/{server}/revoke")
    def revoke(server: UUID, data: Revocation, authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "agents.revoke")
        if denied:
            return denied
        if data.compromised_since is not None and data.compromised_since.tzinfo is None:
            return error(422, "compromised_since needs a time zone.")
        since = data.compromised_since.astimezone(UTC) if data.compromised_since else None
        with get_database_connection() as conn, conn.cursor() as cur:
            row, failed = admin_node(cur, access, server, "agents.revoke", lock=True)
            if failed:
                return failed
            cur.execute(
                f"""UPDATE agent_relay_certificates SET revoked_at=COALESCE(revoked_at, NOW()),
                          revoked_reason=COALESCE(revoked_reason, %s),
                          compromised_since=LEAST(COALESCE(compromised_since, 'infinity'), COALESCE(%s, NOW()))
                   WHERE agent_id=%s {"AND serial=%s" if data.serial else ""} RETURNING serial""",
                (data.reason, since, row[0], *([data.serial] if data.serial else [])),
            )
            serials = [r[0] for r in cur.fetchall()]
            if not serials:
                return error(404, "The server has no such relay certificate.")
            # Already in the journal and signed with this key after the compromise: to be checked by people.
            cur.execute(
                """SELECT COUNT(*) FROM security_events WHERE signer_serial = ANY(%s)
                   AND occurred_at >= COALESCE(%s, NOW())""",
                (serials, since),
            )
            suspicious = cur.fetchone()[0]
            cur.execute("UPDATE agent_relay_nodes SET status='revoked', updated_at=NOW() WHERE agent_id=%s", (row[0],))
            cur.execute(
                """INSERT INTO security_events (organization_id, user_id, server_id, agent_id, event_type, severity,
                                                source, title, details)
                   VALUES (%s,%s,%s,%s,'relay_certificate_revoked','high','central',%s,%s)""",
                (
                    row[4],
                    access.user_id,
                    row[2],
                    row[0],
                    "Отозван сертификат резервной доставки",
                    Jsonb({"serials": serials, "reason": data.reason, "username": access.username}),
                ),
            )
            audit_trail.record(
                cur,
                access.user_id,
                "relay.revoke",
                "server",
                str(server),
                {"serials": serials, "reason": data.reason, "compromised_since": _iso(since)},
                access=access,
            )
            return {
                "success": True,
                "revoked": serials,
                "suspicious_events": suspicious,
                "node": node_view(cur, row[0]),
            }

    def note_direct(cur, agent_id: int, numbers: list[int]) -> None:
        """Numbers of events that came the direct way: they are no gaps."""
        cur.execute("SELECT enabled FROM agent_relay_nodes WHERE agent_id=%s", (agent_id,))
        row = cur.fetchone()
        if not row or not row[0] or not numbers:
            return
        options = settings(cur)
        for number in sorted(set(numbers)):
            note_sequence(cur, agent_id, number, options)

    return RelayHooks(documents=signed_documents, note_direct=note_direct)


# ------------------------------------------------------------- range helpers


def _ranges(value: Any) -> list[tuple[int, int]]:
    """[start, end) pairs of an int8multirange as psycopg returns it."""
    result = []
    for item in value or []:
        lower, upper = getattr(item, "lower", None), getattr(item, "upper", None)
        if lower is not None and upper is not None:
            result.append((int(lower), int(upper)))
    return result


def _keys(value: Any) -> list[str]:
    return [f"{start}-{end}" for start, end in _ranges(value)]


def _without(part: list, number: int) -> list[list]:
    start, end, *rest = part
    if not start <= number < end:
        return [part]
    pieces = [[start, number, *rest], [number + 1, end, *rest]]
    return [piece for piece in pieces if piece[0] < piece[1]]


def _multirange(parts: list) -> str:
    return "{" + ",".join(f"[{int(p[0])},{int(p[1])})" for p in parts) + "}"


def configured_key_directory(load_config: Callable[[], dict[str, str]]) -> Callable[[], Path]:
    from relay_keys import CONFIG_KEY, DEFAULT_DIRECTORY

    def directory() -> Path:
        try:
            value = load_config().get(CONFIG_KEY)
        except (OSError, RuntimeError):
            value = None
        return Path(value or os.environ.get(CONFIG_KEY) or DEFAULT_DIRECTORY)

    return directory
