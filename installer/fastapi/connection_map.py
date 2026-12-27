#!/usr/bin/env python3
"""Connection Security: controller hierarchy, connection states and the map.

Central -> controllers -> servers. Central places every server in a tree:

* Central has at most ``central_limit`` direct servers;
* every server has at most ``controller_limit`` servers below it;
* a server with servers below it is a controller, any other one is not.

Monitoring is passive. Agents report to Central as before; a controller
additionally pings the servers assigned to it and reports only changes.
Nothing here touches firewalls, routes, interfaces, services or traffic.

Stored data (no schema change):

* system_settings, key "connection_map"  - limits and intervals;
* servers.metadata "connection"          - place in the tree and since when the
                                           server is lost, back or replaced;
* server_agents.metadata "checks"        - last ping results of a controller.
"""

from __future__ import annotations

import ipaddress
import logging
import math
import threading
import time
from dataclasses import dataclass, field
from typing import Any
from collections.abc import Callable
from uuid import UUID

from fastapi import FastAPI, Header
from psycopg.types.json import Jsonb
from pydantic import BaseModel, Field, StrictBool
import lifecycle

logger = logging.getLogger("serverguard.connection_map")

SETTINGS_KEY = "connection_map"
SWEEP_SECONDS = 15
AGENT_MODULE = "connections"
ROUTE_SHOWN_SECONDS = 900  # the agent repeats its report every 5 minutes
CENTRAL = 0  # parent of the servers directly below Central; real ids start at 1


class MapSettings(BaseModel):
    central_limit: int = Field(default=5, ge=1, le=50)
    controller_limit: int = Field(default=3, ge=1, le=20)
    check_interval: int = Field(default=30, ge=10, le=3600)
    # An agent may report as rarely as every 30 seconds.
    offline_after: int = Field(default=90, ge=60, le=3600)
    failover_after: int = Field(default=180, ge=60, le=86400)
    # Agents pass on the reports of neighbours that lost Central (relay.py).
    # Off until an administrator turns it on: the agents then open a port.
    relay_enabled: bool = False
    relay_port: int = Field(default=47600, ge=1024, le=65535)


class CheckResult(BaseModel):
    id: UUID
    ok: StrictBool


class CheckReport(BaseModel):
    results: list[CheckResult] = Field(max_length=200)


@dataclass
class Node:
    """One managed server together with what is stored about its connection."""

    id: int
    public_id: str = ""
    name: str = ""
    hostname: str | None = None
    address: str | None = None
    zone: int | None = None
    organization_id: int | None = None
    network: str = ""
    agent_id: int | None = None
    agent_version: str | None = None
    last_heartbeat: float | None = None  # None: the agent has never reported
    offline: bool = False
    checking: bool = False  # the agent has the ping module, switched on
    connection: dict[str, Any] = field(default_factory=dict)
    checks: dict[str, Any] = field(default_factory=dict)
    relaying: bool = False  # the agent has the relay module, switched on
    route: dict[str, Any] = field(default_factory=dict)  # the last report that came through others

    @property
    def enrolled(self) -> bool:
        return self.last_heartbeat is not None

    @property
    def online(self) -> bool:
        return self.enrolled and not self.offline


# ==========================================================================
# Hierarchy (no database, no clock)
# ==========================================================================


def controllers_needed(servers: int, central_limit: int, controller_limit: int) -> int:
    """Fewest controllers for this many servers in one network.

    ceil(N / (K + 1)) holds while all controllers fit directly below Central.
    After that every further K servers need one more controller.
    """
    return max(math.ceil(servers / (controller_limit + 1)), math.ceil((servers - central_limit) / controller_limit), 0)


def build_tree(nodes: list[Node], settings: MapSettings) -> dict[int, int]:
    """Return {server id: parent id}. Stored places are kept when still valid.

    Servers whose agent has never reported are placed last and their place is
    not stored, so they never become a controller while there is a better one.
    """
    by_id = {node.id: node for node in nodes}
    parents: dict[int, int] = {}
    children: dict[int, list[int]] = {CENTRAL: []}
    depth = {CENTRAL: 0}

    stored: dict[int, list[int]] = {}
    for node in sorted(nodes, key=lambda n: n.id):
        parent = node.connection.get("parent")
        if node.enrolled and parent is not None:
            stored.setdefault(parent, []).append(node.id)

    def limit(parent: int) -> int:
        return settings.central_limit if parent == CENTRAL else settings.controller_limit

    def attach(child: int, parent: int) -> None:
        """Attach a server and everything that is stored below it."""
        queue = [(child, parent)]
        while queue:
            current, above = queue.pop(0)
            if current in parents or len(children[above]) >= limit(above):
                continue
            parents[current] = above
            children[above].append(current)
            children[current] = []
            depth[current] = depth[above] + 1
            queue.extend((below, current) for below in stored.get(current, []))

    def place(node: Node) -> int:
        free = [by_id[i] for i in parents if len(children[i]) < settings.controller_limit]

        def best(candidates: list[Node]) -> int | None:
            chosen = min(
                candidates, default=None, key=lambda n: (not n.enrolled, not children[n.id], depth[n.id], n.id)
            )
            return chosen.id if chosen else None

        same_zone = [n for n in free if n.zone == node.zone]
        # 1. a controller of the same network with a free place
        parent = best([n for n in same_zone if children[n.id] or depth[n.id] == 1])
        # 2. a new controller directly below Central
        if parent is None and len(children[CENTRAL]) < settings.central_limit:
            return CENTRAL
        # 3. a new controller one level deeper, 4. a controller of another network
        if parent is None:
            parent = best(same_zone)
        return parent if parent is not None else best(free)

    for child in stored.get(CENTRAL, []):
        attach(child, CENTRAL)

    # Servers that are online and can ping come first: they become controllers.
    waiting = sorted(
        (n for n in nodes if n.id not in parents), key=lambda n: (not n.enrolled, n.offline, not n.checking, n.id)
    )
    waiting_ids = {n.id for n in waiting}
    # A server lost its place together with the one above it: move that one
    # first, so that the branch stays together.
    roots = [n for n in waiting if n.connection.get("parent") not in waiting_ids]
    for node in roots + waiting:
        if node.id not in parents:
            attach(node.id, place(node))
    return parents


def children_of(parents: dict[int, int]) -> dict[int, list[int]]:
    result: dict[int, list[int]] = {}
    for child, parent in parents.items():
        result.setdefault(parent, []).append(child)
    return result


def choose_backup(
    controller: int, nodes: dict[int, Node], parents: dict[int, int], children: dict[int, list[int]]
) -> int | None:
    """One of the controller's own servers: it is already in the right place.

    The one with the fewest servers of its own, preferably able to ping most
    of the others (same network, ping module on).
    """
    group = [nodes[i] for i in children.get(controller, [])]
    online = [n for n in group if n.online]
    if not online:
        return None
    return min(
        online,
        key=lambda n: (
            not n.checking,
            -sum(other.zone == n.zone for other in group),
            len(children.get(n.id, [])),
            n.id,
        ),
    ).id


def effective_parents(nodes: dict[int, Node], parents: dict[int, int]) -> dict[int, int]:
    """The tree as it works now: backups stand in for failed controllers."""

    def backup(controller: int) -> int | None:
        if controller == CENTRAL:
            return None
        chosen = nodes[controller].connection.get("failover")
        return chosen if chosen is not None and parents.get(chosen) == controller else None

    result = {}
    for child, parent in parents.items():
        stand_in = backup(parent)
        if stand_in is not None and stand_in != child:
            result[child] = stand_in
            continue
        current = child
        # The backup itself moves up to where its failed controller was.
        while stand_in == current and stand_in is not None:
            current, parent = parent, parents[parent]
            stand_in = backup(parent)
        result[child] = stand_in if stand_in is not None else parent
    return result


def can_check(controller: Node, server: Node) -> bool:
    """Whether a ping from the controller would reach this very server.

    A private address means something only inside its own network: elsewhere
    the same address may belong to another machine.
    """
    try:
        address = ipaddress.ip_address(server.address or "")
    except ValueError:
        return False
    if address.is_loopback or address.is_unspecified or address.is_multicast or address.is_link_local:
        return False
    return controller.zone == server.zone or address.is_global


def link_state(parent: Node | None, node: Node) -> tuple[str, str]:
    """(state, reason) of the connection to the node above; None is Central."""
    if not node.enrolled:
        return "unknown", "no_agent"
    check = parent.checks.get(node.public_id) if parent and can_check(parent, node) else None
    if node.offline:
        return "lost", "agent_silent_ping_ok" if (
            check and check["ok"] and parent.online and parent.checking
        ) else "agent_silent"
    if parent is None:
        return "ok", "agent_reports"
    if parent.offline:
        return "warning", "controller_lost"
    if not parent.checking:
        return "unknown", "controller_cannot_check"
    if not can_check(parent, node):
        return "unknown", "address_not_reachable"
    if check is None:
        return "unknown", "not_checked_yet"
    if check["ok"]:
        return "ok", "ping_ok"
    # A ping that never worked is most likely blocked, not broken.
    return ("warning", "ping_failed") if check.get("ever") else ("unknown", "ping_never_worked")


def relay_peers(node: Node, nodes: list[Node], parent: int, limit: int = 6) -> list[Node]:
    """Neighbours this server may ask to pass on a report: its controller first,
    then servers of its own network. Only of the same organization."""
    candidates = [
        other
        for other in nodes
        if other.id != node.id
        and other.relaying
        and other.online
        and other.organization_id == node.organization_id
        and can_check(node, other)
    ]
    return sorted(candidates, key=lambda n: (n.id != parent, n.zone != node.zone, n.id))[:limit]


# ==========================================================================
# Database
# ==========================================================================


def load_settings(cur) -> MapSettings:
    cur.execute(
        "SELECT setting_value FROM system_settings WHERE organization_id IS NULL AND setting_key=%s", (SETTINGS_KEY,)
    )
    row = cur.fetchone()
    try:
        return MapSettings(**row[0]) if row else MapSettings()
    except (TypeError, ValueError):
        return MapSettings()


def _module_enabled(agent_metadata: dict[str, Any], name: str = AGENT_MODULE) -> bool:
    modules = (agent_metadata.get("state") or {}).get("modules") or []
    return any(m.get("name") == name and m.get("enabled") for m in modules)


def load_nodes(cur, settings: MapSettings, uptime: float) -> tuple[list[Node], float]:
    """Return the servers and the database time.

    Right after a start Central has not heard from anyone yet, so only the
    time it has been running counts as silence.
    """
    cur.execute("""SELECT s.id, s.public_id, s.name, s.hostname,
                     host(COALESCE(s.management_ip, s.public_ip)), s.network_zone_id,
                     s.organization_id, s.status, s.metadata->'connection',
                     a.id, a.agent_version, EXTRACT(EPOCH FROM a.last_heartbeat_at)::float8,
                     a.metadata, d.name, z.name, s.metadata->'relay', EXTRACT(EPOCH FROM NOW())::float8
                   FROM servers s
                   LEFT JOIN server_agents a ON a.server_id=s.id
                   LEFT JOIN data_centers d ON d.id=s.data_center_id
                   LEFT JOIN network_zones z ON z.id=s.network_zone_id
                   WHERE s.deleted_at IS NULL ORDER BY s.id""")
    nodes = []
    now = time.time()
    for (
        server_id,
        public_id,
        name,
        hostname,
        address,
        zone,
        organization_id,
        status,
        connection,
        agent_id,
        version,
        heartbeat,
        metadata,
        center,
        network,
        route,
        now,
    ) in cur.fetchall():
        metadata = metadata or {}
        silence = min(now - heartbeat, uptime) if heartbeat is not None else 0
        nodes.append(
            Node(
                id=server_id,
                public_id=str(public_id),
                name=name,
                hostname=hostname,
                address=address,
                zone=zone,
                organization_id=organization_id,
                network=" / ".join(filter(None, (center, network))),
                agent_id=agent_id,
                agent_version=version,
                last_heartbeat=heartbeat,
                # A heartbeat always sets the status back to "online".
                offline=heartbeat is not None and (status == "offline" or silence > settings.offline_after),
                checking=_module_enabled(metadata),
                connection=connection or {},
                checks=metadata.get("checks") or {},
                relaying=_module_enabled(metadata, "relay"),
                route=route or {},
            )
        )
    return nodes, now


def add_event(cur, node: Node, event_type: str, severity: str, title: str, details: dict[str, Any]) -> None:
    cur.execute(
        """INSERT INTO security_events
                   (organization_id, server_id, agent_id, event_type, severity, source, title, details)
                   VALUES (%s,%s,%s,%s,%s,'central',%s,%s)""",
        (node.organization_id, node.id, node.agent_id, event_type, severity, title, Jsonb(details)),
    )


class ConnectionMap:
    """Keeps the tree, the states and the journal up to date."""

    def __init__(self, get_database_connection: Callable[[], Any]) -> None:
        self.connect = get_database_connection
        self.started = time.monotonic()
        self.stopping = threading.Event()
        # {server id: (interval, [{"id", "address"}])}; None before the first sweep.
        self.watch_lists: dict[int, tuple[int, list[dict[str, str]]]] | None = None
        self.last_error = ""
        # {server id: (port, its public id, [{"id", "address", "port"}])}; empty while off.
        self.relay_lists: dict[int, tuple[int, str, list[dict[str, Any]]]] | None = None

    def uptime(self) -> float:
        return time.monotonic() - self.started

    def start(self) -> None:
        threading.Thread(target=self._loop, name="connection-map", daemon=True).start()

    def _loop(self) -> None:
        while True:
            try:
                self.sweep()
                self.last_error = ""
            except Exception as error:  # the thread must survive a restarting database
                if repr(error) != self.last_error:  # do not repeat it every cycle
                    self.last_error = repr(error)
                    logger.exception("Connection map sweep failed")
            if self.stopping.wait(SWEEP_SECONDS):
                return

    def watch_for(self, server_id: int) -> dict[str, Any] | None:
        """What the agent of this server has to ping; None: not known yet."""
        if self.watch_lists is None:
            return None
        interval, targets = self.watch_lists.get(server_id, (MapSettings().check_interval, []))
        return {"interval": interval, "targets": targets}

    def sweep(self) -> None:
        with self.connect() as conn, conn.cursor() as cur:
            # Several API workers must not write the same events twice.
            cur.execute("SELECT pg_advisory_xact_lock(hashtext('serverguard.connection_map'))")
            settings = load_settings(cur)
            nodes, now = load_nodes(cur, settings, self.uptime())
            by_id = {node.id: node for node in nodes}
            before = {node.id: dict(node.connection) for node in nodes}

            parents = build_tree(nodes, settings)
            children = children_of(parents)
            for node in nodes:
                if node.enrolled:
                    node.connection["parent"] = parents[node.id]
                    self._update_presence(cur, node, now, children.get(node.id, []))
            for node in nodes:
                self._update_failover(cur, node, by_id, parents, children, settings, now)

            for node in nodes:
                if node.connection != before[node.id]:
                    cur.execute(
                        "UPDATE servers SET metadata = metadata || %s WHERE id=%s",
                        (Jsonb({"connection": node.connection}), node.id),
                    )

            watch: dict[int, tuple[int, list[dict[str, str]]]] = {}
            for child, parent in effective_parents(by_id, parents).items():
                if parent != CENTRAL and can_check(by_id[parent], by_id[child]):
                    watch.setdefault(parent, (settings.check_interval, []))[1].append(
                        {"id": by_id[child].public_id, "address": by_id[child].address}
                    )
        self.watch_lists = watch
        port = settings.relay_port
        self.relay_lists = {
            node.id: (
                port,
                node.public_id,
                [
                    {"id": peer.public_id, "address": peer.address, "port": port}
                    for peer in relay_peers(node, nodes, parents.get(node.id, CENTRAL))
                ],
            )
            for node in nodes
            if settings.relay_enabled and node.relaying
        }

    @staticmethod
    def _update_presence(cur, node: Node, now: float, controlled: list[int]) -> None:
        connection = node.connection
        if node.offline and "lost_at" not in connection:
            connection["lost_at"] = now
            connection.pop("back_at", None)
            cur.execute("UPDATE servers SET status='offline', updated_at=NOW() WHERE id=%s", (node.id,))
            if controlled:
                add_event(
                    cur,
                    node,
                    "controller_lost",
                    "critical",
                    "Контроллер недоступен",
                    {"controlled_servers": len(controlled), "affected_server_ids": sorted(controlled)},
                )
            else:
                add_event(cur, node, "server_lost", "high", "Сервер недоступен", {})
        elif node.online and "lost_at" in connection:
            seconds = round(now - connection.pop("lost_at"))
            connection["back_at"] = now
            add_event(
                cur, node, "server_back", "info", "Связь с сервером восстановлена", {"unavailable_seconds": seconds}
            )

    @staticmethod
    def _update_failover(
        cur,
        node: Node,
        by_id: dict[int, Node],
        parents: dict[int, int],
        children: dict[int, list[int]],
        settings: MapSettings,
        now: float,
    ) -> None:
        connection = node.connection
        current = connection.get("failover")
        if current is not None and (current not in by_id or parents[current] != node.id):
            connection.pop("failover")  # the backup was deleted or moved
            current = None

        if node.offline:
            if now - connection.get("lost_at", now) < settings.failover_after:
                return
            if current is not None and by_id[current].online:
                return
            backup = choose_backup(node.id, by_id, parents, children)
            if backup is None:
                return
            connection["failover"] = backup
            add_event(
                cur,
                node,
                "controller_replaced",
                "medium",
                "Серверы переданы резервному контроллеру",
                {"backup": by_id[backup].name},
            )
        elif current is not None and now - connection.get("back_at", 0) >= settings.failover_after:
            connection.pop("failover")
            add_event(
                cur,
                node,
                "controller_restored",
                "info",
                "Контроллер снова управляет своими серверами",
                {"backup": by_id[current].name},
            )


def describe_map(
    nodes: list[Node], settings: MapSettings, visible: Callable[[int], bool], now: float | None = None
) -> list[dict[str, Any]]:
    """Nodes for the client, parents first. Central is not included.

    Servers outside the administrator's scope appear only when something
    visible is below them, without any information about them.
    """
    by_id = {node.id: node for node in nodes}
    by_public = {node.public_id: node for node in nodes}
    own_parents = build_tree(nodes, settings)
    own_children = children_of(own_parents)
    parents = effective_parents(by_id, own_parents)
    children = children_of(parents)
    replaced = {
        node.connection["failover"]: node
        for node in nodes
        if node.connection.get("failover") is not None and own_parents.get(node.connection["failover"]) == node.id
    }

    shown: set[int] = set()
    for node in nodes:
        current = node.id if visible(node.id) else CENTRAL
        while current != CENTRAL and current not in shown:
            shown.add(current)
            current = parents[current]

    result = []
    keys = {CENTRAL: "central"}
    queue = sorted(children.get(CENTRAL, []))
    while queue:
        server_id = queue.pop(0)
        if server_id not in shown:
            continue
        below = sorted(children.get(server_id, []))
        queue.extend(below)
        node, parent = by_id[server_id], parents[server_id]
        entry = {"parent": keys[parent], "role": "controller" if below else "server"}
        if not visible(server_id):
            keys[server_id] = f"hidden-{len(keys)}"
            result.append(
                {
                    **entry,
                    "id": keys[server_id],
                    "hidden": True,
                    "name": "",
                    "status": "unknown",
                    "link": {"state": "unknown", "reason": "no_access"},
                }
            )
            continue

        keys[server_id] = node.public_id
        state, reason = link_state(None if parent == CENTRAL else by_id[parent], node)
        status = (
            "unknown"
            if not node.enrolled
            else "offline"
            if node.offline
            else "warning"
            if state == "warning"
            else "online"
        )
        backup = choose_backup(server_id, by_id, own_parents, own_children)
        stands_in = replaced.get(server_id)

        def name_of(other: Node | None) -> str | None:
            return other.name if other and visible(other.id) else None

        # The controller's own word about this server: shown apart from the server's answer.
        relayed = None
        above = by_id.get(parent)
        if above and visible(above.id) and above.online and above.checking and can_check(above, node):
            check = above.checks.get(node.public_id)
            if check:
                relayed = {"by": above.name, "reachable": check["ok"]}

        route = None
        stored = node.route
        if (
            stored.get("at", 0) > (node.last_heartbeat or 0)
            and (now if now is not None else time.time()) - stored.get("at", 0) < ROUTE_SHOWN_SECONDS
        ):
            route = {
                "path": [by_public[i].public_id for i in stored["path"] if i in by_public and visible(by_public[i].id)],
                "names": [name_of(by_public.get(i)) for i in stored["path"]],
                "stage": stored.get("stage"),
                "at": stored["at"],
            }

        result.append(
            {
                **entry,
                "id": node.public_id,
                "hidden": False,
                "name": node.name,
                "hostname": node.hostname,
                "ip": node.address,
                "status": status,
                "link": {"state": state, "reason": reason},
                "relayed": relayed,
                "route": route,
                "controlled": len(below),
                "network": node.network,
                "agent_version": node.agent_version,
                "last_seen_at": node.last_heartbeat,
                "backup": name_of(by_id.get(backup)),
                "replaces": name_of(stands_in),
                "replaced_by": name_of(by_id.get(node.connection.get("failover")))
                if server_id in {n.id for n in replaced.values()}
                else None,
            }
        )
    return result


# ==========================================================================
# Routes
# ==========================================================================


def register_connection_map_routes(
    app: FastAPI,
    *,
    get_database_connection: Callable[[], Any],
    authorize: Callable[[str | None, str], tuple[Any, Any]],
    agent_from_token: Callable[[Any, str | None], Any],
    error: Callable[[int, str], Any],
) -> ConnectionMap:
    connections = ConnectionMap(get_database_connection)
    lifecycle.on_startup(app, connections.start)
    lifecycle.on_shutdown(app, connections.stopping.set)

    @app.get("/api/v1/infrastructure/map")
    def get_connection_map(authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "infrastructure.view")
        if denied:
            return denied
        with get_database_connection() as conn, conn.cursor() as cur:
            settings = load_settings(cur)
            nodes, now = load_nodes(cur, settings, connections.uptime())
        return {
            "success": True,
            "nodes": describe_map(nodes, settings, access.server_ok, now),
            "can_manage": access.full and access.can("map.configure"),
        }

    @app.get("/api/v1/infrastructure/map/settings")
    def get_map_settings(authorization: str | None = Header(default=None)):
        _, denied = authorize(authorization, "infrastructure.view")
        if denied:
            return denied
        with get_database_connection() as conn, conn.cursor() as cur:
            return {"success": True, "settings": load_settings(cur).model_dump()}

    @app.put("/api/v1/infrastructure/map/settings")
    def set_map_settings(data: MapSettings, authorization: str | None = Header(default=None)):
        access, denied = authorize(authorization, "map.configure")
        if denied:
            return denied
        if not access.full:  # the limits apply to all servers
            return error(403, "Only administrators with full access may change the map settings.")
        with get_database_connection() as conn, conn.cursor() as cur:
            cur.execute("SELECT pg_advisory_xact_lock(hashtext('serverguard.connection_map'))")
            old = load_settings(cur)
            # Fields that were not sent keep their value.
            new = MapSettings(**{**old.model_dump(), **data.model_dump(exclude_unset=True)})
            if new != old:
                cur.execute(
                    """INSERT INTO system_settings (setting_key, setting_value, description, updated_by)
                               VALUES (%s,%s,'Connection map limits and intervals.',%s)
                               ON CONFLICT (setting_key) WHERE organization_id IS NULL
                               DO UPDATE SET setting_value=EXCLUDED.setting_value,
                                 updated_by=EXCLUDED.updated_by, updated_at=NOW()""",
                    (SETTINGS_KEY, Jsonb(new.model_dump()), access.user_id),
                )
                if (new.central_limit, new.controller_limit) != (old.central_limit, old.controller_limit):
                    cur.execute("""UPDATE servers SET metadata = metadata #- '{connection,parent}'
                                   WHERE metadata ? 'connection'""")  # distribute again
                cur.execute(
                    """INSERT INTO security_events (user_id, event_type, severity, source, title, details)
                               VALUES (%s,'map_settings_changed','info','central',
                                       'Изменены настройки карты соединений',%s)""",
                    (
                        access.user_id,
                        Jsonb({"username": access.username, "old": old.model_dump(), "new": new.model_dump()}),
                    ),
                )
                cur.execute(
                    "SELECT sg_audit(%s::bigint,'map.configure','settings','connection_map','success',%s)",
                    (access.user_id, Jsonb({"old": old.model_dump(), "new": new.model_dump()})),
                )
        return {"success": True, "settings": new.model_dump()}

    @app.post("/api/v1/agents/connections")
    def agent_connections(data: CheckReport, authorization: str | None = Header(default=None)):
        with get_database_connection() as conn, conn.cursor() as cur:
            agent = agent_from_token(cur, authorization)
            if not agent:
                return error(401, "Agent token is invalid or revoked.")
            agent_id, controller_id = agent
            watch = connections.watch_for(controller_id)
            if watch is None:
                return error(503, "Central is starting. Try again later.")
            assigned = {target["id"] for target in watch["targets"]}
            cur.execute("SELECT metadata FROM server_agents WHERE id=%s FOR UPDATE", (agent_id,))
            previous = cur.fetchone()[0].get("checks") or {}
            checks = {}
            changed = {}
            for result in data.results:
                key = str(result.id)
                if key not in assigned:
                    continue
                old = previous.get(key) or {}
                checks[key] = {"ok": result.ok, "ever": bool(result.ok or old.get("ever"))}
                if old.get("ever") and old["ok"] != result.ok:
                    changed[key] = result.ok
            cur.execute(
                "UPDATE server_agents SET metadata = metadata || %s WHERE id=%s", (Jsonb({"checks": checks}), agent_id)
            )
            cur.execute("SELECT name FROM servers WHERE id=%s", (controller_id,))
            controller = cur.fetchone()[0]
            for key, ok in changed.items():
                cur.execute("SELECT id, organization_id FROM servers WHERE public_id=%s", (key,))
                server_id, organization_id = cur.fetchone()
                add_event(
                    cur,
                    Node(id=server_id, organization_id=organization_id, agent_id=agent_id),
                    "connection_restored" if ok else "connection_warning",
                    "info" if ok else "medium",
                    "Контроллер снова видит сервер" if ok else "Контроллер не видит сервер",
                    {"controller": controller},
                )
        return {"success": True, "stored": len(checks)}

    return connections
