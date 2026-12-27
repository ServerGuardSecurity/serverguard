#!/usr/bin/env python3
"""Reports, counted from what Central already keeps, over one's own access.

  GET /api/v1/reports/infrastructure?domain=all|it|ot    per data center and network:
                                                         servers, agents, silent ones,
                                                         open maintenance, events
  GET /api/v1/reports/security?days=30                   events, incidents, policy
                                                         violations, maintenance

An OT administrator gets the OT part only, an infrastructure administrator the
rest: the same rule as everywhere (rbac.Access.domain_of).
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from fastapi import FastAPI, Header, Query

import rbac
from anchors import answer, moment
from security_policies_api import find_violations

logger = logging.getLogger("serverguard.reports")

# Silent longer than this: the agent counts as not reporting.
SILENT_AFTER = timedelta(minutes=5)


def register_report_routes(
    app: FastAPI, *, get_database_connection: Callable[[], Any], verify_token: Callable[[str | None], Any]
) -> None:
    authorize = rbac.authorizer(get_database_connection, verify_token)

    def run(authorization, permission, action):
        return answer(get_database_connection, authorize, authorization, permission, action,
                      "Reports are temporarily unavailable.")

    @app.get("/api/v1/reports/infrastructure")
    def infrastructure_report(
        domain: Literal["all", "it", "ot"] = "all",
        days: int = Query(default=7, ge=1, le=365),
        authorization: str | None = Header(default=None),
    ):
        def action(cur, access):
            now = datetime.now(UTC)
            cur.execute(
                """SELECT s.id, s.name, s.status, s.criticality, d.id, d.name, z.id, z.name, z.zone_type,
                          a.agent_status, a.last_heartbeat_at, a.agent_version,
                          (SELECT COUNT(*) FROM security_events e WHERE e.server_id=s.id
                             AND e.occurred_at > NOW() - make_interval(days => %(days)s)),
                          (SELECT COUNT(*) FROM security_events e WHERE e.server_id=s.id
                             AND e.severity IN ('high','critical') AND e.occurred_at > NOW() - make_interval(days => %(days)s)),
                          (SELECT COUNT(*) FROM maintenance_tasks t WHERE t.server_id=s.id
                             AND t.status NOT IN ('done','cancelled'))
                   FROM servers s JOIN data_centers d ON d.id=s.data_center_id
                   LEFT JOIN network_zones z ON z.id=s.network_zone_id
                   LEFT JOIN server_agents a ON a.server_id=s.id
                   WHERE s.deleted_at IS NULL ORDER BY d.name, z.name, s.name""",
                {"days": days},
            )
            sites: dict[int, dict[str, Any]] = {}
            totals = {"servers": 0, "with_agent": 0, "reporting": 0, "silent": 0, "never": 0, "maintenance": 0,
                      "events": 0, "serious_events": 0}
            silent: list[dict[str, Any]] = []
            versions: dict[str, int] = {}
            for (server, name, status, criticality, dc, dc_name, zone, zone_name, zone_type, agent_status, heartbeat,
                 version, events, serious, maintenance) in cur.fetchall():
                if not access.allows("reports.infrastructure.view", "server", server):
                    continue
                kind = rbac.zone_domain(zone_type)
                if domain != "all" and kind != domain:
                    continue
                site = sites.setdefault(dc, {"name": dc_name, "networks": {}})
                network = site["networks"].setdefault(zone or 0, {
                    "name": zone_name or "—", "type": zone_type or "", "domain": kind, "servers": 0, "reporting": 0,
                    "silent": 0, "never": 0, "maintenance": 0, "events": 0, "serious_events": 0})
                reporting = heartbeat is not None and agent_status != "revoked" and now - heartbeat <= SILENT_AFTER
                state = "never" if heartbeat is None else "reporting" if reporting else "silent"
                for target in (network, totals):
                    target["servers"] += 1
                    target[state] += 1
                    target["maintenance"] += maintenance
                    target["events"] += events
                    target["serious_events"] += serious
                if agent_status and agent_status != "revoked":
                    totals["with_agent"] += 1
                if version:
                    versions[version] = versions.get(version, 0) + 1
                if state == "silent":
                    silent.append({"server": name, "network": zone_name, "site": dc_name, "criticality": criticality,
                                   "last_heartbeat_at": moment(heartbeat)})
            return {
                "generated_at": moment(now),
                "domain": domain,
                "days": days,
                "totals": totals,
                "sites": [{"name": site["name"], "networks": list(site["networks"].values())}
                          for site in sites.values()],
                "silent": silent[:200],
                "agent_versions": versions,
            }

        return run(authorization, "reports.infrastructure.view", action)

    @app.get("/api/v1/reports/security")
    def security_report(days: int = Query(default=30, ge=1, le=365), authorization: str | None = Header(default=None)):
        def action(cur, access):
            now = datetime.now(UTC)
            cur.execute(
                """SELECT server_id, event_type, severity FROM security_events
                   WHERE occurred_at > NOW() - make_interval(days => %s)""",
                (days,),
            )
            severity: dict[str, int] = {}
            types: dict[str, int] = {}
            for server, kind, level in cur.fetchall():
                if not (access.server_ok(server) if server is not None else access.full):
                    continue
                severity[level] = severity.get(level, 0) + 1
                types[kind] = types.get(kind, 0) + 1
            incidents: dict[str, Any] = {"by_status": {}, "by_severity": {}, "opened": 0, "closed": 0,
                                         "mean_hours_to_resolve": None, "unassigned_open": 0}
            if access.can("security.incidents.view"):
                cur.execute(
                    """SELECT server_id, network_zone_id, data_center_id, status, severity, created_at, resolved_at,
                              assignee_id FROM security_incidents
                       WHERE status <> 'closed' OR closed_at > NOW() - make_interval(days => %s)""",
                    (days,),
                )
                hours = []
                for server, zone, dc, status, level, created, resolved, assignee in cur.fetchall():
                    if not access.allows_anchor("security.incidents.view", server, zone, dc):
                        continue
                    incidents["by_status"][status] = incidents["by_status"].get(status, 0) + 1
                    incidents["by_severity"][level] = incidents["by_severity"].get(level, 0) + 1
                    if created > now - timedelta(days=days):
                        incidents["opened"] += 1
                    if status == "closed":
                        incidents["closed"] += 1
                    if resolved:
                        hours.append((resolved - created).total_seconds() / 3600)
                    if status not in ("resolved", "closed") and assignee is None:
                        incidents["unassigned_open"] += 1
                if hours:
                    incidents["mean_hours_to_resolve"] = round(sum(hours) / len(hours), 1)
            violations = find_violations(cur, access) if access.can("security.policies.view") else []
            by_kind: dict[str, int] = {}
            for item in violations:
                by_kind[item["kind"]] = by_kind.get(item["kind"], 0) + 1
            return {
                "generated_at": moment(now),
                "days": days,
                "events": {"total": sum(severity.values()), "by_severity": severity,
                           "top_types": sorted(types.items(), key=lambda item: -item[1])[:15]},
                "incidents": incidents,
                "violations": {"total": len(violations), "by_kind": by_kind, "items": violations[:100]},
            }

        return run(authorization, "security.reports.view", action)
