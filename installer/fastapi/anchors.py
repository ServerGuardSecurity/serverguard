#!/usr/bin/env python3
"""Shared pieces of the work records (incidents, maintenance, policies): where a
record belongs, who people are, and how a request is answered."""

from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import datetime
from typing import Any
from uuid import UUID

import psycopg
from pydantic import BaseModel

import rbac

logger = logging.getLogger("serverguard.records")


class Refused(Exception):
    """Ends a request with a refusal; the transaction is rolled back."""

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(code)
        self.answer = rbac.deny(status, code, message)


class Anchor(BaseModel):
    server_id: int | None = None
    network_zone_id: int | None = None
    data_center_id: int | None = None
    organization_id: int | None = None


def moment(value: datetime | None) -> str | None:
    return value.isoformat(timespec="seconds") if value else None


def resolve_anchor(cur, server: UUID | None, network: UUID | None, data_center: UUID | None) -> Anchor:
    """The most precise object given; its network and data center with it."""
    if server is not None:
        cur.execute(
            "SELECT id, network_zone_id, data_center_id, organization_id FROM servers WHERE public_id=%s AND deleted_at IS NULL",
            (str(server),),
        )
        row = cur.fetchone()
        if row is None:
            raise Refused(404, "not_found", "Server was not found.")
        return Anchor(server_id=row[0], network_zone_id=row[1], data_center_id=row[2], organization_id=row[3])
    if network is not None:
        cur.execute(
            "SELECT id, data_center_id, organization_id FROM network_zones WHERE public_id=%s AND deleted_at IS NULL",
            (str(network),),
        )
        row = cur.fetchone()
        if row is None:
            raise Refused(404, "not_found", "Network was not found.")
        return Anchor(network_zone_id=row[0], data_center_id=row[1], organization_id=row[2])
    if data_center is not None:
        cur.execute(
            "SELECT id, organization_id FROM data_centers WHERE public_id=%s AND deleted_at IS NULL", (str(data_center),)
        )
        row = cur.fetchone()
        if row is None:
            raise Refused(404, "not_found", "Data center was not found.")
        return Anchor(data_center_id=row[0], organization_id=row[1])
    cur.execute("SELECT id FROM organizations WHERE deleted_at IS NULL AND status='active' ORDER BY id LIMIT 1")
    row = cur.fetchone()
    return Anchor(organization_id=row[0] if row else None)


def allows(access: rbac.Access, permission: str, anchor: Anchor) -> bool:
    return access.allows_anchor(permission, anchor.server_id, anchor.network_zone_id, anchor.data_center_id)


def person(cur, public_id: UUID) -> tuple[int, str, bool]:
    """An active administrator: (id, username, is super)."""
    cur.execute(
        """SELECT id, username, is_super_admin FROM users WHERE public_id=%s AND is_active AND status='active'
           AND deleted_at IS NULL""",
        (str(public_id),),
    )
    row = cur.fetchone()
    if row is None:
        raise Refused(404, "not_found", "The administrator was not found or is not active.")
    return row[0], row[1], bool(row[2])


def answer(get_database_connection: Callable[[], Any], authorize, authorization: str | None, permission: str,
           action: Callable[[Any, rbac.Access], dict[str, Any]], failure: str):
    """Authorize, then run ``action(cursor, access)`` in one transaction."""
    access, denied = authorize(authorization, permission)
    if denied:
        return denied
    try:
        with get_database_connection() as conn, conn.cursor() as cur:
            return {"success": True, **action(cur, access)}
    except Refused as refused:
        return refused.answer
    except (psycopg.errors.UndefinedTable, psycopg.errors.UndefinedFunction, psycopg.errors.UndefinedColumn):
        return rbac.deny(503, "database_outdated", "The database is not updated to 1.10.0. Run migrate.py on Central.")
    except psycopg.errors.CheckViolation:
        logger.warning("A check of the database refused a record", exc_info=True)
        return rbac.deny(422, "invalid", "The values are not valid.")
    except psycopg.Error:
        logger.exception(failure)
        return rbac.deny(503, "unavailable", failure)
