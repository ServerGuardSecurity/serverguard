#!/usr/bin/env python3
"""Which requests are which action. How an action is protected is defined once,
in the table ``operation_policies`` (migration_1.7.0_protected_operations.sql):
Central and the functions of the database read the same rows.

Two kinds of protection:

* ROUTES: carried out at once, after the password was entered again. Checked by
  request_guard.py, so only by Central and not by PostgreSQL.
* Protected operations (protected_operations.py): approval, waiting period and
  execution by the database.
"""

from __future__ import annotations

import re

ROUTES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(pattern), action)
    for pattern, action in (
        # At once, without a waiting period: this is the answer to a break-in.
        (r"POST /api/v1/infrastructure/servers/[^/]+/agent/revoke", "agent.revoke"),
        (r"POST /api/v1/infrastructure/servers/[^/]+/agent/update", "agent.enroll"),
        (r"POST /api/v1/infrastructure/servers/[^/]+/agent", "agent.configure"),
        (r"POST /api/v1/infrastructure/servers/[^/]+/enrollment", "agent.enroll"),
        (r"PUT /api/v1/infrastructure/map/settings", "map.configure"),
        (r"PUT /api/v1/notifications/policy", "notifications.configure"),
        (r"POST /api/v1/security-keys/register/begin", "security_key.register"),
        (r"POST /api/v1/security-keys/[^/]+/revoke", "security_key.revoke"),
        (r"POST /api/v1/admin/invitations", "administrator.manage"),
        (r"(POST|PUT) /api/v1/admin/administrators/[^/]+/(access|invitation|sessions/.+|roles|block|unblock)",
         "administrator.manage"),
        (r"POST /api/v1/admin/role-assignments/[^/]+/revoke", "administrator.manage"),
        # Access control of 1.13.0: bindings and custom roles.
        (r"POST /api/v1/admin/administrators/[^/]+/bindings", "administrator.manage"),
        (r"POST /api/v1/admin/bindings/[^/]+/revoke", "administrator.manage"),
        (r"(POST|PUT) /api/v1/admin/roles(/[^/]+(/archive)?)?", "administrator.manage"),
    )
]


def route_action(method: str, path: str) -> str | None:
    """The action that needs the password again; None for other requests."""
    request = f"{method} {path.rstrip('/')}"
    return next((action for pattern, action in ROUTES if pattern.fullmatch(request)), None)
