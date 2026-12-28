#!/usr/bin/env python3
"""Administrative operations on servers and databases (stages 9 and 10).

Central knows every operation an administrator may run on a server and makes
the exact command itself, from parameters it checked: the Desktop never sends
a command of its own. The command goes into the SSH certificate of the run
(the OpenSSH critical option "force-command"), so a server that trusts
the CA of Central (stage 7) runs that command and nothing else, whatever
the client asks for.

Commands contain no single quotes (they are run as sh -c '...' through sudo)
and parameters are restricted to characters that need no quoting.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

SERVICE = re.compile(r"^[A-Za-z0-9@._-]{1,100}$")
DATABASE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")
BACKUP_FILE = re.compile(r"^/var/backups/serverguard/[A-Za-z0-9_.-]{1,200}\.sql\.gz$")
READ_STATEMENT = re.compile(r"^\s*(SELECT|WITH|SHOW|EXPLAIN|TABLE|VALUES)\b", re.IGNORECASE)
OUTPUT_LIMIT = 16000


class OperationError(ValueError):
    """The request cannot be turned into a command. The message says why."""


@dataclass(frozen=True)
class Parameter:
    name: str
    pattern: re.Pattern[str] | None = None
    minimum: int | None = None
    maximum: int | None = None
    required: bool = True
    default: str | int | None = None


@dataclass(frozen=True)
class Operation:
    code: str
    name: str
    permission: str
    command: str  # str.format with the checked parameters
    root: bool = False  # needs root: run through sudo -n
    level: str = "server"  # server, or a database level (the run is decided there)
    confirm: bool = False  # the password again (critical, dangerous)
    approval: bool = False  # a second administrator approves first (stage 11)
    stdin: str | None = None  # the parameter that goes to standard input instead of the command
    parameters: tuple[Parameter, ...] = field(default_factory=tuple)
    as_user: str | None = None  # run as this system user (postgres)


OPERATIONS: dict[str, Operation] = {
    op.code: op
    for op in (
        # -- diagnostics: change nothing ---------------------------------------
        Operation("uptime", "Uptime and load", "servers.diagnostics.run", "uptime; cat /proc/loadavg"),
        Operation("disk_usage", "Disk usage", "servers.diagnostics.run", "df -hT -x tmpfs -x devtmpfs -x overlay"),
        Operation("memory", "Memory", "servers.diagnostics.run", "free -m"),
        Operation("service_status", "Service status", "servers.diagnostics.run",
                  "systemctl status --no-pager --lines=20 -- {service}", parameters=(Parameter("service", SERVICE),)),
        Operation("journal_tail", "Last log lines of a service", "servers.diagnostics.run",
                  "journalctl --no-pager -n {lines} -u {service}", root=True,
                  parameters=(Parameter("service", SERVICE), Parameter("lines", minimum=1, maximum=1000, default=100))),
        Operation("packages_pending", "Pending package updates", "servers.diagnostics.run",
                  "apt list --upgradable 2>/dev/null"),
        # -- changes -------------------------------------------------------------
        Operation("service_restart", "Restart a service", "servers.services.manage",
                  "systemctl restart -- {service} && systemctl is-active -- {service}", root=True, confirm=True,
                  parameters=(Parameter("service", SERVICE),)),
        Operation("packages_upgrade", "Install package updates", "servers.packages.update",
                  "DEBIAN_FRONTEND=noninteractive apt-get update -q && "
                  "DEBIAN_FRONTEND=noninteractive apt-get -y -q upgrade", root=True, confirm=True, approval=True),
        Operation("reboot", "Reboot the server", "servers.reboot", "systemctl reboot", root=True, confirm=True,
                  approval=True),
        # -- databases (stage 10, through the client of the database on the server) --
        Operation("db_list", "List databases", "databases.view",
                  "psql -X -A -t -c \"SELECT datname FROM pg_database WHERE NOT datistemplate ORDER BY 1\"",
                  root=True, as_user="postgres"),
        Operation("db_schemas", "List schemas", "databases.view",
                  "psql -X -A -t -d {database} -c \"SELECT schema_name FROM information_schema.schemata ORDER BY 1\"",
                  root=True, as_user="postgres", level="database", parameters=(Parameter("database", DATABASE),)),
        Operation("db_query_read", "Read data", "databases.query.read",
                  "env PGOPTIONS=-cdefault_transaction_read_only=on psql -X --csv -v ON_ERROR_STOP=1 -1 -d {database} -f -",
                  root=True, as_user="postgres", level="database", stdin="query",
                  parameters=(Parameter("database", DATABASE), Parameter("query"))),
        Operation("db_backup", "Back up a database", "databases.manage",
                  "install -d -m 0700 -o postgres /var/backups/serverguard && "
                  "sudo -n -u postgres pg_dump -Fp {database} | gzip > "
                  "/var/backups/serverguard/{database}-$(date +%Y%m%d-%H%M%S).sql.gz && ls -l /var/backups/serverguard",
                  root=True, level="database", confirm=True, parameters=(Parameter("database", DATABASE),)),
        Operation("db_restore", "Restore a database from a backup", "databases.restore",
                  "gunzip -c {file} | sudo -n -u postgres psql -X -v ON_ERROR_STOP=1 -d {database}",
                  root=True, level="database", confirm=True, approval=True,
                  parameters=(Parameter("database", DATABASE), Parameter("file", BACKUP_FILE))),
    )
}


def check_query(text: str) -> str:
    """A single reading statement (decision В6: the client of the database on the server).

    The database itself is asked to refuse writes (default_transaction_read_only
    and one transaction, psql -1); this check keeps out what is obviously no
    reading. A real guarantee needs a database user that may only read."""
    query = text.strip().rstrip(";").strip()
    if not query or len(query) > 10000:
        raise OperationError("The query is empty or longer than 10000 characters.")
    if ";" in query:
        raise OperationError("Only one statement is run.")
    if not READ_STATEMENT.match(query):
        raise OperationError("Only reading statements: SELECT, WITH, SHOW, EXPLAIN, TABLE, VALUES.")
    if re.search(r"\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|TRUNCATE|GRANT|REVOKE|COPY|SET|DO|CALL|COMMIT|"
                 r"ROLLBACK|BEGIN|VACUUM|LOCK|PREPARE|EXECUTE)\b", query, re.IGNORECASE):
        raise OperationError("The query contains a statement that changes something.")
    return query + ";\n"


def checked_parameters(operation: Operation, values: dict) -> dict[str, str]:
    result: dict[str, str] = {}
    unknown = set(values) - {p.name for p in operation.parameters}
    if unknown:
        raise OperationError("Unknown parameters: " + ", ".join(sorted(unknown)))
    for parameter in operation.parameters:
        value = values.get(parameter.name, parameter.default)
        if value is None or value == "":
            if parameter.required:
                raise OperationError(f"The parameter {parameter.name} is needed.")
            continue
        if parameter.name == "query":
            result["query"] = check_query(str(value))
            continue
        if parameter.minimum is not None:
            try:
                number = int(value)
            except (TypeError, ValueError) as error:
                raise OperationError(f"{parameter.name} is a number.") from error
            if not parameter.minimum <= number <= parameter.maximum:
                raise OperationError(f"{parameter.name} is {parameter.minimum} to {parameter.maximum}.")
            result[parameter.name] = str(number)
            continue
        text = str(value)
        if parameter.pattern is not None and not parameter.pattern.fullmatch(text):
            raise OperationError(f"{parameter.name} has characters that are not allowed.")
        result[parameter.name] = text
    return result


def render(operation: Operation, parameters: dict[str, str], login_user: str) -> str:
    """The exact command the server runs for this login user."""
    command = operation.command.format(**{k: v for k, v in parameters.items() if k != operation.stdin})
    if "'" in command:
        raise OperationError("The command contains a single quote.")  # never with the checked parameters
    if operation.as_user:
        return f"sudo -n -u {operation.as_user} sh -c '{command}'"
    if operation.root and login_user != "root":
        return f"sudo -n sh -c '{command}'"
    return command


def describe(operation: Operation) -> dict:
    return {
        "code": operation.code, "name": operation.name, "permission": operation.permission,
        "level": operation.level, "root": operation.root, "confirm": operation.confirm,
        "approval": operation.approval, "stdin": operation.stdin,
        "parameters": [{"name": p.name, "required": p.required, "default": p.default,
                        "minimum": p.minimum, "maximum": p.maximum} for p in operation.parameters],
    }
