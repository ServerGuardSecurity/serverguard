"""pytest setup for the Python tests of ServerGuard.

* Isolation: the API's journal goes to a temporary folder, never to
  /var/log/serverguard, and a test DSN that names the production database
  stops the run before anything is created.
* Markers by component (see pyproject.toml): ``-m unit`` runs what needs
  neither PostgreSQL nor Linux tools.
* Reports: with ``--sg-report-dir`` (run_tests.ps1 passes it) a summary,
  JSON and HTML report of the run are written there next to the JUnit XML
  and the log file.

The tests stay plain unittest test cases, so ``python3 -m unittest`` works too.
"""

from __future__ import annotations

import html
import json
import logging
import os
import shutil
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path

import pytest

logger = logging.getLogger("serverguard.tests")

# Before any test module imports the API: its journal must not reach the real one.
_LOG_DIR = Path(tempfile.mkdtemp(prefix="serverguard-test-logs-"))
os.environ["SERVERGUARD_LOG_DIR"] = str(_LOG_DIR)

PRODUCTION_CONFIG = Path("/etc/serverguard/database.env")

# Module -> markers. Prerequisites of integration tests are in their skip reasons.
MODULE_MARKERS = {
    "test_agent": ("unit",),
    "test_agent_ports": ("unit", "security"),
    "test_agent_relay": ("integration", "security"),
    "test_agent_tls": ("integration", "security"),
    "test_connection_map": ("unit",),
    "test_invitations": ("unit", "security"),
    "test_logging": ("unit", "security"),
    "test_mail": ("integration", "security"),
    "test_notifications": ("unit",),
    "test_outbox": ("unit",),
    "test_protected_operations": ("integration", "security"),
    "test_relay": ("unit", "security"),
    "test_relay_api": ("integration", "security"),
    "test_relay_crypto": ("unit", "security"),
    "test_relay_v2_api": ("integration", "security"),
    "test_retention": ("integration", "security"),
    "test_security_events_api": ("integration",),
    "test_security_keys": ("integration", "security"),
    "test_sessions_api": ("integration", "security"),
    "test_viewer_guard": ("unit", "security"),
    "test_viewer_role": ("integration", "security"),
}
# Tests that guard a fixed bug.
REGRESSION_TESTS = {
    "test_wrong_passwords_make_only_that_address_wait",  # one known login name locked its owner out
    "test_brute_force_from_many_addresses_stops_the_account",
    "test_temporary_password_ends_with_the_invitation",  # expired invitations still let people in
    "test_registration_cannot_be_finished_after_the_invitation_ended",
    "test_new_link_replaces_the_old_one",
}


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption("--sg-report-dir", default=None, help="folder for the summary and HTML report of this run")


def pytest_configure(config: pytest.Config) -> None:
    _refuse_production_database()
    config.pluginmanager.register(RunReport(config.getoption("--sg-report-dir")), "serverguard-run-report")


def pytest_unconfigure(config: pytest.Config) -> None:
    shutil.rmtree(_LOG_DIR, ignore_errors=True)


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    for item in items:
        for marker in MODULE_MARKERS.get(item.module.__name__.rpartition(".")[2], ()):
            item.add_marker(marker)
        if item.originalname in REGRESSION_TESTS or item.name in REGRESSION_TESTS:
            item.add_marker("regression")


def _refuse_production_database() -> None:
    dsn = os.environ.get("SERVERGUARD_TEST_DSN")
    if not dsn or not PRODUCTION_CONFIG.is_file():
        return
    try:
        from psycopg.conninfo import conninfo_to_dict
    except ImportError:
        return
    production = {}
    for line in PRODUCTION_CONFIG.read_text(encoding="utf-8").splitlines():
        key, _, value = line.partition("=")
        production[key.strip()] = value.strip()
    if conninfo_to_dict(dsn).get("dbname") == production.get("SERVERGUARD_DB_NAME"):
        raise pytest.UsageError("SERVERGUARD_TEST_DSN names the production database; use a separate test server")


class RunReport:
    """Collects the outcome of every test and writes the reports of the run."""

    def __init__(self, folder: str | None) -> None:
        self.folder = Path(folder) if folder else None
        self.started = time.time()
        self.results: list[dict] = []

    def pytest_sessionstart(self, session: pytest.Session) -> None:
        logger.info(
            "Test run started: Python %s on %s, arguments %s",
            sys.version.split()[0],
            sys.platform,
            session.config.invocation_params.args,
        )

    def pytest_runtest_logreport(self, report: pytest.TestReport) -> None:
        if report.when == "call":
            outcome = report.outcome
        elif report.when == "setup" and report.skipped:
            outcome = "skipped"
        elif report.failed:  # setup or teardown failed
            outcome = "error"
        else:
            return
        entry = {
            "test": report.nodeid,
            "outcome": outcome,
            "duration": round(report.duration, 3),
            "markers": sorted(k for k, v in report.keywords.items() if k in MARKER_NAMES and v),
            "details": _details(report),
        }
        self.results.append(entry)
        level = logging.ERROR if outcome in ("failed", "error") else logging.INFO
        logger.log(
            level,
            "%s %s (%.3f s)%s",
            outcome.upper(),
            report.nodeid,
            report.duration,
            "\n" + entry["details"] if outcome in ("failed", "error") else "",
        )

    def pytest_collectreport(self, report: pytest.CollectReport) -> None:
        if report.skipped:  # a whole module, e.g. agent tests outside Linux
            self.results.append(
                {
                    "test": report.nodeid,
                    "outcome": "skipped",
                    "duration": 0.0,
                    "markers": [],
                    "details": str(report.longrepr[2]) if isinstance(report.longrepr, tuple) else "",
                }
            )
        if report.failed:
            self.results.append(
                {
                    "test": report.nodeid,
                    "outcome": "error",
                    "duration": 0.0,
                    "markers": [],
                    "details": str(report.longrepr),
                }
            )
            logger.error("Collection failed: %s\n%s", report.nodeid, report.longrepr)

    def summary(self) -> dict:
        counts = {name: 0 for name in ("passed", "failed", "skipped", "error")}
        for entry in self.results:
            counts[entry["outcome"]] = counts.get(entry["outcome"], 0) + 1
        return {
            "started": datetime.fromtimestamp(self.started).isoformat(timespec="seconds"),
            "duration_seconds": round(time.time() - self.started, 2),
            **counts,
            "total": len(self.results),
        }

    def pytest_sessionfinish(self, session: pytest.Session, exitstatus: int) -> None:
        summary = self.summary() | {"exit_status": int(exitstatus)}
        logger.info("Test run finished: %s", json.dumps(summary))
        if self.folder is None:
            return
        self.folder.mkdir(parents=True, exist_ok=True)
        (self.folder / "summary.json").write_text(
            json.dumps({"summary": summary, "tests": self.results}, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        (self.folder / "summary.txt").write_text(_text_summary(summary, self.results), encoding="utf-8")
        (self.folder / "report.html").write_text(_html_report(summary, self.results), encoding="utf-8")

    def pytest_terminal_summary(self, terminalreporter) -> None:
        if self.folder is not None:
            terminalreporter.write_line(f"Reports: {self.folder}")


MARKER_NAMES = {"unit", "integration", "security", "regression"}


def _details(report: pytest.TestReport) -> str:
    if report.skipped and isinstance(report.longrepr, tuple):
        return str(report.longrepr[2])  # the reason
    return report.longreprtext if report.failed else ""


def _text_summary(summary: dict, results: list[dict]) -> str:
    lines = [f"{key}: {value}" for key, value in summary.items()]
    problems = [entry for entry in results if entry["outcome"] in ("failed", "error")]
    for entry in problems:
        lines += ["", "=" * 72, f"{entry['outcome'].upper()}: {entry['test']}", entry["details"]]
    return "\n".join(lines) + "\n"


def _html_report(summary: dict, results: list[dict]) -> str:
    colors = {"passed": "#1a7f37", "failed": "#cf222e", "error": "#cf222e", "skipped": "#9a6700"}
    rows = "\n".join(
        f"<tr><td>{html.escape(entry['test'])}</td>"
        f"<td style='color:{colors.get(entry['outcome'], '#000')}'>{entry['outcome']}</td>"
        f"<td>{entry['duration']:.3f}</td><td>{', '.join(entry['markers'])}</td>"
        f"<td><pre>{html.escape(entry['details'])}</pre></td></tr>"
        for entry in sorted(results, key=lambda e: (e["outcome"] not in ("failed", "error"), e["test"]))
    )
    head = " &middot; ".join(f"{html.escape(str(k))}: <b>{html.escape(str(v))}</b>" for k, v in summary.items())
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>ServerGuard tests {html.escape(summary["started"])}</title>
<style>body{{font-family:Segoe UI,sans-serif;margin:24px}}table{{border-collapse:collapse;width:100%}}
td,th{{border:1px solid #d0d7de;padding:4px 8px;vertical-align:top;text-align:left}}
pre{{margin:0;white-space:pre-wrap;font-size:12px}}</style></head>
<body><h1>ServerGuard test run</h1><p>{head}</p>
<table><tr><th>Test</th><th>Outcome</th><th>Seconds</th><th>Markers</th><th>Details</th></tr>
{rows}
</table></body></html>
"""
