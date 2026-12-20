"""Journal of Central and logging of the agent: what is written, what never is,
how files rotate and expire, and how one request is followed through the logs.

No database is needed; the API middleware runs on an application of its own.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import time

import pytest

import audit_logger
import lifecycle
from audit_logger import AuditLogger, remove_old_sessions, request_id
from sg_agent.core import logs as agent_logs


@pytest.fixture
def journal(tmp_path, monkeypatch):
    """A journal of its own in a temporary folder; its handler is removed afterwards."""
    monkeypatch.setenv("SERVERGUARD_LOG_DIR", str(tmp_path))
    root = logging.getLogger()
    before = list(root.handlers)
    logger = AuditLogger()
    logger.start()
    yield logger
    for handler in root.handlers[:]:
        if handler not in before:
            root.removeHandler(handler)
            handler.close()


def lines(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def test_secrets_never_reach_the_journal(journal):
    journal.event(
        "auth",
        "login",
        user="boss",
        details={
            "password": "hunter2-secret",
            "nested": {"refresh_token": "tok-secret", "Authorization": "Bearer abc-secret"},
            "items": [{"invitation_link": "serverguard://invite?token=link-secret"}],
            "role": "viewer",
        },
    )
    text = "".join(path.read_text(encoding="utf-8") for path in journal.session_dir.iterdir() if path.is_file())
    for secret in ("hunter2-secret", "tok-secret", "abc-secret", "link-secret"):
        assert secret not in text
    record = lines(journal.session_dir / "auth.jsonl")[0]
    assert record["details"]["role"] == "viewer"  # ordinary values stay readable
    assert record["details"]["password"] == "***"


def test_events_and_system_log_carry_the_request_id(journal):
    token = request_id.set("req-12345678")
    try:
        journal.event("access", "http_request", success=True)
        logging.getLogger("serverguard.test").warning("something happened")
    finally:
        request_id.reset(token)
    assert lines(journal.session_dir / "access.jsonl")[0]["request_id"] == "req-12345678"
    system_log = (journal.session_dir / "system.log").read_text(encoding="utf-8")
    assert "request_id=req-12345678 | something happened" in system_log
    assert "| WARNING  | serverguard.test |" in system_log


def test_files_rotate_and_keep_a_limited_number_of_backups(journal, monkeypatch):
    monkeypatch.setattr(audit_logger, "MAX_FILE_BYTES", 300)
    monkeypatch.setattr(audit_logger, "BACKUP_FILES", 2)
    for number in range(40):
        journal.event("access", "http_request", details={"n": number})
    names = sorted(path.name for path in journal.session_dir.glob("access.jsonl*"))
    assert names == ["access.jsonl", "access.jsonl.1", "access.jsonl.2"]
    newest = lines(journal.session_dir / "access.jsonl")
    assert newest[-1]["details"]["n"] == 39  # the latest events are never the ones dropped


def test_old_run_folders_expire(tmp_path):
    old, recent = tmp_path / "2026-01-01_10-00-00", tmp_path / "2026-12-19_10-00-00"
    foreign = tmp_path / "keep-me"  # not a run folder: never touched
    for folder in (old, recent, foreign):
        folder.mkdir()
        (folder / "system.log").write_text("x", encoding="utf-8")
    month_ago = time.time() - 31 * 86400
    for path in (old / "system.log", old, foreign / "system.log", foreign):
        os.utime(path, (month_ago, month_ago))

    assert remove_old_sessions(tmp_path, days=30) == [old.name]
    assert not old.exists()
    assert recent.exists()
    assert foreign.exists()


def test_bad_retention_setting_falls_back_to_the_default(monkeypatch):
    monkeypatch.setenv(audit_logger.ENV_RETENTION_DAYS, "a week")
    assert audit_logger._retention_days() == audit_logger.DEFAULT_RETENTION_DAYS
    monkeypatch.setenv(audit_logger.ENV_RETENTION_DAYS, "0")
    assert audit_logger._retention_days() == 1  # never "delete everything at once"


# ---------------------------------------------------------------- the API


@pytest.fixture
def api(journal, monkeypatch):
    """The journaling middleware of the API on an application without routes to the database."""
    auth_api = pytest.importorskip("auth_api", reason="the API packages are not installed")
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    monkeypatch.setattr(auth_api, "audit", journal)
    app = FastAPI()
    app.middleware("http")(auth_api.audit_http_middleware)
    app.post("/api/v1/agents/heartbeat")(lambda: {"success": True})
    app.get("/api/v1/infrastructure/servers")(lambda: {"success": True})
    return TestClient(app, client=("127.0.0.1", 50000))


def access_log(journal):
    path = journal.session_dir / "access.jsonl"
    return lines(path) if path.exists() else []


def test_request_id_of_the_caller_is_kept_and_returned(api, journal):
    answer = api.get("/api/v1/infrastructure/servers", headers={"X-Request-ID": "agent-0123456789"})
    assert answer.headers["X-Request-ID"] == "agent-0123456789"
    assert access_log(journal)[-1]["request_id"] == "agent-0123456789"


def test_unusable_request_id_is_replaced(api, journal):
    answer = api.get("/api/v1/infrastructure/servers", headers={"X-Request-ID": "bad id\r\nX-Injected: 1"})
    generated = answer.headers["X-Request-ID"]
    assert len(generated) == 32 and generated.isalnum()
    assert "X-Injected" not in answer.headers
    assert access_log(journal)[-1]["request_id"] == generated


def test_routine_agent_calls_are_journaled_only_when_they_fail(api, journal):
    for _ in range(3):
        api.post("/api/v1/agents/heartbeat")
    assert [entry["details"]["path"] for entry in access_log(journal)] == []
    api.get("/api/v1/agents/heartbeat")  # 405: a failure is always journaled
    assert access_log(journal)[-1]["details"]["status"] == 405


def test_tokens_in_requests_are_not_journaled(api, journal):
    api.get("/api/v1/infrastructure/servers", headers={"Authorization": "Bearer secret-token-value"})
    text = (journal.session_dir / "all_events.jsonl").read_text(encoding="utf-8")
    assert "secret-token-value" not in text
    assert access_log(journal)[-1]["user"] is None  # an unsigned token names nobody


# ------------------------------------------------------- start and stop


def test_start_and_stop_run_in_order_and_a_failing_stop_does_not_hide_the_rest(caplog):
    from fastapi import FastAPI

    app, calls = FastAPI(), []
    lifecycle.on_startup(app, lambda: calls.append("start database"))
    lifecycle.on_startup(app, lambda: calls.append("start worker"))
    lifecycle.on_shutdown(app, lambda: calls.append("stop database"))
    lifecycle.on_shutdown(app, lambda: 1 / 0)

    async def run():
        async with lifecycle.lifespan(app):
            calls.append("serving")

    asyncio.run(run())
    assert calls == ["start database", "start worker", "serving", "stop database"]
    assert "Shutdown step" in caplog.text and "ZeroDivisionError" in caplog.text


# ---------------------------------------------------------------- agent


def configured_agent_level(monkeypatch, value: str) -> int:
    """Level of the root logger after the agent configured it; the logging of the tests is restored at once."""
    root = logging.getLogger()
    handlers, level = list(root.handlers), root.level
    monkeypatch.setenv(agent_logs.LEVEL_VARIABLE, value)
    try:
        agent_logs.configure()
        return root.level
    finally:
        root.handlers[:] = handlers
        root.setLevel(level)


def test_agent_log_level_comes_from_the_environment(monkeypatch):
    assert configured_agent_level(monkeypatch, "debug") == logging.DEBUG
    assert configured_agent_level(monkeypatch, "WARNING") == logging.WARNING


def test_agent_unknown_log_level_falls_back_to_info(monkeypatch):
    assert configured_agent_level(monkeypatch, "LOUD") == logging.INFO
