#!/usr/bin/env python3
"""ServerGuard audit logging.

Каждый запуск сервера создаёт папку ГГГГ-ММ-ДД_ЧЧ-ММ-СС с файлами логов.
Формат событий: JSON Lines (одна строка = один JSON).

Файлы ограничены по размеру (ротация), папки старых запусков удаляются
через SERVERGUARD_LOG_RETENTION_DAYS дней (по умолчанию 90). Каждая запись
несёт request_id запроса, к которому относится: по нему связываются
журнал доступа, system.log и X-Request-ID агента или клиента.
"""

import contextvars
import json
import logging
import logging.handlers
import os
import platform
import re
import shutil
import threading
import time
from datetime import datetime
from pathlib import Path

ENV_LOG_DIR = "SERVERGUARD_LOG_DIR"
ENV_RETENTION_DAYS = "SERVERGUARD_LOG_RETENTION_DAYS"
DEFAULT_RETENTION_DAYS = 90
MAX_FILE_BYTES = 20 * 1024 * 1024
BACKUP_FILES = 5
SESSION_NAME = re.compile(r"\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}(_\d+)?")
LOG_FORMAT = "%(asctime)s | %(levelname)-8s | %(name)s | request_id=%(request_id)s | %(message)s"
DATE_FORMAT = "%Y-%m-%d %H:%M:%S"

# Identifier of the HTTP request being handled; "-" outside of requests.
request_id: contextvars.ContextVar[str] = contextvars.ContextVar("request_id", default="-")


class RequestIdFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.request_id = request_id.get()
        return True


def _handler(handler: logging.Handler) -> logging.Handler:
    handler.setFormatter(logging.Formatter(LOG_FORMAT, datefmt=DATE_FORMAT))
    handler.addFilter(RequestIdFilter())
    return handler


def configure_console_logging(level: int = logging.INFO) -> None:
    """stderr of the service: systemd passes it to the journal."""
    root = logging.getLogger()
    if not any(getattr(h, "serverguard_console", False) for h in root.handlers):
        console = _handler(logging.StreamHandler())
        console.serverguard_console = True  # type: ignore[attr-defined]
        root.addHandler(console)
    if root.level == logging.NOTSET or root.level > level:
        root.setLevel(level)


def remove_old_sessions(root: Path, days: int) -> list[str]:
    """Delete log folders of runs that ended more than ``days`` ago."""
    limit = time.time() - days * 86400
    removed = []
    for folder in root.iterdir():
        if folder.is_symlink() or not folder.is_dir() or not SESSION_NAME.fullmatch(folder.name):
            continue
        newest = max((item.stat().st_mtime for item in folder.iterdir()), default=folder.stat().st_mtime)
        if newest < limit:
            shutil.rmtree(folder, ignore_errors=True)
            removed.append(folder.name)
    return removed


def _retention_days() -> int:
    value = os.environ.get(ENV_RETENTION_DAYS, "").strip()
    try:
        return max(1, int(value)) if value else DEFAULT_RETENTION_DAYS
    except ValueError:
        logging.getLogger("serverguard.audit").warning("Ignoring %s=%r: not a number", ENV_RETENTION_DAYS, value)
        return DEFAULT_RETENTION_DAYS


SENSITIVE_PARTS = (
    "password",
    "passwd",
    "token",
    "secret",
    "hash",
    "invitation_link",
    "authorization",
    "cookie",
)
_SAFE_NAME = re.compile(r"[^a-z0-9_]")


def _redact(value, key: str = ""):
    """Пароли, токены и т.п. никогда не попадают в лог."""
    if isinstance(value, dict):
        return {k: _redact(v, str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redact(v, key) for v in value]
    if any(part in key.lower() for part in SENSITIVE_PARTS):
        return "***"
    return value


class AuditLogger:
    def __init__(self):
        self._lock = threading.RLock()
        self.session_dir: Path | None = None
        self.root_dir: Path | None = None

    # ---------- запуск ----------
    def _pick_root(self) -> Path:
        candidates = []
        env_dir = os.environ.get(ENV_LOG_DIR, "").strip()
        if env_dir:
            candidates.append(Path(env_dir))
        candidates.append(Path("/var/log/serverguard"))
        candidates.append(Path(__file__).resolve().parent / "logs")

        for path in candidates:
            try:
                path.mkdir(parents=True, exist_ok=True)
                if os.access(path, os.W_OK):
                    return path
            except OSError:
                continue
        raise RuntimeError("Не удалось найти папку для логов.")

    def start(self) -> Path:
        with self._lock:
            if self.session_dir is not None:
                return self.session_dir

            root = self._pick_root()
            stamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
            counter = 0
            while True:
                name = stamp if counter == 0 else f"{stamp}_{counter}"
                session = root / name
                try:
                    session.mkdir(mode=0o700)
                    break
                except FileExistsError:
                    counter += 1

            self.root_dir = root
            self.session_dir = session

            # Ссылка "current" на последнюю папку (удобно для C++)
            try:
                link = root / "current"
                if link.is_symlink() or link.exists():
                    link.unlink()
                link.symlink_to(session.name)
            except OSError:
                pass

            # Все обычные logger.info / logger.exception -> system.log
            handler = _handler(
                logging.handlers.RotatingFileHandler(
                    session / "system.log", maxBytes=MAX_FILE_BYTES, backupCount=BACKUP_FILES, encoding="utf-8"
                )
            )
            root_logger = logging.getLogger()
            if root_logger.level == logging.NOTSET or root_logger.level > logging.INFO:
                root_logger.setLevel(logging.INFO)
            root_logger.addHandler(handler)
            try:
                os.chmod(session / "system.log", 0o600)
            except OSError:
                pass

            now = datetime.now().astimezone()
            session_info = {
                "started_at": now.strftime("%Y-%m-%d %H:%M:%S"),
                "timezone": now.strftime("%z"),
                "unix": int(now.timestamp()),
                "pid": os.getpid(),
                "hostname": platform.node(),
                "python": platform.python_version(),
                "folder": session.name,
            }
            info_path = session / "session.json"
            info_path.write_text(
                json.dumps(session_info, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            os.chmod(info_path, 0o600)

            days = _retention_days()
            removed = remove_old_sessions(root, days)
            if removed:
                logging.getLogger("serverguard.audit").info(
                    "Removed %d log folders older than %d days", len(removed), days
                )
            return session

    # ---------- запись ----------
    def _append(self, filename: str, line: str) -> None:
        path = self.session_dir / filename
        try:
            if path.stat().st_size >= MAX_FILE_BYTES:
                self._rotate(path)
        except FileNotFoundError:
            pass
        fd = os.open(
            path,
            os.O_WRONLY | os.O_APPEND | os.O_CREAT,
            0o600,
        )
        with os.fdopen(fd, "a", encoding="utf-8") as handle:
            handle.write(line + "\n")

    @staticmethod
    def _rotate(path: Path) -> None:
        """name -> name.1 -> ... -> name.BACKUP_FILES (the oldest is dropped)."""
        for number in range(BACKUP_FILES - 1, 0, -1):
            older = path.with_name(f"{path.name}.{number}")
            if older.exists():
                older.replace(path.with_name(f"{path.name}.{number + 1}"))
        path.replace(path.with_name(f"{path.name}.1"))

    def event(
        self,
        category: str,
        action: str,
        *,
        user: str | None = None,
        ip: str | None = None,
        success: bool | None = None,
        details: dict | None = None,
        level: str = "INFO",
    ) -> None:
        try:
            if self.session_dir is None:
                self.start()

            category = _SAFE_NAME.sub("_", category.lower())
            now = datetime.now().astimezone()
            clean_details = _redact(details or {})

            record = {
                "time": now.strftime("%Y-%m-%d %H:%M:%S"),
                "timezone": now.strftime("%z"),
                "unix": int(now.timestamp()),
                "category": category,
                "action": action,
                "level": level,
                "user": user,
                "ip": ip,
                "success": success,
                "request_id": request_id.get(),
                "details": clean_details,
            }
            json_line = json.dumps(record, ensure_ascii=False, separators=(",", ":"))

            text_line = (
                (
                    f"{record['time']} | {level:<7} | {category.upper():<12} | "
                    f"{action} | request_id={record['request_id']} | user={user or '-'} | ip={ip or '-'} | "
                    f"success={'-' if success is None else success} | "
                    f"{json.dumps(clean_details, ensure_ascii=False)}"
                )
                .replace("\n", " ")
                .replace("\r", " ")
            )

            with self._lock:
                self._append(f"{category}.jsonl", json_line)
                self._append("all_events.jsonl", json_line)
                self._append("all_events.log", text_line)
        except Exception:
            # Логирование не должно ронять сервер
            logging.getLogger("serverguard.audit").exception("Audit write failed")

    # ---------- помощники ----------
    @staticmethod
    def client_ip(request) -> str:
        """Address of the client as seen by nginx.

        Headers count only if the request came through nginx on this machine,
        and X-Forwarded-For does not count at all: a client can send its own.
        """
        peer = request.client.host if request.client else "unknown"
        if peer in ("127.0.0.1", "::1"):
            return request.headers.get("x-real-ip", "").strip() or peer
        return peer


audit = AuditLogger()
