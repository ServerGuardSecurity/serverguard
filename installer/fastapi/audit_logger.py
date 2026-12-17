#!/usr/bin/env python3
"""ServerGuard audit logging.

Каждый запуск сервера создаёт папку ГГГГ-ММ-ДД_ЧЧ-ММ-СС с файлами логов.
Формат событий: JSON Lines (одна строка = один JSON) для чтения из C++.
"""

import base64
import json
import logging
import os
import platform
import re
import threading
from datetime import datetime
from pathlib import Path

ENV_LOG_DIR = "SERVERGUARD_LOG_DIR"
SENSITIVE_PARTS = (
    "password", "passwd", "token", "secret", "hash",
    "invitation_link", "authorization", "cookie",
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
            handler = logging.FileHandler(session / "system.log", encoding="utf-8")
            handler.setFormatter(
                logging.Formatter(
                    "%(asctime)s | %(levelname)s | %(name)s | %(message)s",
                    datefmt="%Y-%m-%d %H:%M:%S",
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
            return session

    # ---------- запись ----------
    def _append(self, filename: str, line: str) -> None:
        fd = os.open(
            self.session_dir / filename,
            os.O_WRONLY | os.O_APPEND | os.O_CREAT,
            0o600,
        )
        with os.fdopen(fd, "a", encoding="utf-8") as handle:
            handle.write(line + "\n")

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
                "details": clean_details,
            }
            json_line = json.dumps(record, ensure_ascii=False, separators=(",", ":"))

            text_line = (
                f"{record['time']} | {level:<7} | {category.upper():<12} | "
                f"{action} | user={user or '-'} | ip={ip or '-'} | "
                f"success={'-' if success is None else success} | "
                f"{json.dumps(clean_details, ensure_ascii=False)}"
            ).replace("\n", " ").replace("\r", " ")

            with self._lock:
                self._append(f"{category}.jsonl", json_line)
                self._append("all_events.jsonl", json_line)
                self._append("all_events.log", text_line)
        except Exception:
            # Логирование не должно ронять сервер
            logging.getLogger("serverguard.audit").exception("Audit write failed")

    # ---------- помощники ----------
    @staticmethod
    def user_from_header(authorization: str | None) -> str | None:
        """Имя пользователя из токена (без проверки подписи, только для лога)."""
        if not authorization:
            return None
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or "." not in token:
            return None
        try:
            part = token.split(".", 1)[0]
            part += "=" * (-len(part) % 4)
            payload = json.loads(base64.urlsafe_b64decode(part.encode("ascii")))
            name = payload.get("username")
            return str(name) if name else None
        except Exception:
            return None

    @staticmethod
    def client_ip(request) -> str:
        forwarded = request.headers.get("x-forwarded-for", "")
        if forwarded:
            return forwarded.split(",")[0].strip()
        real_ip = request.headers.get("x-real-ip", "").strip()
        if real_ip:
            return real_ip
        return request.client.host if request.client else "unknown"


audit = AuditLogger()