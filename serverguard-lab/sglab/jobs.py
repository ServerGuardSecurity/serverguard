"""Background jobs for long operations (create, install, reset) with a log."""
from __future__ import annotations

import threading
import time
import traceback
import uuid
from collections import deque

_LOCK = threading.Lock()
JOBS: dict[str, dict] = {}
LOG: deque = deque(maxlen=500)           # lab-wide operation log
_SERVER_LOCKS: dict[str, threading.Lock] = {}


def log(msg: str, server: str | None = None, level: str = "info") -> None:
    LOG.append({"t": time.time(), "server": server, "level": level, "msg": msg})


def server_lock(name: str) -> threading.Lock:
    with _LOCK:
        return _SERVER_LOCKS.setdefault(name, threading.Lock())


def submit(title: str, server: str | None, fn, *args) -> str:
    job_id = uuid.uuid4().hex[:12]
    job = {"id": job_id, "title": title, "server": server, "status": "running",
           "started": time.time(), "ended": None, "lines": [], "result": None}
    with _LOCK:
        JOBS[job_id] = job
        # keep the last 50 jobs only
        for old in sorted(JOBS.values(), key=lambda j: j["started"])[:-50]:
            JOBS.pop(old["id"], None)

    def say(line: str) -> None:
        job["lines"].append(f"{time.strftime('%H:%M:%S')} {line}")
        log(line, server)

    def runner() -> None:
        lock = server_lock(server) if server else None
        if lock and not lock.acquire(blocking=False):
            job.update(status="error", ended=time.time())
            say("another operation on this server is still running")
            return
        try:
            say(f"{title}: started")
            job["result"] = fn(say, *args)
            job["status"] = "done"
            say(f"{title}: done")
        except Exception as e:  # noqa: BLE001 — reported to the UI
            job["status"] = "error"
            say(f"{title}: ERROR {e}")
            log(traceback.format_exc(limit=3), server, "debug")
        finally:
            job["ended"] = time.time()
            if lock:
                lock.release()

    threading.Thread(target=runner, daemon=True, name=f"job-{job_id}").start()
    return job_id


def busy(server: str) -> bool:
    return any(j["server"] == server and j["status"] == "running" for j in JOBS.values())
