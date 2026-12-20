"""Start and stop of Central's background work.

FastAPI's on_event is deprecated; the modules register their callbacks here
and auth_api runs them from the application's lifespan, in the order of
registration (shutdown in reverse).
"""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager

from fastapi import FastAPI

logger = logging.getLogger("serverguard.lifecycle")


def _callbacks(app: FastAPI, kind: str) -> list[Callable[[], object]]:
    if not hasattr(app.state, kind):
        setattr(app.state, kind, [])
    return getattr(app.state, kind)


def on_startup(app: FastAPI, callback: Callable[[], object]) -> None:
    _callbacks(app, "startup_callbacks").append(callback)


def on_shutdown(app: FastAPI, callback: Callable[[], object]) -> None:
    _callbacks(app, "shutdown_callbacks").append(callback)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    for callback in _callbacks(app, "startup_callbacks"):
        callback()
    try:
        yield
    finally:
        for callback in reversed(_callbacks(app, "shutdown_callbacks")):
            try:
                callback()
            except Exception:  # every callback gets its chance to stop
                logger.exception("Shutdown step %s failed", getattr(callback, "__qualname__", callback))
