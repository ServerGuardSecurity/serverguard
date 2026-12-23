"""Logging of the agent.

systemd passes stderr to the journal, which rotates and expires it
(journald.conf), so the agent writes no files of its own. Repeated failures
are reported once by the runner, not on every cycle.
"""

from __future__ import annotations

import logging
import os
import sys

LEVEL_VARIABLE = "SERVERGUARD_AGENT_LOG_LEVEL"
FORMAT = "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"


def configure() -> None:
    level_name = os.environ.get(LEVEL_VARIABLE, "INFO").upper()
    level = logging.getLevelNamesMapping().get(level_name, logging.INFO)
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter(FORMAT, datefmt="%Y-%m-%d %H:%M:%S"))
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level)
    if level_name not in logging.getLevelNamesMapping():
        logging.getLogger("sg_agent").warning("Unknown %s=%s, using INFO", LEVEL_VARIABLE, level_name)
