#!/usr/bin/env python3
"""ServerGuard Agent entry point.

This is the only file systemd starts. It knows nothing about individual
monitors: everything found in sg_agent/modules is loaded automatically and
runs only while its switch is on.

    serverguard_agent.py                 run the agent
    serverguard_agent.py modules         list modules and their state
    serverguard_agent.py disable NAME    switch a module off
    serverguard_agent.py enable NAME     switch a module on

Switches take effect within a second or so; no restart is needed.
Requires Python 3.10+, Linux and root.
"""

from __future__ import annotations

import sys

from sg_agent.core import cli

if __name__ == "__main__":
    sys.exit(cli.main(sys.argv[1:]))
