"""Command line: run the agent or change module switches."""

from __future__ import annotations

import argparse
import json
import logging
import sqlite3
import sys

from sg_agent import VERSION
from sg_agent.core import logs, runner
from sg_agent.core.module import discover
from sg_agent.core.switches import Switches


def main(arguments: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="serverguard_agent.py", description="ServerGuard agent")
    parser.add_argument("--version", action="version", version=VERSION)
    commands = parser.add_subparsers(dest="command")
    commands.add_parser("run", help="run the agent (default)")
    commands.add_parser("modules", help="list modules and their state")
    for command in ("enable", "disable"):
        commands.add_parser(command, help=f"{command} a module").add_argument("name")
    commands.add_parser("queue", help="events waiting for Central").add_argument(
        "--json", action="store_true", help="machine-readable output"
    )
    options = parser.parse_args(arguments)

    if options.command == "queue":
        return show_queue(options.json)

    if options.command in (None, "run"):
        logs.configure()
        try:
            runner.run()
        except KeyboardInterrupt:
            logging.getLogger("sg_agent").info("Agent stopped")
        return 0

    _, titles = discover()
    switches = Switches()
    if options.command in ("enable", "disable"):
        if options.name not in titles:
            print(f"Unknown module: {options.name}\nAvailable: {', '.join(sorted(titles))}", file=sys.stderr)
            return 2
        try:
            switches.update({options.name: options.command == "enable"})
        except PermissionError:
            print("Root privileges are required: run with sudo.", file=sys.stderr)
            return 1

    for name in sorted(titles):
        if switches.is_enabled(name):
            state = "on"
        elif switches.values.get(name, True):
            state = "off (parent is off)"
        else:
            state = "off"
        print(f"{name:34} {state:20} {titles[name]}")
    return 0


def show_queue(as_json: bool) -> int:
    from sg_agent.core.outbox import Outbox

    try:
        outbox = Outbox()
        summary = outbox.summary()
        outbox.close()
    except (PermissionError, sqlite3.OperationalError) as error:
        print(f"The queue cannot be opened ({error}): run with sudo.", file=sys.stderr)
        return 1
    if as_json:
        print(json.dumps(summary, ensure_ascii=False))
        return 0
    print(f"Waiting for Central: {summary['events']} events, {summary['bytes']} bytes")
    print(f"  important: {summary['important']}, routine: {summary['routine']}")
    lost = summary["lost_not_reported"]
    if lost:
        print("  not kept, to be reported: " + ", ".join(f"{n} x {t}" for t, n in sorted(lost.items())))
    print(f"  file: {summary['path']}")
    return 0
