"""Command line: run the agent or change module switches."""

from __future__ import annotations

import argparse
import sys

from sg_agent import VERSION
from sg_agent.core import runner, updates
from sg_agent.core.module import discover
from sg_agent.core.switches import Switches


def main(arguments: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="serverguard_agent.py", description="ServerGuard agent")
    parser.add_argument("--version", action="version", version=VERSION)
    commands = parser.add_subparsers(dest="command")
    commands.add_parser("run", help="run the agent (default)")
    commands.add_parser("modules", help="list modules and their state")
    commands.add_parser("check", help="load everything once, change nothing (used by the updater)")
    for command in ("enable", "disable"):
        commands.add_parser(command, help=f"{command} a module").add_argument("name")
    options = parser.parse_args(arguments)

    if options.command in (None, "run"):
        runner.run()
        return 0

    classes, titles = discover()
    if options.command == "check":
        missing = sorted(updates.own_description().get("modules", {}).keys() - classes.keys())
        if missing:
            print(f"Modules were not loaded: {', '.join(missing)}", file=sys.stderr)
        return 1 if missing or not classes else 0

    switches = Switches()
    if options.command in ("enable", "disable"):
        if options.name not in titles:
            print(f"Unknown module: {options.name}\nAvailable: {', '.join(sorted(titles))}",
                  file=sys.stderr)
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
