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
    init = commands.add_parser("relay-init", help="relay v2: make the key of this server, print the request")
    init.add_argument("--new-key", action="store_true", help="a new key, after a compromise")
    commands.add_parser("relay-install", help="relay v2: keep the answer of Central (JSON on stdin)")
    commands.add_parser("relay-register", help="relay v2: register directly with a one-time token").add_argument(
        "token"
    )
    options = parser.parse_args(arguments)

    if options.command == "queue":
        return show_queue(options.json)
    if options.command and options.command.startswith("relay-"):
        return relay_command(options)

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


def relay_command(options) -> int:
    """Registration of Agent Relay v2 (docs 3.3). The private key never leaves this server."""
    try:
        from sg_agent.core import relay_crypto
        from sg_agent.relay2 import identity
    except ImportError as error:
        print(f"Agent Relay v2 needs the package cryptography: {error}", file=sys.stderr)
        return 3
    try:
        if options.command == "relay-init":
            sys.stdout.write(identity.make_request(new_key=options.new_key).decode("ascii"))
            return 0
        if options.command == "relay-install":
            answer = json.loads(sys.stdin.read())
        else:
            from sg_agent.core.central import Central

            csr = identity.make_request().decode("ascii")
            answer = Central().call("/api/v1/agents/relay/register", {"token": options.token, "csr": csr})
        again = identity.load() is not None
        installed = identity.install(answer)
        if again:  # registered once more, after a compromise: what others left here is not trusted
            from sg_agent.core.outbox import Outbox

            outbox = Outbox()
            outbox.drop_transit()
            outbox.close()
        _store_documents(answer, installed)
    except PermissionError:
        print("Root privileges are required: run with sudo.", file=sys.stderr)
        return 1
    except (OSError, ValueError, KeyError, relay_crypto.RelayCryptoError) as error:
        print(f"Relay registration failed: {error}", file=sys.stderr)
        return 2
    print(f"Registered for Agent Relay v2: agent {installed.agent}, certificate {installed.serial}")
    return 0


def _store_documents(answer: dict, installed) -> None:
    """The configuration that came with the certificate, if Central already has one."""
    if "config" not in answer:
        return
    from sg_agent.relay2.config import TrustedConfig

    TrustedConfig(installed, installed.root / "config.json").accept(answer)
