"""The program of the Update Controller. See updates/controller/README.md.

    python -m sg_controller --config controller.toml status
"""

import argparse
import json
import logging
import sys
import time
from pathlib import Path

from . import controller as core  # first: it makes sg_trust known
from .publisher import PublishError
from sg_trust import TrustError


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="sg-controller", description="ServerGuard Update Controller")
    parser.add_argument("--config", default="/etc/sg-controller/controller.toml", type=Path)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("run", help="work until stopped")
    commands.add_parser("check", help="one round: look for releases, publish betas, refresh, send")
    commands.add_parser("status", help="show releases and expiry dates")
    commands.add_parser("publish", help="send the present state to the update server")
    command = commands.add_parser("trust", help="import root and targets metadata signed offline")
    command.add_argument("directory", type=Path)
    command.add_argument("--signed", type=Path, action="append", default=[], help="stable streams approved for the new keys")
    command = commands.add_parser("draft", help="prepare a stable stream for the signing computer")
    command.add_argument("stream", help="desktop-stable, central-stable or agent-stable")
    command.add_argument("--out", type=Path, required=True)
    command.add_argument("--version", type=int, help="when the signing computer asks for it")
    command.add_argument("--trust", type=Path, help="new trust data that is not imported yet")
    command = commands.add_parser("import-signed", help="publish an approved stable stream")
    command.add_argument("directory", type=Path)
    command = commands.add_parser("revoke", help="withdraw a release")
    command.add_argument("release_id")
    command.add_argument("--reason", required=True)
    return parser.parse_args()


def execute(controller: core.Controller, options: argparse.Namespace) -> None:
    if options.command == "check":
        controller.cycle()
    elif options.command == "publish":
        controller.synchronize()
    elif options.command == "trust":
        controller.import_trust(options.directory, options.signed)
        controller.synchronize()
    elif options.command == "draft":
        manifest = controller.draft(options.stream, options.out, options.version, options.trust)
        print(f"{options.out}: version {manifest['manifest_version']}, {len(manifest['releases'])} releases. Take it to the signing computer.")
    elif options.command == "import-signed":
        print("Approved streams taken over: " + ", ".join(controller.import_signed(options.directory)))
        controller.synchronize()
    elif controller.revoke(options.release_id, options.reason) == "beta":
        controller.cycle()
    else:
        print("A stable release is revoked offline: now make a draft and approve it.")


def main() -> int:
    options = parse_arguments()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    logging.getLogger("tuf").setLevel(logging.WARNING)
    errors = (TrustError, PublishError, OSError)
    try:
        config = core.load_config(options.config)
        controller = core.Controller(config, core.load_online_key(config["signing"]))
        if options.command == "status":
            print(json.dumps(controller.status(), ensure_ascii=False, indent=2))
        elif options.command != "run":
            with controller.alone():
                execute(controller, options)
        else:
            while True:
                try:
                    with controller.alone():
                        controller.cycle()
                except errors as error:
                    logging.error("%s", error)
                time.sleep(config["controller"].get("poll_seconds", 300))
    except (*errors, ValueError, KeyError, TypeError) as error:
        print(f"Refused: {error if isinstance(error, errors) else repr(error)}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
