#!/usr/bin/env python3
"""Takes new files from the Update Controller and puts them in place. Standard library only.

Runs on the update server as the forced command of one SSH key:

    command="/opt/sg-updates/sg_receive.py /srv/serverguard-updates",restrict ssh-ed25519 AAAA...

It knows two requests, "list" and "put". A published file is never changed or
removed, and no version ever goes back. Signatures are not checked here: no
client trusts this server anyway.
"""

import contextlib
import hashlib
import json
import os
import re
import shutil
import sys
import tarfile
import tempfile
from pathlib import Path

MAX_FILE = 512 * 1024 * 1024
MAX_TOTAL = 4 * 1024 * 1024 * 1024
TIMESTAMP = "tuf/metadata/timestamp.json"
AUDIT = "audit/publications.jsonl"
NAME = r"[A-Za-z0-9_][A-Za-z0-9._-]{0,250}"
ALLOWED = re.compile(rf"tuf/metadata/[1-9][0-9]{{0,9}}\.[a-z-]{{1,40}}\.json|{re.escape(TIMESTAMP)}|{re.escape(AUDIT)}"
                     rf"|tuf/targets/({NAME}/){{1,5}}[0-9a-f]{{64}}\.{NAME}")
STREAMS = [(product, channel) for product in ("desktop", "central", "agent") for channel in ("stable", "beta")]


class Refused(Exception):
    pass


def digest(path: Path) -> str:
    with open(path, "rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def listing(root: Path) -> dict:
    files = {path.relative_to(root).as_posix(): path.stat().st_size
             for path in (root / "tuf").rglob("*") if path.is_file()} if (root / "tuf").is_dir() else {}
    return {"files": files, "timestamp": digest(root / TIMESTAMP) if TIMESTAMP in files else None}


@contextlib.contextmanager
def lock(root: Path):
    with open(root / ".lock", "w") as handle:
        try:
            import fcntl
        except ImportError:  # Windows, tests only
            pass
        else:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def receive(root: Path, stream) -> int:
    """Reads a tar stream. Either everything becomes visible or nothing that a client would look at."""
    root.mkdir(parents=True, exist_ok=True)
    with lock(root), tempfile.TemporaryDirectory(prefix=".incoming-", dir=root) as directory:
        incoming, new, total = Path(directory), {}, 0
        with tarfile.open(fileobj=stream, mode="r|") as source:
            for member in source:
                total += member.size
                if not member.isreg() or not ALLOWED.fullmatch(member.name) or ".." in member.name or member.name in new:
                    raise Refused(f"{member.name[:200]!r} is not allowed.")
                if member.size > MAX_FILE or total > MAX_TOTAL:
                    raise Refused("Too much data.")
                target = incoming / str(len(new))
                with open(target, "xb") as output:
                    shutil.copyfileobj(source.extractfile(member), output)
                    output.flush()
                    os.fsync(output.fileno())
                new[member.name] = target

        for name, path in list(new.items()):
            present = root / name
            if name in (TIMESTAMP, AUDIT) or not present.exists():
                continue
            if digest(present) != digest(path):
                raise Refused(f"{name} is already published with another content.")
            del new[name]
        if AUDIT in new and (root / AUDIT).exists() and not new[AUDIT].read_bytes().startswith((root / AUDIT).read_bytes()):
            raise Refused("The audit file does not continue the published one.")
        manifests = check(root, new) if TIMESTAMP in new else {}

        # Clients see nothing of this until the timestamp points to it.
        for name in sorted(new, key=lambda item: (item == TIMESTAMP, item)):
            target = root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            os.chmod(new[name], 0o644)
            os.replace(new[name], target)
        for (product, channel), manifest in manifests.items():  # for people and scripts, not for clients
            temporary = root / f".{product}-{channel}.json"
            shutil.copyfile(root / manifest, temporary)
            (root / product).mkdir(exist_ok=True)
            os.replace(temporary, root / product / f"{channel}.json")
        return len(new)


def check(root: Path, new: dict[str, Path]) -> dict[tuple, str]:
    """Everything the new timestamp leads to is there, and no version goes back."""

    def locate(name: str) -> Path:
        path = new.get(name) or root / name
        if not path.is_file():
            raise Refused(f"{name} is missing.")
        return path

    def load(name: str, wanted: dict) -> dict:
        path = locate(name)
        if digest(path) != wanted["hashes"]["sha256"]:
            raise Refused(f"{name} has another hash.")
        return json.loads(path.read_bytes())["signed"]

    def versions(path: Path) -> tuple[dict, dict]:
        timestamp = json.loads(path.read_bytes())["signed"]
        meta = timestamp["meta"]["snapshot.json"]
        roles = load(f"tuf/metadata/{int(meta['version'])}.snapshot.json", meta)["meta"]
        return roles, {name: item["version"] for name, item in roles.items()} | {
            "timestamp": timestamp["version"], "snapshot": meta["version"]}

    roles, numbers = versions(new[TIMESTAMP])
    present = root / TIMESTAMP
    if present.exists() and digest(present) != digest(new[TIMESTAMP]):
        _, old = versions(present)
        back = [name for name in old if numbers.get(name, 0) < old[name]]
        if back or numbers["timestamp"] == old["timestamp"]:
            raise Refused(f"Versions would go back: {', '.join(back) or 'timestamp'}.")
    manifests = {}
    for name, item in roles.items():
        role = load(f"tuf/metadata/{int(item['version'])}.{name}", item)
        for path, target in role["targets"].items():
            folder, _, file = path.rpartition("/")
            place = f"tuf/targets/{folder}/{target['hashes']['sha256']}.{file}"
            if not ALLOWED.fullmatch(place) or ".." in place or locate(place).stat().st_size != target["length"]:
                raise Refused(f"{path} is not complete.")
            for stream in STREAMS:
                if path == "/".join(stream) + ".json" and name == "-".join(stream) + ".json":
                    manifests[stream] = place
    return manifests


def main() -> int:
    root, request = Path(sys.argv[1]), os.environ.get("SSH_ORIGINAL_COMMAND", "")
    try:
        if request == "list":
            print(json.dumps(listing(root)))
        elif request == "put":
            print(json.dumps({"received": receive(root, sys.stdin.buffer)}))
        else:
            raise Refused("Unknown request.")
    except (Refused, OSError, tarfile.TarError, ValueError, KeyError, TypeError) as error:
        print(f"Refused: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
