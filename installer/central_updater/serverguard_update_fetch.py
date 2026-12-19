#!/usr/bin/env python3
"""Fetches releases for Central and its agents from the update server.

Runs as the user serverguard-updates: it reads what comes from the internet and
therefore has no rights except to write its own directory. Everything is verified
here, and once more by whoever installs it.

    /var/lib/serverguard-updates/
        trust/            what was accepted so far (TUF)
        repository/       a copy of the server: agents get their files from it
        catalog.json      the verified manifests, for the API

    serverguard_update_fetch.py                  from the server in endpoints.json
    serverguard_update_fetch.py --from DIRECTORY from a copy, for a Central without internet
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE if (HERE / "sg_trust").is_dir() else HERE.parent))
sys.dont_write_bytecode = True

from sg_trust import TrustError, canonical, client as clients, schema, versions  # noqa: E402

CACHE = Path("/var/lib/serverguard-updates")
CONFIG = Path("/etc/serverguard/updates.json")  # {"url": "https://..."}: replaces the address built in
INSTALLED = Path("/opt/serverguard-updater/current/VERSION")
DEFAULT_URL = "https://updates.serverguard.site/"
KEEP_SECONDS = 7 * 24 * 3600


class NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *arguments, **keywords):
        return None


def http_source(base: str) -> clients.Fetch:
    parts = urllib.parse.urlsplit(base)
    if parts.scheme != "https" and parts.hostname != "127.0.0.1":
        raise TrustError("network", "The update server is only used over HTTPS.")
    opener = urllib.request.build_opener(NoRedirects())

    def fetch(path: str, limit: int) -> bytes | None:
        error: Exception | None = None
        for attempt in range(3):
            time.sleep(2 * attempt)
            try:
                with opener.open(urllib.request.Request(base.rstrip("/") + "/tuf/" + urllib.parse.quote(path),
                                                        headers={"User-Agent": "ServerGuard-Central"}), timeout=60) as response:
                    data = response.read(limit + 1)
                    announced = response.headers.get("Content-Length")
                if len(data) > limit:
                    raise TrustError("metadata_invalid", f"{path} is larger than announced.")
                if announced is None or int(announced) == len(data):
                    return data
                error = OSError("The connection broke.")
            except urllib.error.HTTPError as problem:
                problem.close()
                if problem.code == 404:
                    return None
                error = problem
            except OSError as problem:
                error = problem
        raise TrustError("network", f"The update server is unreachable: {error}")
    return fetch


def write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".new")
    with open(temporary, "wb") as output:
        output.write(data)
        output.flush()
        os.fsync(output.fileno())
    os.chmod(temporary, 0o644)
    os.replace(temporary, path)


def wanted(manifest: dict) -> list[str]:
    """Packages of agents: all that are offered, they are tiny. Of Central: the newest of each component."""
    revoked = {item["release_id"] for item in manifest["revoked"]}
    entries = [entry["release"] for entry in manifest["releases"] if entry["release"]["release_id"] not in revoked]
    if manifest["product"] == "central":
        newest: dict[str, dict] = {}
        for release in entries:
            if release["component"] not in newest or versions.parse(release["version"]) > versions.parse(newest[release["component"]]["version"]):
                newest[release["component"]] = release
        entries = list(newest.values())
    return [artifact["url"] for release in entries for artifact in release["artifacts"] if manifest["product"] != "central" or fits(artifact)]


def fits(artifact: dict) -> bool:
    system = {}
    for line in Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
        key, _, value = line.partition("=")
        system[key] = value.strip('"')
    return artifact["os"] == system.get("ID") and system.get("VERSION_ID") in artifact["os_versions"]


def choose_url() -> str:
    for path, read in ((CONFIG, lambda item: item["url"]), (CACHE / "endpoints.json", lambda item: item["api_base_urls"][0])):
        try:
            return read(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, ValueError, KeyError, IndexError, TypeError):
            continue
    return DEFAULT_URL


def synchronize(source: clients.Fetch) -> dict:
    """Returns the catalog. The copy changes only after everything was verified, the timestamp last."""
    root = HERE / "root.json" if (HERE / "root.json").is_file() else HERE / "sg_trust/root.json"
    if not root.is_file():
        root = HERE.parent / "sg_trust/root.json"
    if not root.is_file():
        raise TrustError("not_configured", "This program was built without root metadata.")
    repository, seen = CACHE / "repository", {}

    def fetch(path: str, limit: int) -> bytes | None:
        present = repository / path
        if path.startswith("targets/packages/") and present.is_file() and present.stat().st_size == limit:
            data = present.read_bytes()  # verified again by the caller
        else:
            data = source(path, limit)
        if data is not None:
            seen[path] = data
        return data

    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    client = clients.TufClient(CACHE / "trust", fetch, root.read_bytes(), now)
    client.refresh()
    for number in range(2, client.root["version"] + 1):  # an agent may know an older root
        fetch(f"metadata/{number}.root.json", clients.ROOT_LIMIT)
    endpoints = client.target("trust/endpoints.json")
    manifests = {}
    for product in ("agent", "central", "desktop"):
        for channel in schema.CHANNELS:
            try:
                manifest, _ = clients.load_manifest(client, product, channel)
            except TrustError as error:
                if error.code == "not_published":
                    continue
                raise
            manifests[f"{product}-{channel}"] = manifest
            if product != "desktop":
                for url in wanted(manifest):
                    client.target(url)

    for path in sorted(seen, key=lambda item: item == "metadata/timestamp.json"):
        if not (path.startswith("targets/") and (repository / path).is_file()):
            write(repository / path, seen[path])
    known = CACHE / "endpoints.json"
    if not known.is_file() or canonical.loads(known.read_bytes())["serial"] < canonical.loads(endpoints)["serial"]:
        write(known, endpoints)
    for path in repository.rglob("*"):  # what nobody refers to any more
        name = path.relative_to(repository).as_posix()
        if path.is_file() and name not in seen and time.time() - path.stat().st_mtime > KEEP_SECONDS:
            path.unlink()
    return {"expires": client.timestamp["expires"], "error": None, "manifests": manifests}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--from", dest="source", type=Path, help="directory with metadata/ and targets/")
    options = parser.parse_args()
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        sys.exit("Not as root: sudo systemctl start serverguard-update-fetch, or sudo -u serverguard-updates with --from.")
    os.umask(0o022)
    path = CACHE / "catalog.json"
    try:
        previous = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        previous = {"expires": None, "manifests": {}}
    code = 0
    try:
        catalog = synchronize(clients.directory_source(options.source) if options.source else http_source(choose_url()))
    except (TrustError, OSError) as error:
        # The old copy stays. Its own expiry date says how long it may be used.
        catalog = {**previous, "error": error.code if isinstance(error, TrustError) else "internal"}
        print(f"FAILED: {error}", file=sys.stderr)
        code = 1
    installed = INSTALLED.read_text(encoding="ascii").strip() if INSTALLED.is_file() else None
    write(path, json.dumps({**catalog, "checked_at": time.time(), "central_updater": installed}, ensure_ascii=False).encode("utf-8"))
    return code


if __name__ == "__main__":
    sys.exit(main())
