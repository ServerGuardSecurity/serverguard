"""The work of the Controller: from a release at a source to a published one."""

import contextlib
import json
import logging
import re
import shutil
import sqlite3
import tomllib
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.serialization import load_pem_private_key

from sg_trust import TrustError, bundle, canonical, release as releases, roles, schema, versions

from . import providers, publisher
from .repository import REFRESH, Repository
from .store import Store, stamp

log = logging.getLogger("sg-controller")
KEEP_RELEASES = 10  # per component in a manifest
MAX_ASSETS = 22  # 20 packages, release.json and its signature


def load_config(path: Path) -> dict:
    config = tomllib.loads(path.read_text(encoding="utf-8"))
    if config.get("channels", {}).get("stable", {}).get("auto_publish"):
        raise ValueError("Stable releases are never published automatically. Remove channels.stable.auto_publish.")
    return config


def load_online_key(settings: dict):
    return load_pem_private_key(Path(settings["key_file"]).read_bytes(), Path(settings["passphrase_file"]).read_bytes().strip())


def processing_order(tag: str) -> tuple:
    """Old versions first, modules after the core they need. GitHub lists the newest first."""
    name, _, version = tag.rpartition("-v")
    try:
        return name.startswith("agent-module-"), versions.parse(version)
    except TrustError:
        return True, ()


class Controller:
    def __init__(self, config: dict, online_key):
        self.state = Path(config["controller"]["state_dir"])
        self.state.mkdir(parents=True, exist_ok=True)
        self.sources = [providers.create(item) for item in config.get("sources", []) if item.get("enabled", True)]
        self.target = publisher.create(config["publish"])
        self.store = Store(self.state / "controller.db")
        self.repository = Repository(self.state / "repository", roles.signer(online_key))

    @contextlib.contextmanager
    def alone(self):
        """One Controller at a time. The lock disappears with the process."""
        lock = sqlite3.connect(self.state / "lock.db", timeout=0, isolation_level=None)
        try:
            try:
                lock.execute("BEGIN EXCLUSIVE")
            except sqlite3.OperationalError:
                raise TrustError("busy", "Another Controller is at work.") from None
            yield
        finally:
            lock.close()

    def directory(self, release_id: str) -> Path:
        return self.state / "releases" / release_id

    # -----------------------------------------------------------------------
    # From the source to a checked release
    # -----------------------------------------------------------------------

    def collect(self) -> None:
        trust = self.repository.trust()
        if trust is None:
            return
        for source in self.sources:
            try:
                for item in sorted(source.list_releases(), key=lambda item: processing_order(item.tag)):
                    row = self.store.discover(item.provider, item.source_id, item.tag)
                    if row["state"] == "DISCOVERED":
                        try:
                            self._fetch(source, item, row, trust)
                        except providers.SourceError as error:  # one broken download must not hold up the others
                            log.error("%s from %s: %s", item.tag, source.name, error)
            except (providers.SourceError, OSError) as error:
                log.error("Source %s: %s", source.name, error)  # tried again in the next round

    def _fetch(self, source, item, row, trust: roles.Trust) -> None:
        incoming = self.state / "incoming"
        shutil.rmtree(incoming, ignore_errors=True)
        incoming.mkdir()
        try:
            self._check_assets(item)
            for asset in item.assets:
                with open(incoming / asset.name, "xb") as output:
                    source.download(asset, output)
            release, _ = bundle.verify(incoming, trust.release_keys)
            wanted = schema.tag_name(release["product"], release["component"], release["version"])
            if item.tag != wanted:
                raise TrustError("package_invalid", f"The release belongs to tag {wanted}, not {item.tag[:80]}.")
            known = self.store.accepted(release["release_id"])
            if known:
                if json.loads(known["entry"])["release"] != release:
                    raise TrustError("package_invalid", f"{release['release_id']} is already known with another content.")
                self.store.refuse(row, "DUPLICATE", f"The same release came from {known['provider']}.")
                return
            self._check_order(release)
            final = self.directory(release["release_id"])
            shutil.rmtree(final, ignore_errors=True)  # left by an interrupted attempt
            final.parent.mkdir(exist_ok=True)
            entry = {"release": release, "signature": bundle.read_signature(incoming), "published_at": stamp()}
            incoming.rename(final)
            self.store.accept(row, "VERIFIED" if release["channel"] == "beta" else "AWAITING_SIGNATURE", entry)
            log.info("Checked: %s", release["release_id"])
        except TrustError as error:
            log.error("Rejected %s from %s: %s", item.tag, item.provider, error)
            self.store.refuse(row, "REJECTED", str(error))
        finally:
            shutil.rmtree(incoming, ignore_errors=True)

    @staticmethod
    def _check_assets(item) -> None:
        names = [asset.name for asset in item.assets]
        if not 3 <= len(names) <= MAX_ASSETS or len(set(names)) != len(names) or not {bundle.RELEASE, bundle.SIGNATURE} <= set(names):
            raise TrustError("package_invalid", "A release consists of release.json, release.sig.json and its packages.")
        for asset in item.assets:
            package = schema.FILE_NAME.fullmatch(asset.name)
            if not package and asset.name not in (bundle.RELEASE, bundle.SIGNATURE):
                raise TrustError("package_invalid", f"Unexpected file {asset.name[:80]!r}.")
            if not 0 < asset.size <= (schema.MAX_PACKAGE if package else canonical.MAX_DOCUMENT):
                raise TrustError("package_invalid", f"{asset.name} has an impossible size.")

    def _entries(self, product: str, channel: str, *states: str) -> list[dict]:
        return [json.loads(row["entry"]) for row in self.store.rows(*states)
                if (row["product"], row["channel"]) == (product, channel)]

    def _check_order(self, release: dict) -> None:
        """Newer than everything known, with a way from the previous schema, and all dependencies exist."""
        states = ("VERIFIED", "AWAITING_SIGNATURE", "PUBLISHED", "REVOKED")
        known = [entry["release"] for channel in schema.CHANNELS for entry in self._entries(release["product"], channel, *states)]
        same = [item for item in known if (item["component"], item["channel"]) == (release["component"], release["channel"])]
        for item in same:
            releases.check_upgrade(release["version"], item["version"])
        if "migration" in release and release["channel"] == "stable" and same:
            latest = max(same, key=lambda item: versions.parse(item["version"]))["migration"]["schema_to"]
            if latest not in release["migration"]["schema_from"]:
                raise TrustError("incompatible", f"There is no way from schema {latest} to this release.")
        present = {}
        for item in known:
            # A stable release must not depend on something that only exists as a beta.
            if item["channel"] == "stable" or release["channel"] == "beta":
                present.setdefault(item["component"], []).append(item["version"])
                for name, version in item.get("provides", {}).get("modules", {}).items():
                    present.setdefault("module:" + name, []).append(version)
        for item in release["dependencies"]:
            if not any(versions.in_range(version, item["range"]) for version in present.get(item["component"], [])):
                raise TrustError("dependency_missing", f"No known release of {item['component']} is in {item['range']}.")

    # -----------------------------------------------------------------------
    # Manifests
    # -----------------------------------------------------------------------

    def _open_revocations(self, stream: str) -> list[dict]:
        """Requested, but not yet in the published manifest."""
        manifest = self.repository.manifest(stream)
        published = {item["release_id"] for item in manifest["revoked"]} if manifest else set()
        belongs = {row["release_id"] for row in self.store.rows() if (row["product"], row["channel"]) == roles.STREAMS[stream]}
        return [item for item in self.store.revocations() if item["release_id"] in belongs - published]

    def make_manifest(self, stream: str, trust: roles.Trust, version: int | None = None) -> dict:
        product, channel = roles.STREAMS[stream]
        current = self.repository.manifest(stream) or {"manifest_version": 0, "revoked": []}
        revoked = current["revoked"] + self._open_revocations(stream)
        gone = {item["release_id"] for item in revoked}
        by_component = {}
        for entry in self._entries(product, channel, "VERIFIED", "AWAITING_SIGNATURE", "PUBLISHED"):
            release = entry["release"]
            if release["release_id"] in gone:
                continue
            try:
                releases.verify(release, entry["signature"], trust.release_keys)
            except TrustError:
                log.warning("%s is signed by a key that is no longer valid and is left out.", release["release_id"])
                continue
            by_component.setdefault(release["component"], []).append(entry)
        chosen = []
        for entries in by_component.values():
            chosen += sorted(entries, key=lambda entry: versions.parse(entry["release"]["version"]))[-KEEP_RELEASES:]
        following = current["manifest_version"] + 1
        if version is not None and version < following:
            raise TrustError("metadata_rollback", f"The version must be at least {following}.")
        return {"schema": schema.SCHEMA, "product": product, "channel": channel, "manifest_version": version or following,
                "releases": sorted(chosen, key=lambda entry: entry["release"]["release_id"]), "revoked": revoked}

    def _packages(self, manifest: dict) -> dict[str, Path]:
        return {artifact["url"]: self.directory(entry["release"]["release_id"]) / artifact["url"].rpartition("/")[2]
                for entry in manifest["releases"] for artifact in entry["release"]["artifacts"]}

    def _sign_betas(self, names: list[str], trust: roles.Trust, now: datetime) -> tuple[dict, dict]:
        streams, packages = {}, {}
        for stream in names:
            manifest = self.make_manifest(stream, trust)
            data = canonical.dumps(manifest)
            role = roles.make_stream(manifest, data, now)
            role.sign(self.repository.signer)
            streams[stream] = (role, data)
            packages |= self._packages(manifest)
        return streams, packages

    def publish_beta(self, now: datetime) -> None:
        trust, current = self.repository.trust(), self.repository.current()
        if trust is None:
            return
        waiting = {row["product"] for row in self.store.rows("VERIFIED")}
        names = [stream for stream, (product, channel) in roles.STREAMS.items() if channel == "beta" and (
            stream not in current or product in waiting or self._open_revocations(stream)
            or current[stream].signed.expires - now < REFRESH["beta"])]
        if names:
            self.repository.commit(trust, *self._sign_betas(names, trust, now), now)
            log.info("Signed: %s", ", ".join(names))
            self.reconcile()

    def reconcile(self) -> None:
        """The repository is right and the database follows, also after a crash between the two."""
        for stream in roles.STREAMS:
            manifest = self.repository.manifest(stream) or {"releases": [], "revoked": []}
            for entry in manifest["releases"]:
                row = self.store.accepted(entry["release"]["release_id"])
                if row and row["state"] in ("VERIFIED", "AWAITING_SIGNATURE"):
                    self.store.set_state(row, "PUBLISHED")
            for item in manifest["revoked"]:
                row = self.store.accepted(item["release_id"])
                if row and row["state"] != "REVOKED":
                    self.store.set_state(row, "REVOKED")

    # -----------------------------------------------------------------------
    # Commands
    # -----------------------------------------------------------------------

    def cycle(self, now: datetime | None = None) -> None:
        now = now or datetime.now(timezone.utc)
        self.reconcile()
        self.collect()
        self.publish_beta(now)
        self.repository.refresh(now)
        for text in self.repository.warnings(now):
            log.warning("%s", text)
        self.synchronize()

    def synchronize(self) -> None:
        files = self.repository.published_files()
        if files:
            count = publisher.synchronize(files, self.store.audit_lines(), self.target)
            if count:
                log.info("Sent %d files to the update server.", count)

    def import_trust(self, directory: Path, signed: list[Path], now: datetime | None = None) -> None:
        """Takes over root and targets metadata signed offline, together with stable streams approved for them."""
        now = now or datetime.now(timezone.utc)
        new, old = roles.load_trust(directory), self.repository.trust()
        if old:
            for name, before, after in (("root", old.root, new.root), ("targets", old.targets, new.targets)):
                step = after.signed.version - before.signed.version
                if step < 0 or (name == "root" and step > 1):
                    raise TrustError("metadata_rollback", f"{name} {after.signed.version} does not follow {before.signed.version}.")
                if step == 0 and after.to_bytes() != before.to_bytes():
                    raise TrustError("metadata_invalid", f"There is another {name} with version {after.signed.version}.")
            roles.verify(old.root, "root", new.root)
        elif new.root.signed.version != 1:
            raise TrustError("metadata_invalid", "The first root must have version 1.")
        if self.repository.signer.public_key.keyid not in new.root.signed.roles["timestamp"].keyids:
            raise TrustError("metadata_invalid", "The trust data names another online key.")
        streams, packages = self._read_signed(signed)
        beta_streams, beta_packages = self._sign_betas([name for name in roles.STREAMS if name.endswith("-beta")], new, now)

        self.repository.metadata.mkdir(parents=True, exist_ok=True)
        place = self.repository.metadata / f"{new.root.signed.version}.root.json"
        existed = place.exists()
        place.write_bytes(new.root.to_bytes())
        try:
            self.repository.commit(new, streams | beta_streams, packages | beta_packages, now)
        except BaseException:
            if not existed:
                place.unlink()
            raise
        self.store.event("trust_imported", root=new.root.signed.version, targets=new.targets.signed.version)
        self.reconcile()

    def _read_signed(self, directories: list[Path]) -> tuple[dict, dict]:
        streams, packages = {}, {}
        for directory in directories:
            for path in sorted(directory.glob("*.manifest.json")):
                stream = path.name.removesuffix(".manifest.json")
                if stream not in roles.STREAMS or not stream.endswith("-stable"):
                    raise TrustError("metadata_invalid", f"{path.name} is not the manifest of a stable stream.")
                data = path.read_bytes()
                streams[stream] = (roles.parse((directory / f"{stream}.json").read_bytes(), roles.Targets), data)
                manifest = canonical.loads(data)
                schema.check_manifest(manifest, *roles.STREAMS[stream])
                packages |= self._packages(manifest)
        if directories and not streams:
            raise TrustError("metadata_invalid", "No approved stream was found.")
        return streams, packages

    def import_signed(self, directory: Path, now: datetime | None = None) -> list[str]:
        streams, packages = self._read_signed([directory])
        self.repository.commit(self._need_trust(), streams, packages, now or datetime.now(timezone.utc))
        self.store.event("stable_imported", streams=sorted(streams))
        self.reconcile()
        return sorted(streams)

    def _need_trust(self) -> roles.Trust:
        trust = self.repository.trust()
        if trust is None:
            raise TrustError("metadata_invalid", "No trust data yet: import it with the command trust.")
        return trust

    def draft(self, stream: str, out: Path, version: int | None = None, trust_directory: Path | None = None) -> dict:
        """Writes what the signing computer needs to approve a stable stream."""
        if stream not in roles.STREAMS or not stream.endswith("-stable"):
            raise TrustError("manifest_invalid", "Only stable streams are signed offline.")
        trust = roles.load_trust(trust_directory) if trust_directory else self._need_trust()
        manifest = self.make_manifest(stream, trust, version)
        out.mkdir(parents=True)
        (out / "manifest.json").write_bytes(canonical.dumps(manifest))
        current = self.repository.manifest(stream) or {"releases": []}
        published = {entry["release"]["release_id"] for entry in current["releases"]}
        for entry in manifest["releases"]:
            release_id = entry["release"]["release_id"]
            if release_id not in published:
                shutil.copytree(self.directory(release_id), out / "releases" / release_id)
        return manifest

    def revoke(self, release_id: str, reason: str) -> str:
        row = self.store.accepted(release_id)
        if row is None or any(item["release_id"] == release_id for item in self.store.revocations()):
            raise TrustError("manifest_invalid", f"{release_id} is unknown or already revoked.")
        if not 0 < len(reason.strip()) <= 1000 or re.search(r"[\x00-\x1f\x7f-\x9f]", reason):
            raise TrustError("manifest_invalid", "Give a reason in one line.")
        self.store.revoke(release_id, reason.strip())
        return row["channel"]

    def status(self, now: datetime | None = None) -> dict:
        metadata = self.repository.current()
        if metadata:
            metadata = {"timestamp": self.repository.timestamp(), "snapshot": self.repository.snapshot()} | metadata
        return {
            "metadata": {name: {"version": role.signed.version, "expires": stamp(role.signed.expires)} for name, role in metadata.items()},
            "releases": [{name: row[name] for name in ("tag", "provider", "state", "reason")} for row in self.store.rows()],
            "warnings": self.repository.warnings(now or datetime.now(timezone.utc)),
        }
