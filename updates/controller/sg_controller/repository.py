"""The TUF repository as it is published, kept by the Controller. The timestamp decides what counts."""

import os
import shutil
from datetime import datetime, timedelta
from pathlib import Path

from sg_trust import TrustError, canonical, roles

# Signed again when less than this is left.
REFRESH = {"snapshot": timedelta(days=7), "beta": timedelta(days=16),
           "timestamp": timedelta(days=roles.LIFETIME["timestamp"], hours=-6)}


def write(path: Path, data: bytes) -> None:
    """Complete or not at all, also when the power fails."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".new")
    with open(temporary, "wb") as output:
        output.write(data)
        output.flush()
        os.fsync(output.fileno())
    os.replace(temporary, path)


def stored(path: str, target) -> str:
    """The name of a target with its hash in front, as TUF clients ask for it."""
    folder, _, name = path.rpartition("/")
    return f"{folder}/{target.hashes['sha256']}.{name}"


class Repository:
    def __init__(self, directory: Path, signer):
        self.metadata, self.targets, self.signer = directory / "metadata", directory / "targets", signer

    def timestamp(self):
        path = self.metadata / "timestamp.json"
        return roles.parse(path.read_bytes(), roles.Timestamp) if path.exists() else None

    def snapshot(self):
        timestamp = self.timestamp()
        if timestamp is None:
            return None
        return roles.parse((self.metadata / f"{timestamp.signed.snapshot_meta.version}.snapshot.json").read_bytes(), roles.Snapshot)

    def current(self) -> dict:
        """targets and the streams that are published now."""
        snapshot = self.snapshot()
        return {name[:-5]: roles.parse((self.metadata / f"{meta.version}.{name}").read_bytes(), roles.Targets)
                for name, meta in snapshot.signed.meta.items()} if snapshot else {}

    def target(self, role, path: str) -> Path:
        return self.targets / stored(path, role.signed.targets[path])

    def trust(self) -> roles.Trust | None:
        targets = self.current().get("targets")
        if targets is None:
            return None
        return roles.Trust(roles.parse(roles.newest(self.metadata, "root").read_bytes(), roles.Root), targets,
                           {path: self.target(targets, path).read_bytes() for path in targets.signed.targets})

    def manifest(self, stream: str) -> dict | None:
        role = self.current().get(stream)
        return role and canonical.loads(self.target(role, roles.manifest_path(stream)).read_bytes())

    def commit(self, trust: roles.Trust, streams: dict, packages: dict[str, Path], now: datetime) -> None:
        """Makes a new state current. streams: name -> (role, manifest bytes). packages: target path -> file.

        The whole state is checked first. What is written before the timestamp is
        invisible and may be overwritten by the next attempt: it was never sent.
        """
        trust.check()
        before = {name: role for name, role in self.current().items() if name in roles.STREAMS}
        for name, (role, data) in streams.items():
            trust.check_stream(name, role, data)
            if name in before and role.signed.version <= before[name].signed.version:
                raise TrustError("metadata_rollback", f"{name} {role.signed.version} is not newer than {before[name].signed.version}.")
        for name, role in before.items():
            if name not in streams:  # still valid under these keys?
                trust.check_stream(name, role, self.target(role, roles.manifest_path(name)).read_bytes())

        for role, data in streams.values():
            for path, target in role.signed.targets.items():
                place = self.targets / stored(path, target)
                if not path.startswith("packages/"):
                    write(place, data)
                elif not place.exists():
                    self._copy_package(packages.get(path), target, place)
        for path, data in trust.files.items():
            write(self.target(trust.targets, path), data)

        state = {"targets": trust.targets} | before | {name: role for name, (role, _) in streams.items()}
        for name, role in state.items():
            write(self.metadata / f"{role.signed.version}.{name}.json", role.to_bytes())
        self._sign_snapshot(state, now)

    @staticmethod
    def _copy_package(source: Path | None, target, place: Path) -> None:
        if source is None or not source.is_file():
            raise TrustError("package_invalid", f"{target.path} is missing.")
        place.parent.mkdir(parents=True, exist_ok=True)
        temporary = place.with_name(place.name + ".new")
        shutil.copyfile(source, temporary)
        with open(temporary, "rb+") as copied:
            roles.check_file(target, copied)
            os.fsync(copied.fileno())
        os.replace(temporary, place)

    def _sign_snapshot(self, state: dict, now: datetime) -> None:
        old = self.snapshot()
        snapshot = roles.make_snapshot(old.signed.version + 1 if old else 1, state, now)
        snapshot.sign(self.signer)
        write(self.metadata / f"{snapshot.signed.version}.snapshot.json", snapshot.to_bytes())
        self._sign_timestamp(snapshot, now)

    def _sign_timestamp(self, snapshot, now: datetime) -> None:
        old = self.timestamp()
        timestamp = roles.make_timestamp(old.signed.version + 1 if old else 1, snapshot, now)
        timestamp.sign(self.signer)
        write(self.metadata / "timestamp.json", timestamp.to_bytes())

    def refresh(self, now: datetime) -> None:
        """Signs snapshot and timestamp again before they expire."""
        timestamp, snapshot = self.timestamp(), self.snapshot()
        if timestamp is None:
            return
        if snapshot.signed.expires - now < REFRESH["snapshot"]:
            self._sign_snapshot(self.current(), now)
        elif timestamp.signed.expires - now < REFRESH["timestamp"]:
            self._sign_timestamp(snapshot, now)

    def published_files(self) -> dict[str, Path]:
        """Everything a client may ask for, by its path on the server."""
        timestamp = self.timestamp()
        if timestamp is None:
            return {}
        names = [path.name for path in self.metadata.glob("*.root.json")]
        names += [f"{timestamp.signed.snapshot_meta.version}.snapshot.json", "timestamp.json"]
        files = {}
        for name, role in self.current().items():
            names.append(f"{role.signed.version}.{name}.json")
            files |= {f"tuf/targets/{stored(path, target)}": self.targets / stored(path, target)
                      for path, target in role.signed.targets.items()}
        return files | {f"tuf/metadata/{name}": self.metadata / name for name in names}

    def warnings(self, now: datetime) -> list[str]:
        trust = self.trust()
        if trust is None:
            return ["No trust data yet: import it with the command trust."]
        offline = {"root": (trust.root, 60), "targets": (trust.targets, 60)} | {
            name: (role, 30) for name, role in self.current().items() if name.endswith("-stable")}
        return [f"{name} expires on {role.signed.expires:%Y-%m-%d}: it has to be signed offline again."
                for name, (role, days) in offline.items() if role.signed.expires - now < timedelta(days=days)]
