"""Brings the repository to the update server. Sends what is missing there, the timestamp last."""

import hashlib
import io
import json
import subprocess
import tarfile
import tempfile
from pathlib import Path

import sg_receive


class PublishError(Exception):
    """The server was not reached or refused. The next attempt continues."""


class DirectoryTarget:
    """The update server is this computer, or it is a test."""

    def __init__(self, path: str):
        self.path = Path(path)

    def list(self) -> dict:
        return sg_receive.listing(self.path)

    def put(self, archive) -> None:
        try:
            sg_receive.receive(self.path, archive)
        except (sg_receive.Refused, OSError, tarfile.TarError) as error:
            raise PublishError(str(error)) from None


class SshTarget:
    """The key may run sg_receive.py on the server and nothing else."""

    def __init__(self, host: str, key: str, known_hosts: str):
        self.command = ["ssh", "-T", "-i", key, "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=20",
                        "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={known_hosts}", "--", host]

    def _run(self, request: str, data=subprocess.DEVNULL) -> bytes:
        try:
            result = subprocess.run([*self.command, request], stdin=data, capture_output=True, timeout=3600)
        except (OSError, subprocess.TimeoutExpired) as error:
            raise PublishError(f"ssh: {error}") from None
        if result.returncode:
            raise PublishError(result.stderr.decode("utf-8", "replace").strip()[-500:] or "ssh failed.")
        return result.stdout

    def list(self) -> dict:
        try:
            return json.loads(self._run("list"))
        except ValueError:
            raise PublishError("The update server sent no valid answer.") from None

    def put(self, archive) -> None:
        self._run("put", archive)


def create(settings: dict):
    kinds = {"directory": DirectoryTarget, "ssh": SshTarget}
    return kinds[settings["type"]](**{name: value for name, value in settings.items() if name != "type"})


def synchronize(files: dict[str, Path], audit: list[str], target) -> int:
    """Safe to repeat. Returns the number of files sent."""
    timestamp = sg_receive.TIMESTAMP
    present = target.list()
    if hashlib.sha256(files[timestamp].read_bytes()).hexdigest() == present["timestamp"]:
        return 0
    missing = []
    for name in sorted(files.keys() - {timestamp}):
        if name not in present["files"]:
            missing.append(name)
        elif present["files"][name] != files[name].stat().st_size:
            raise PublishError(f"{name} on the server is another file than here.")
    with tempfile.TemporaryFile() as buffer:
        with tarfile.open(fileobj=buffer, mode="w") as archive:
            for name in missing:
                _add(archive, name, files[name].read_bytes())
            _add(archive, sg_receive.AUDIT, "".join(line + "\n" for line in audit).encode("utf-8"))
            _add(archive, timestamp, files[timestamp].read_bytes())
        buffer.seek(0)
        target.put(buffer)
    return len(missing) + 1


def _add(archive: tarfile.TarFile, name: str, data: bytes) -> None:
    info = tarfile.TarInfo(name)
    info.size = len(data)
    archive.addfile(info, io.BytesIO(data))
