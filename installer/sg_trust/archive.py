"""Packages: reproducible to write, suspicious to read."""

import hashlib
import re
import shutil
import stat
import tempfile
import zipfile
import zlib
from pathlib import Path

from . import TrustError, canonical, schema

LISTING = "package.json"
MAX_LISTING = 8 * 1024 * 1024
_PATH = re.compile(r"[A-Za-z0-9._+@ /-]{1,240}")
_DEVICES = re.compile(r"(con|prn|aux|nul|com[0-9]|lpt[0-9])(\..*)?", re.IGNORECASE)


def _refuse(text: str):
    raise TrustError("archive_unsafe", text)


def check_path(path: str) -> None:
    """ASCII only, so that no two systems can disagree about equal names."""
    if not isinstance(path, str) or not _PATH.fullmatch(path):
        _refuse(f"The path {str(path)[:80]!r} is not allowed.")
    for part in path.split("/"):
        if part in ("", ".", "..") or part[-1] in ". " or part[0] == " " or _DEVICES.fullmatch(part):
            _refuse(f"The path {path!r} is not allowed.")


def check_paths(paths: list[str]) -> None:
    """Also refuses names that would meet on a system that ignores case, or a file used as a directory."""
    spelling, files = {}, set()
    for path in paths:
        check_path(path)
        if path.lower() in files:
            _refuse(f"The path {path!r} occurs twice.")
        files.add(path.lower())
        parts = path.split("/")
        for count in range(1, len(parts)):
            parent = "/".join(parts[:count])
            if spelling.setdefault(parent.lower(), parent) != parent:
                _refuse(f"The directory {parent!r} is spelled in two ways.")
    if files & spelling.keys():
        _refuse("A file has the name of a directory.")


def write(target: Path, release_id: str, files: dict[str, bytes]) -> dict:
    """Writes a package that depends on nothing but its content. Returns the fields for the release."""
    check_paths([*files, LISTING])
    listing = canonical.dumps({"schema": 1, "release_id": release_id, "files": [
        {"path": path, "size": len(files[path]), "sha256": hashlib.sha256(files[path]).hexdigest()}
        for path in sorted(files)]})
    content = {LISTING: listing, **{path: files[path] for path in sorted(files)}}
    with zipfile.ZipFile(target, "x", zipfile.ZIP_DEFLATED, compresslevel=9) as package:
        for path, data in content.items():
            info = zipfile.ZipInfo(path, (1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3
            info.external_attr = (stat.S_IFREG | 0o644) << 16
            package.writestr(info, data)
    size, digest = measure(target)
    return {"size": size, "sha256": digest, "unpacked_size": sum(map(len, content.values())), "file_count": len(content)}


def measure(path: Path) -> tuple[int, str]:
    digest, size = hashlib.sha256(), 0
    with open(path, "rb") as source:
        while data := source.read(1024 * 1024):
            digest.update(data)
            size += len(data)
    return size, digest.hexdigest()


def read(path: Path, artifact: dict, release_id: str, target: Path | None = None) -> list[dict]:
    """Checks a package completely. Unpacks it into the new directory target if one is given.

    Returns the listing. Nothing is left behind when the package is refused.
    """
    if path.stat().st_size != artifact["size"] or measure(path) != (artifact["size"], artifact["sha256"]):
        raise TrustError("package_invalid", f"Size or SHA-256 of {path.name} is wrong.")
    if target is not None:
        target.mkdir()
    try:
        with zipfile.ZipFile(path) as package:
            return _read(package, artifact, release_id, target)
    except (zipfile.BadZipFile, zlib.error, NotImplementedError, EOFError, RuntimeError, ValueError, OverflowError) as error:
        _cleanup(target)
        _refuse(f"The archive is damaged: {error}")
    except BaseException:
        _cleanup(target)
        raise


def contents(path: Path, artifact: dict, release_id: str) -> dict[str, bytes]:
    """Like read(), but returns the files instead of writing them."""
    with tempfile.TemporaryDirectory(prefix="sg-package-") as directory:
        target = Path(directory) / "content"
        listing = read(path, artifact, release_id, target)
        return {item["path"]: target.joinpath(*item["path"].split("/")).read_bytes() for item in listing}


def _cleanup(target: Path | None) -> None:
    if target is not None:
        shutil.rmtree(target, ignore_errors=True)


def _read(package: zipfile.ZipFile, artifact: dict, release_id: str, target: Path | None) -> list[dict]:
    entries = package.infolist()
    if len(entries) != artifact["file_count"] or len(entries) > schema.MAX_FILES:
        _refuse("The number of files is not the signed one.")
    if sum(entry.file_size for entry in entries) != artifact["unpacked_size"]:
        _refuse("The unpacked size is not the signed one.")
    # orig_filename: zipfile itself cuts names at a zero byte and changes backslashes on Windows.
    check_paths([entry.orig_filename for entry in entries])
    for entry in entries:
        kind = stat.S_IFMT(entry.external_attr >> 16)
        if kind not in (0, stat.S_IFREG) or entry.external_attr & 0x410:  # 0x10 directory, 0x400 reparse point
            _refuse(f"{entry.filename!r} is not an ordinary file.")
        if entry.flag_bits & 0x1 or entry.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            _refuse(f"{entry.filename!r} is encrypted or compressed in an unknown way.")

    names = {entry.filename: entry for entry in entries}
    if LISTING not in names or names[LISTING].file_size > MAX_LISTING:
        _refuse(f"{LISTING} is missing or too large.")
    listing = canonical.loads(_content(package, names.pop(LISTING), target), MAX_LISTING)
    if not isinstance(listing, dict) or set(listing) != {"schema", "release_id", "files"} \
            or type(listing["schema"]) is not int or listing["schema"] != 1 or not isinstance(listing["files"], list):
        _refuse(f"{LISTING} has an unknown form.")
    if listing["release_id"] != release_id:
        _refuse("The package belongs to another release.")
    expected = {}
    for item in listing["files"]:
        if not isinstance(item, dict) or set(item) != {"path", "size", "sha256"} or not isinstance(item["path"], str):
            _refuse(f"{LISTING} has an unknown form.")
        expected[item["path"]] = item
    if expected.keys() != names.keys() or len(expected) != len(listing["files"]):
        _refuse(f"{LISTING} does not match the content.")
    for path, entry in names.items():
        data = _content(package, entry, target)
        if len(data) != expected[path]["size"] or hashlib.sha256(data).hexdigest() != expected[path]["sha256"]:
            _refuse(f"{path!r} differs from {LISTING}.")
    return listing["files"]


def _content(package: zipfile.ZipFile, entry: zipfile.ZipInfo, target: Path | None) -> bytes:
    """Reads no more than the announced size, whatever the compressed data would expand to."""
    with package.open(entry) as source:
        data = source.read(entry.file_size + 1)
    if len(data) != entry.file_size:
        _refuse(f"{entry.filename!r} has another size than announced.")
    if target is not None:
        place = target.joinpath(*entry.filename.split("/"))
        place.parent.mkdir(parents=True, exist_ok=True)
        with open(place, "xb") as output:
            output.write(data)
    return data
