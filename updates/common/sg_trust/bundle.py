"""A release as the build leaves it: one directory with release.json, its signature and the packages."""

from pathlib import Path

from . import TrustError, archive, canonical, release as releases, schema

RELEASE = "release.json"
SIGNATURE = "release.sig.json"
SOURCE_SUFFIXES = {".c", ".cc", ".cpp", ".h", ".hpp", ".ui", ".qrc", ".pdb", ".obj", ".o", ".ilk"}


def package_names(release: dict) -> set[str]:
    return {artifact["url"].rpartition("/")[2] for artifact in release["artifacts"]}


def check(directory: Path) -> tuple[dict, dict[tuple, dict[str, str]]]:
    """Checks everything except the signature. Returns the release and the hashes of all files by platform."""
    release = canonical.loads((directory / RELEASE).read_bytes())
    schema.check_release(release)
    extra = {path.name for path in directory.iterdir()} - package_names(release) - {RELEASE, SIGNATURE}
    if extra:
        raise TrustError("package_invalid", f"Unexpected files: {', '.join(sorted(extra))}.")
    missing = [name for name in package_names(release) if not (directory / name).is_file()]
    if missing:
        raise TrustError("package_invalid", f"Missing files: {', '.join(sorted(missing))}.")
    content = {}
    for artifact in release["artifacts"]:
        listing = archive.read(directory / artifact["url"].rpartition("/")[2], artifact, release["release_id"])
        platform = (artifact["os"], artifact["arch"], *artifact.get("os_versions", []))
        content[platform] = {item["path"]: item["sha256"] for item in listing}
        sources = [item["path"] for item in listing if Path(item["path"]).suffix.lower() in SOURCE_SUFFIXES]
        if release["product"] == "desktop" and sources:
            raise TrustError("package_invalid", f"Sources in a desktop package: {', '.join(sources[:5])}.")
    return release, content


def read_signature(directory: Path) -> dict:
    if not (directory / SIGNATURE).is_file():
        raise TrustError("release_signature_invalid", "The release is not signed.")
    return canonical.loads((directory / SIGNATURE).read_bytes())


def verify(directory: Path, keys: dict) -> tuple[dict, dict]:
    release, content = check(directory)
    releases.verify(release, read_signature(directory), keys)
    return release, content
