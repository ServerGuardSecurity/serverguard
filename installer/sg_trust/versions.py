"""Versions X.Y.Z and X.Y.Z-beta.N, and ranges such as >=1.0.0,<2.0.0."""

import re

from . import TrustError

_NUMBER = r"(0|[1-9][0-9]{0,8})"
_VERSION = re.compile(rf"{_NUMBER}\.{_NUMBER}\.{_NUMBER}(?:-beta\.([1-9][0-9]{{0,8}}))?")
_SYSTEM = re.compile(rf"{_NUMBER}(?:\.{_NUMBER}){{0,3}}")


def parse(text) -> tuple[int, int, int, int, int]:
    """A tuple that sorts like the version. A beta comes before the stable version of the same number."""
    match = _VERSION.fullmatch(text) if isinstance(text, str) else None
    if not match:
        raise TrustError("manifest_invalid", f"{str(text)[:40]!r} is not a version.")
    major, minor, patch, beta = match.groups()
    return int(major), int(minor), int(patch), 0 if beta else 1, int(beta or 0)


def is_beta(text: str) -> bool:
    return parse(text)[3] == 0


def core(text: str) -> str:
    """The version without the beta suffix."""
    return ".".join(map(str, parse(text)[:3]))


def parse_system(text) -> tuple[int, ...]:
    """Versions of foreign software: 3.10, 3.0, 10.0.19045."""
    if not isinstance(text, str) or not _SYSTEM.fullmatch(text):
        raise TrustError("manifest_invalid", f"{str(text)[:40]!r} is not a version.")
    numbers = [int(part) for part in text.split(".")]
    return tuple(numbers + [0] * (4 - len(numbers)))


def parse_range(text) -> tuple[tuple, tuple]:
    parts = text.split(",") if isinstance(text, str) else []
    if len(parts) != 2 or not parts[0].startswith(">=") or not parts[1].startswith("<"):
        raise TrustError("manifest_invalid", f"{str(text)[:40]!r} is not a version range.")
    low, high = parse(parts[0][2:]), parse(parts[1][1:])
    if low >= high:
        raise TrustError("manifest_invalid", f"The version range {text} is empty.")
    return low, high


def in_range(version: str, text: str) -> bool:
    low, high = parse_range(text)
    return low <= parse(version) < high
