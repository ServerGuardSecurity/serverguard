"""Software inside a mini-server: whitelisted package sets and version checks."""
from __future__ import annotations

import re

from .incus_api import Incus

# Only these package groups can be installed through the lab.
PACKAGES = {
    "python": ["python3", "python3-pip", "python3-venv"],
    "ssh": ["openssh-server"],
    "ufw": ["ufw"],
    "git": ["git"],
    "agent-deps": ["python3", "systemd", "iproute2", "ca-certificates"],
    "net-tools": ["iproute2", "netcat-openbsd"],
}

VERSION_CHECKS = {
    "python3": ["python3", "--version"],
    "pip": ["python3", "-m", "pip", "--version"],
    "venv": ["python3", "-c", "import venv,sys;print('venv', sys.version.split()[0])"],
    "openssh-server": ["dpkg-query", "-W", "-f=${Version}", "openssh-server"],
    "ufw": ["ufw", "--version"],
    "git": ["git", "--version"],
}


class CommandError(RuntimeError):
    pass


def run(a: Incus, name: str, argv: list[str], timeout: float = 600, check: bool = True) -> str:
    rc, out, err = a.exec(name, argv, timeout=timeout)
    if check and rc != 0:
        raise CommandError(f"{argv[0]} exited {rc}: {(err or out).strip()[-800:]}")
    return out


def install(a: Incus, name: str, groups: list[str]) -> list[str]:
    pkgs: list[str] = []
    for g in groups:
        if g not in PACKAGES:
            raise ValueError(f"unknown package group {g!r}; allowed: {sorted(PACKAGES)}")
        pkgs += [p for p in PACKAGES[g] if p not in pkgs]
    run(a, name, ["apt-get", "update", "-q"], timeout=300)
    run(a, name, ["apt-get", "install", "-y", "-q", "--no-install-recommends", *pkgs], timeout=900)
    # Do not keep downloaded .deb files and package lists: they only cost disk.
    run(a, name, ["apt-get", "clean"])
    run(a, name, ["sh", "-c", "rm -rf /var/lib/apt/lists/*"])
    return pkgs


def versions(a: Incus, name: str) -> dict[str, str | None]:
    out: dict[str, str | None] = {}
    for key, argv in VERSION_CHECKS.items():
        rc, o, e = a.exec(name, argv, timeout=30)
        text = (o or e).strip().splitlines()
        out[key] = text[0] if rc == 0 and text else None
    return out


# -- arbitrary commands inside a container -------------------------------
# Commands typed by the user run ONLY inside the chosen container (never on
# the host) and are split into argv without a shell. A small deny-list blocks
# commands that would just destroy the container itself.
DENY = [re.compile(p) for p in (
    r"^rm\s+(-\S*\s+)*-\S*r\S*\s+(-\S*\s+)*/+(\*)?(\s|$)",   # rm -rf /
    r"^mkfs(\.|\s|$)", r"^dd\s.*\bof=/dev/", r"^(shutdown|reboot|halt|poweroff)(\s|$)",
)]


def user_command(a: Incus, name: str, argv: list[str], timeout: float = 120) -> tuple[int, str, str]:
    if not argv or len(argv) > 64 or any(not isinstance(x, str) or len(x) > 4096 or "\x00" in x for x in argv):
        raise ValueError("bad command")
    line = " ".join(argv)
    if any(rx.search(line) for rx in DENY):
        raise ValueError(f"command refused by safety rule: {argv[0]}")
    return a.exec(name, argv, timeout=timeout)
