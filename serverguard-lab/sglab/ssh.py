"""SSH access to mini-servers with a lab-only key (data/ssh, mode 0700/0600)."""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

from .config import DATA_DIR
from .incus_api import Incus
from .software import run

SSH_DIR = DATA_DIR / "ssh"
KEY = SSH_DIR / "id_ed25519"
KNOWN = SSH_DIR / "known_hosts"

SSHD_DROPIN = b"""# managed by ServerGuard Agent Lab
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
X11Forwarding no
"""


def ensure_key() -> Path:
    SSH_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(SSH_DIR, 0o700)
    if not KEY.exists():
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "sglab", "-f", str(KEY)],
                       check=True)
    os.chmod(KEY, 0o600)
    return KEY


def setup(a: Incus, name: str) -> None:
    key = ensure_key()
    pub = key.with_suffix(".pub").read_bytes()
    run(a, name, ["install", "-d", "-m", "700", "/root/.ssh"])
    a.push_file(name, "/root/.ssh/authorized_keys", pub, mode=0o600)
    a.push_file(name, "/etc/ssh/sshd_config.d/10-sglab.conf", SSHD_DROPIN, mode=0o644)
    run(a, name, ["systemctl", "enable", "--now", "ssh"])
    run(a, name, ["systemctl", "restart", "ssh"])


def command(ip: str) -> list[str]:
    """argv for an interactive session (shown to the user / used by tests)."""
    return ["ssh", "-i", str(KEY), "-o", f"UserKnownHostsFile={KNOWN}",
            "-o", "StrictHostKeyChecking=accept-new", "-o", "IdentitiesOnly=yes",
            "-o", "ConnectTimeout=5", f"root@{ip}"]


def test(ip: str) -> str:
    r = subprocess.run([*command(ip), "-o", "BatchMode=yes", "uname -sr; cat /etc/os-release | grep PRETTY"],
                       capture_output=True, text=True, timeout=20)
    if r.returncode != 0:
        raise RuntimeError(f"ssh failed: {r.stderr.strip()}")
    return r.stdout.strip()


def forget(ip: str | None) -> None:
    if ip and KNOWN.exists():
        subprocess.run(["ssh-keygen", "-q", "-R", ip, "-f", str(KNOWN)], capture_output=True)
