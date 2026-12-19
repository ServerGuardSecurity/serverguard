"""Downloads the Python packages of Central and writes installer/fastapi/requirements.lock.

    updates/.venv/Scripts/python updates/build/make_lock.py --wheels D:/wheels

Run it when PYTHON_PACKAGES in setup_https.py changes, look at the difference of
the lock file and commit it. Without --update the packages of the present lock
file are downloaded and compared with its hashes.

A release carries these files with it: the update of Central needs no internet
and gets exactly what was tested.
"""

import argparse
import hashlib
import re
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "installer"), str(Path(__file__).resolve().parent)]

import layouts  # noqa: E402
from sg_trust import TrustError  # noqa: E402

LOCK = ROOT / "installer/fastapi/requirements.lock"


def download(requirements: list[str], python: str, target: Path) -> None:
    """Only finished packages for this Python on x86_64, nothing is compiled or executed."""
    target.mkdir(parents=True, exist_ok=True)
    tag = "cp" + python.replace(".", "")
    platforms = [f"manylinux_2_{minor}_x86_64" for minor in range(39, 16, -1)] + ["manylinux2014_x86_64"]
    command = [sys.executable, "-m", "pip", "download", "--quiet", "--disable-pip-version-check", "--only-binary=:all:", "--dest", target,
               "--python-version", python, "--implementation", "cp", "--abi", tag, "--abi", "abi3", "--abi", "none",
               *[part for name in platforms for part in ("--platform", name)], *requirements]
    subprocess.run([str(part) for part in command], check=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--wheels", type=Path, required=True, help="gets one subdirectory per Ubuntu version")
    parser.add_argument("--update", action="store_true", help="choose versions anew and write the lock file")
    options = parser.parse_args()
    wanted = layouts.constant(ROOT / "installer/fastapi/setup_https.py", "PYTHON_PACKAGES")
    platforms = tomllib.loads((ROOT / "versions.toml").read_text(encoding="utf-8"))["central"]["api"]["platforms"]
    if not options.update:
        wanted = re.findall(r"^([A-Za-z0-9._-]+==[^\s\\]+)", LOCK.read_text(encoding="utf-8"), re.MULTILINE)
    found: dict[tuple[str, str], set[str]] = {}
    for platform in platforms:
        folder = options.wheels / platform["os_versions"][0]
        if folder.exists() and any(folder.iterdir()):
            sys.exit(f"{folder} is not empty.")
        download(wanted, platform["python"], folder)
        for path in sorted(folder.iterdir()):
            name, version = path.name.split("-")[:2]
            found.setdefault((re.sub(r"[-_.]+", "-", name).lower(), version), set()).add(hashlib.sha256(path.read_bytes()).hexdigest())
    if options.update:
        names = [name for name, _ in found]
        if len(set(names)) != len(names):
            sys.exit("Different versions for different systems: " + ", ".join(sorted({name for name in names if names.count(name) > 1})))
        text = "# Written by updates/build/make_lock.py. The packages of Central with everything they need.\n"
        for (name, version), hashes in sorted(found.items()):
            text += f"{name}=={version} \\\n" + " \\\n".join(f"    --hash=sha256:{item}" for item in sorted(hashes)) + "\n"
        LOCK.write_text(text, encoding="utf-8", newline="\n")
    try:
        for platform in platforms:
            layouts.check_wheels(LOCK.read_text(encoding="utf-8"), layouts.collect(options.wheels / platform["os_versions"][0], "wheels/"))
    except TrustError as error:
        sys.exit(str(error))
    print(f"{len(found)} packages for {len(platforms)} systems match {LOCK}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
