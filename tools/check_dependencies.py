"""Dependency consistency: the packages Central installs and the ones the tests use.

installer/fastapi/setup_https.py installs PYTHON_PACKAGES on Central;
requirements-dev.txt must name the same versions, or the tests would check
something else than what runs. Exit code 1 lists the differences.
"""

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SETUP = ROOT / "installer" / "fastapi" / "setup_https.py"
REQUIREMENTS = ROOT / "requirements-dev.txt"
REQUIREMENT = re.compile(r"^\s*([A-Za-z0-9_.-]+)(\[[^\]]*\])?\s*==\s*([^\s#;]+)")


def pins(lines: list[str]) -> dict[str, str]:
    found = {}
    for line in lines:
        match = REQUIREMENT.match(line)
        if match:
            found[match.group(1).lower().replace("_", "-")] = match.group(3)
    return found


def central_packages() -> list[str]:
    tree = ast.parse(SETUP.read_text(encoding="utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(getattr(t, "id", "") == "PYTHON_PACKAGES" for t in node.targets):
            return ast.literal_eval(node.value)
    raise SystemExit(f"PYTHON_PACKAGES not found in {SETUP}")


def main() -> int:
    central = pins(central_packages())
    development = pins(REQUIREMENTS.read_text(encoding="utf-8").splitlines())
    problems = [
        f"{name}: Central {version}, requirements-dev.txt {development.get(name, 'missing')}"
        for name, version in sorted(central.items())
        if development.get(name) != version
    ]
    for problem in problems:
        print(problem)
    if not problems:
        print(f"{len(central)} Central packages match requirements-dev.txt")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
