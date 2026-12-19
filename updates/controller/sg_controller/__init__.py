"""ServerGuard Update Controller: finds releases, checks them and publishes signed metadata."""

import sys
from pathlib import Path

_UPDATES = Path(__file__).resolve().parents[2]
for _directory in (_UPDATES.parent / "installer", _UPDATES / "server"):
    if str(_directory) not in sys.path:
        sys.path.insert(0, str(_directory))
