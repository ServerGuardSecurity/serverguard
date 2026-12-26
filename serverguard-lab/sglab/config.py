"""Lab settings (data/settings.json) with validated, editable limits."""
from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, fields
from pathlib import Path

LAB_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = LAB_DIR / "data"
SETTINGS_FILE = DATA_DIR / "settings.json"

MIB = 1024 * 1024
GIB = 1024 * MIB

PROJECT = "sglab"
POOL = "sglab"
NETWORK = "sglab0"
PROFILE = "sglab"
SUBNET = "10.77.0.1/24"
UBUNTU_IMAGES = {"22.04": "ubuntu/22.04", "24.04": "ubuntu/24.04"}


@dataclass
class Settings:
    container_ram_mib: int = 512          # default for new servers
    container_ram_min_mib: int = 512
    container_ram_max_mib: int = 1024
    container_cpus: int = 1
    container_disk_gib: int = 4
    max_running: int = 3
    lab_ram_total_mib: int = 2048         # sum of limits.memory of running servers
    host_ram_reserve_mib: int = 4096      # MemAvailable that must remain after a start
    pool_size_gib: int = 20               # btrfs loop file (sparse) maximum size
    host_disk_reserve_gib: int = 10       # free space that must remain on / ...
                                          # ... AFTER the loop file could grow to full size
    monitor_interval_s: int = 10

    def validate(self) -> None:
        def rng(name, lo, hi):
            v = getattr(self, name)
            if not isinstance(v, int) or not lo <= v <= hi:
                raise ValueError(f"{name} must be an integer in [{lo}, {hi}]")
        rng("container_ram_min_mib", 256, 1024)
        rng("container_ram_max_mib", self.container_ram_min_mib, 4096)
        rng("container_ram_mib", self.container_ram_min_mib, self.container_ram_max_mib)
        rng("container_cpus", 1, max(1, (os.cpu_count() or 2) // 2))
        rng("container_disk_gib", 2, 32)
        rng("max_running", 1, 10)
        rng("lab_ram_total_mib", self.container_ram_min_mib, 16384)
        rng("host_ram_reserve_mib", 2048, 32768)
        rng("pool_size_gib", 8, 200)
        rng("host_disk_reserve_gib", 5, 200)
        rng("monitor_interval_s", 5, 300)


def load() -> Settings:
    s = Settings()
    if SETTINGS_FILE.exists():
        raw = json.loads(SETTINGS_FILE.read_text())
        known = {f.name for f in fields(Settings)}
        s = Settings(**{k: v for k, v in raw.items() if k in known})
    s.validate()
    return s


def save(s: Settings) -> None:
    s.validate()
    DATA_DIR.mkdir(mode=0o700, exist_ok=True)
    tmp = SETTINGS_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(asdict(s), indent=2))
    os.replace(tmp, SETTINGS_FILE)
