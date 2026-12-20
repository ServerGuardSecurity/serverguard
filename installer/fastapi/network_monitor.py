#!/usr/bin/env python3
"""Lightweight Linux network telemetry for ServerGuard Central."""

from __future__ import annotations

import threading
import time
from typing import Any


PROC_NET_DEV = "/proc/net/dev"

_snapshot_lock = threading.Lock()
_previous_snapshot: dict[str, Any] | None = None


def _read_interface_counters() -> dict[str, dict[str, int]]:
    """Read cumulative RX/TX byte counters from Linux /proc/net/dev."""
    counters: dict[str, dict[str, int]] = {}

    with open(PROC_NET_DEV, encoding="utf-8") as stream:
        for raw_line in stream:
            if ":" not in raw_line:
                continue

            interface_name, values_text = raw_line.split(":", 1)
            interface_name = interface_name.strip()

            # The loopback interface is not external server traffic.
            if not interface_name or interface_name == "lo":
                continue

            values = values_text.split()
            if len(values) < 9:
                continue

            try:
                counters[interface_name] = {
                    "rx_bytes": int(values[0]),
                    "tx_bytes": int(values[8]),
                }
            except ValueError:
                continue

    return counters


def _calculate_rate(current: int, previous: int, elapsed: float) -> float:
    if elapsed <= 0 or current < previous:
        return 0.0
    return (current - previous) / elapsed


def collect_network_statistics() -> dict[str, Any]:
    """Return cumulative counters and byte rates for non-loopback interfaces.

    Rates are calculated in this API process from consecutive calls. The Qt
    client can poll this endpoint every 500 ms and draw the returned rates.
    The cumulative counters are included so the client can calculate its own
    rates if the API is later moved to multiple workers or WebSockets.
    """
    global _previous_snapshot  # noqa: PLW0603 - one process, rates need the last sample

    now = time.monotonic()
    timestamp = time.time()
    current_interfaces = _read_interface_counters()

    total_rx = sum(item["rx_bytes"] for item in current_interfaces.values())
    total_tx = sum(item["tx_bytes"] for item in current_interfaces.values())

    with _snapshot_lock:
        previous = _previous_snapshot
        _previous_snapshot = {
            "monotonic": now,
            "interfaces": current_interfaces,
            "total_rx": total_rx,
            "total_tx": total_tx,
        }

    elapsed = 0.0 if previous is None else now - previous["monotonic"]
    previous_interfaces = {} if previous is None else previous["interfaces"]

    interfaces: dict[str, dict[str, Any]] = {}
    for name, current in current_interfaces.items():
        old = previous_interfaces.get(name, {})
        rx_rate = _calculate_rate(
            current["rx_bytes"],
            int(old.get("rx_bytes", current["rx_bytes"])),
            elapsed,
        )
        tx_rate = _calculate_rate(
            current["tx_bytes"],
            int(old.get("tx_bytes", current["tx_bytes"])),
            elapsed,
        )
        interfaces[name] = {
            **current,
            "rx_bytes_per_second": round(rx_rate, 2),
            "tx_bytes_per_second": round(tx_rate, 2),
        }

    previous_total_rx = total_rx if previous is None else int(previous["total_rx"])
    previous_total_tx = total_tx if previous is None else int(previous["total_tx"])

    return {
        "timestamp": timestamp,
        "sample_interval_seconds": round(max(elapsed, 0.0), 4),
        "interfaces": interfaces,
        "total": {
            "rx_bytes": total_rx,
            "tx_bytes": total_tx,
            "rx_bytes_per_second": round(
                _calculate_rate(total_rx, previous_total_rx, elapsed),
                2,
            ),
            "tx_bytes_per_second": round(
                _calculate_rate(total_tx, previous_total_tx, elapsed),
                2,
            ),
        },
    }
