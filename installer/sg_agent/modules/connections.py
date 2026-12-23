"""Controller duty: ping the servers that Central assigned to this one.

One echo request per server and interval, nothing else. Central hears about it
only when something changes. Without assigned servers the module does nothing.
"""

from __future__ import annotations

import ipaddress
import subprocess

from sg_agent.core.module import Context, Module

# A single lost packet is not a lost connection.
FAILURES_BEFORE_REPORT = 2
ANSWER_SECONDS = 2


def ping(addresses: list[str]) -> list[bool]:
    """Ping all addresses at the same time; True for each one that answered."""
    processes = []
    try:
        for address in addresses:
            processes.append(
                subprocess.Popen(
                    ["ping", "-n", "-q", "-c", "1", "-W", str(ANSWER_SECONDS), address],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            )
        return [process.wait(timeout=ANSWER_SECONDS + 3) == 0 for process in processes]
    finally:
        for process in processes:
            if process.poll() is None:
                process.kill()
                process.wait()


class Connections(Module):
    title = "Проверка связи с подконтрольными серверами"

    def __init__(self, name: str, context: Context) -> None:
        super().__init__(name, context)
        self.failures: dict[tuple[str, str], int] = {}
        self.results: dict[tuple[str, str], bool] = {}
        self.sent: dict[tuple[str, str], bool] = {}

    def interval(self) -> int:
        watch = self.context.central.watch
        # Without servers only look whether Central has assigned some.
        return max(10, int(watch.get("interval", 30))) if watch.get("targets") else 5

    def forget_state(self) -> None:
        super().forget_state()
        self.failures, self.results, self.sent = {}, {}, {}

    def run(self) -> None:
        targets = []
        for target in self.context.central.watch.get("targets", []):
            # Only a plain address may reach the command line.
            targets.append((str(target["id"]), str(ipaddress.ip_address(target["address"]))))

        self.failures = {key: count for key, count in self.failures.items() if key in targets}
        self.results = {key: ok for key, ok in self.results.items() if key in targets}
        for key, ok in zip(targets, ping([address for _, address in targets]), strict=True):
            self.failures[key] = 0 if ok else self.failures.get(key, 0) + 1
            if ok or self.failures[key] >= FAILURES_BEFORE_REPORT:
                self.results[key] = ok

        if self.results != self.sent:
            self.context.central.call(
                "/api/v1/agents/connections",
                {"results": [{"id": server, "ok": ok} for (server, _), ok in self.results.items()]},
            )
            self.sent = dict(self.results)
