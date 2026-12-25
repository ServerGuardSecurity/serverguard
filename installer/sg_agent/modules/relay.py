"""Get the word to Central when this server cannot reach it, and help others.

Nothing happens until Central turns the relay on and sends its neighbours.
Then the agent listens on one TCP port for the reports of other agents. It
executes nothing for them: it only carries a signed report towards Central.
"""

from __future__ import annotations

import logging
import socket
import socketserver
import threading
import time
import urllib.error
import uuid

from sg_agent.core import relay
from sg_agent.core.module import Context, Module

# Heartbeats that have to fail one after another; one may be lost by chance.
FAILURES_BEFORE_REPORT = 3
REPEAT_SECONDS = 300
RETRY_SECONDS = 60  # while nobody has taken the report to Central
MAX_CONNECTIONS = 8
REQUESTS_PER_MINUTE = 30
READ_SECONDS = 5
# A report seen again within this time is a loop or a second way to it.
REMEMBER_SECONDS = 60
MAX_ATTEMPTS_KEPT = 40

logger = logging.getLogger("sg_agent.relay")


def deliver(central, packet: dict) -> list[str] | None:
    """Give the report to Central. None: Central cannot be reached from here."""
    try:
        central.call("/api/v1/agents/relay", {key: packet[key] for key in ("report", "mac", "hops")})
    except urllib.error.HTTPError:
        raise
    except OSError:
        return None
    return [hop["server"] for hop in packet["hops"]]


class Listener(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, port: int, module: Relay) -> None:
        self.module = module
        self.slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        self.lock = threading.Lock()
        self.recent: dict[str, list[float]] = {}
        self.seen: dict[str, float] = {}
        if socket.has_dualstack_ipv6():
            self.address_family = socket.AF_INET6
        super().__init__(("::" if socket.has_dualstack_ipv6() else "0.0.0.0", port), Handler)

    def server_bind(self) -> None:
        if self.address_family == socket.AF_INET6:
            self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()

    def verify_request(self, request, client_address) -> bool:
        now = time.monotonic()
        with self.lock:
            self.recent = {a: t for a, t in self.recent.items() if t and now - t[-1] < 60}
            times = [t for t in self.recent.get(client_address[0], []) if now - t < 60]
            self.recent[client_address[0]] = [*times, now]
        return len(times) < REQUESTS_PER_MINUTE

    def first_time(self, report: str) -> bool:
        now = time.monotonic()
        with self.lock:
            self.seen = {key: at for key, at in self.seen.items() if now - at < REMEMBER_SECONDS}
            if report in self.seen:
                return False
            self.seen[report] = now
        return True


class Handler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        server: Listener = self.server
        if not server.slots.acquire(blocking=False):
            return
        try:
            self.request.settimeout(READ_SECONDS)
            config = server.module.config
            if not config:
                return
            packet = relay.open_sealed(config["mesh_key"], relay.read_line(self.request))
            if packet is None:
                return  # not from this installation: no answer at all
            answer = server.module.carry(config, packet, server)
            if answer:
                self.request.sendall(relay.seal(config["mesh_key"], answer))
        except (OSError, ValueError, KeyError, TypeError) as error:  # a bad packet, a lost neighbour
            logger.debug("Relay request failed: %s", error)
        finally:
            server.slots.release()


class Relay(Module):
    title = "Передача сообщений о потере связи с Central"

    def __init__(self, name: str, context: Context) -> None:
        super().__init__(name, context)
        self.config: dict = {}
        self.listener: Listener | None = None
        self.outage: dict | None = None  # since Central stopped answering
        saved = self.load_state()
        if isinstance(saved, dict):
            self.config = saved.get("config") or {}
            self.outage = saved.get("outage")

    def interval(self) -> int:
        return 10

    def run(self) -> None:
        self.learn()
        self.listen()
        if self.config:
            self.watch_central()

    def learn(self) -> None:
        """Take over what the last heartbeat brought and keep it on disk:
        the neighbours are needed exactly when Central cannot be asked."""
        announced = self.context.central.relay
        if not isinstance(announced, dict):
            return
        config = announced if announced.get("enabled") else {}
        if config != self.config:
            self.config = config
            self.store()

    def store(self) -> None:
        self.save_state({"config": self.config, "outage": self.outage})

    def listen(self) -> None:
        port = self.config.get("port")
        if self.listener and self.listener.server_address[1] == port:
            return
        self.close()
        if port:
            self.listener = Listener(int(port), self)
            threading.Thread(target=self.listener.serve_forever, name="relay", daemon=True).start()
            logger.info("Listening for relayed reports on port %s", port)

    def close(self) -> None:
        if self.listener:
            self.listener.shutdown()
            self.listener.server_close()
            self.listener = None

    def forget_state(self) -> None:
        self.close()
        self.config, self.outage = {}, None
        super().forget_state()

    def carry(self, config: dict, packet: dict, listener: Listener) -> dict | None:
        """Another server asks for help."""
        report = packet["report"]
        answer = {"id": str(report["id"])}
        if config["server"] in relay.visited(packet) or len(packet["hops"]) >= relay.MAX_HOPS:
            return {**answer, "result": "loop"}
        if not listener.first_time(answer["id"]):
            return {**answer, "result": "busy"}
        previous = packet["hops"][-1]["mac"] if packet["hops"] else packet["mac"]
        budget = min(float(packet.get("budget", 0)), relay.BUDGET_SECONDS)
        onward = {key: packet[key] for key in ("report", "mac", "hops")}

        def with_me(problem: dict | None) -> dict:
            return {
                **onward,
                "hops": [*packet["hops"], relay.hop_entry(config["key"], previous, config["server"], problem)],
            }

        central = self.context.central
        try:
            path = deliver(central, with_me(None))
            if path is None:
                problem = relay.diagnose(central.config["central_api_url"], central.last_error)
                path, _ = relay.pass_on(config, with_me(problem), budget, time.monotonic)
        except urllib.error.HTTPError as error:
            return {**answer, "result": f"refused_{error.code}"}
        return {**answer, "path": path} if path else {**answer, "result": "central_unreachable"}

    def watch_central(self) -> None:
        central = self.context.central
        if central.failures < FAILURES_BEFORE_REPORT:
            if self.outage and not central.failures:
                self.close_outage()
            return
        now = time.time()
        if not self.outage:
            self.outage = {"since": now, "reported": 0, "attempts": []}
        wait = REPEAT_SECONDS if self.outage.get("path") else RETRY_SECONDS
        if now - self.outage["reported"] >= wait:
            self.report(now)

    def report(self, now: float) -> None:
        config, central = self.config, self.context.central
        problem = relay.diagnose(central.config["central_api_url"], central.last_error)
        report = {
            "id": str(uuid.uuid4()),
            "server": config["server"],
            "sent_at": int(now),
            "since": int(self.outage["since"]),
            **problem,
        }
        packet = {"report": report, "mac": relay.sign(config["key"], report), "hops": []}
        path, attempts = relay.pass_on(config, packet, relay.BUDGET_SECONDS, time.monotonic)
        entry = {"at": int(now), **problem, "path": path, "asked": attempts}
        self.outage["attempts"] = [*self.outage["attempts"], entry][-MAX_ATTEMPTS_KEPT:]
        self.outage["path"] = path
        self.outage["reported"] = now
        self.store()
        if path:
            logger.warning("Central is unreachable (%s); reported through %s", problem["stage"], " -> ".join(path))
        else:
            logger.warning("Central is unreachable (%s); no neighbour could reach it either", problem["stage"])

    def close_outage(self) -> None:
        """The direct way works again: hand in the log of what was tried."""
        self.context.events.add(
            "connection",
            [
                (
                    "central_outage_log",
                    {
                        "since": self.outage["since"],
                        "seconds": round(time.time() - self.outage["since"]),
                        "attempts": self.outage["attempts"][-10:],
                    },
                )
            ],
        )
        self.outage = None
        self.store()
