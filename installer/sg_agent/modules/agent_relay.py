"""Agent Relay v2: get events to Central through trusted neighbours (docs/02-architecture/agent-relay.md).

Does nothing, opens no port and imports no cryptography until the server was
registered for the relay (``serverguard_agent.py relay-init`` / ``relay-install``)
and Central switched the relay on for it. The work itself is in sg_agent/relay2.
"""

from __future__ import annotations

from sg_agent.core import storage
from sg_agent.core.events import make_event
from sg_agent.core.module import Context, Module


class AgentRelay(Module):
    title = "Резервная доставка событий через соседей (relay v2)"

    def __init__(self, name: str, context: Context) -> None:
        super().__init__(name, context)
        self.node = None

    def interval(self) -> int:
        return 5

    def run(self) -> None:
        root = storage.CONFIG_DIRECTORY / "relay"
        if self.node is None:
            if not (root / "identity.json").exists():
                return  # not registered: the relay is not used on this server
            try:
                from sg_agent.relay2 import identity, node
            except ImportError as error:  # reported to Central as the error of this module
                raise RuntimeError(f"Agent Relay v2 needs the package cryptography: {error}") from error
            loaded = identity.load(root)
            if loaded is None:
                raise RuntimeError(f"The relay identity in {root} is damaged: register the server again.")
            self.node = node.RelayNode(loaded, self.context.events.outbox, self.context.central, root, make_event)
        config = self.node.config
        # The policy of Central may forbid the direct way for this server.
        self.context.events.direct_allowed = not config.enabled or config.direct_allowed
        self.node.tick()

    def forget_state(self) -> None:
        """Switched off: no listener, the direct way as before. The identity stays."""
        if self.node is not None:
            self.node.stop()
            self.node = None
        self.context.events.direct_allowed = True
