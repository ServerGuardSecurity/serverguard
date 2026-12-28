"""Agent Relay v2 of the agent (docs/02-architecture/agent-relay.md, section 3).

Not a module: modules/agent_relay.py is the switch and imports this package
only when Central has switched the relay on for the server, so an agent
without the package "cryptography" never imports it.

    identity.py  key of this server, certificate, registration (relay-init / relay-install)
    config.py    configuration and trust list signed by Central, the last trusted one on disk
    protocol.py  frames and message types between agents
    node.py      the node: mTLS listener, sending to neighbours and to Central, routing, receipts
"""
