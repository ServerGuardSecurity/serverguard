"""Verification of ServerGuard releases: the build, the signing tool, the Update Controller, Central and the agent.

Only the standard library of Python 3.10 is needed, except by roles.py, which is
not delivered to servers. Nothing here downloads or installs anything.
"""


class TrustError(Exception):
    """A release, manifest or package is refused. The code is the one shown to administrators."""

    def __init__(self, code: str, detail: str):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail
