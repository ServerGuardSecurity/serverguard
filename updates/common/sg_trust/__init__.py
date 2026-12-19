"""Verification of ServerGuard releases. Used by the build, the signing tool and the Update Controller.

Nothing here downloads, installs or executes anything.
"""


class TrustError(Exception):
    """A release, manifest or package is refused. The code is the one shown to administrators."""

    def __init__(self, code: str, detail: str):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail
