"""Checks Ed25519 signatures with the library cryptography if it is there, otherwise with the openssl program.

The agent has no libraries besides Python's own. Every supported Linux has OpenSSL 3.
"""

import subprocess
import tempfile
from pathlib import Path

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
except ImportError:
    Ed25519PublicKey = None

# SubjectPublicKeyInfo of an Ed25519 key without the 32 bytes of the key itself.
_HEADER = bytes.fromhex("302a300506032b6570032100")


def verify(public: bytes, signature: bytes, message: bytes) -> bool:
    if len(public) != 32 or len(signature) != 64:
        return False
    if Ed25519PublicKey is None:
        return verify_with_openssl(public, signature, message)
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(signature, message)
        return True
    except (InvalidSignature, ValueError):
        return False


def verify_with_openssl(public: bytes, signature: bytes, message: bytes, program: str = "openssl") -> bool:
    with tempfile.TemporaryDirectory(prefix="sg-verify-") as directory:
        for name, data in (("key", _HEADER + public), ("signature", signature), ("message", message)):
            (Path(directory) / name).write_bytes(data)
        result = subprocess.run([program, "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", "key", "-rawin",
                                 "-in", "message", "-sigfile", "signature"], cwd=directory, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)
    # The text as well as the code: an old version without -rawin must not look like a good signature.
    return result.returncode == 0 and b"Verified Successfully" in result.stdout
