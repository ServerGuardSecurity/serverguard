"""Envelopes, certificates and signed documents of Agent Relay v2. No database, no network."""

from __future__ import annotations

import datetime as dt
import sys
import time
import unittest
import uuid
from pathlib import Path

INSTALLER = Path(__file__).resolve().parent.parent

try:
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

    sys.path.insert(0, str(INSTALLER / "fastapi"))
    import relay_crypto as rc
except ImportError:  # cryptography is not installed
    rc = None


@unittest.skipIf(rc is None, "cryptography is not installed")
class RelayCryptoTest(unittest.TestCase):
    def setUp(self):
        self.ca_key, self.ca = rc.new_ca("Test Relay CA")
        self.identity = rc.new_identity()
        self.agent, self.server = str(uuid.uuid4()), str(uuid.uuid4())
        public = rc.load_csr(rc.make_csr(self.identity))
        self.certificate = rc.issue_agent(self.ca_key, self.ca, public, self.agent, self.server)
        self.event_key = X25519PrivateKey.generate()
        self.event = {
            "event_id": str(uuid.uuid4()),
            "event_type": "user_created",
            "details": {"username": "secret-user-name"},
        }

    def seal(self, **changes):
        options = {
            "agent": self.agent,
            "server": self.server,
            "seq": 7,
            "identity": self.identity,
            "certificate_der": rc.certificate_der(self.certificate),
            "kid": "ek-1",
            "event_key": self.event_key.public_key(),
            "now": time.time(),
            **changes,
        }
        return rc.seal(self.event, **options)

    def source_key(self, envelope):
        return rc.check_issued(rc.load_certificate(rc.unb64(envelope["cert"])), self.ca)

    def test_both_copies_are_the_same(self):
        central = (INSTALLER / "fastapi/relay_crypto.py").read_bytes()
        agent = (INSTALLER / "sg_agent/core/relay_crypto.py").read_bytes()
        self.assertEqual(central, agent)

    def test_envelope_round_trip_through_two_neighbours(self):
        envelope = self.seal()
        first, second = rc.new_identity(), rc.new_identity()
        carried = rc.add_hop(rc.add_hop(envelope, first, "b", time.time()), second, "a", time.time())
        rc.check_shape(carried)
        rc.verify_source(carried, self.source_key(carried))
        rc.verify_hop(carried, 0, first.public_key())
        rc.verify_hop(carried, 1, second.public_key())
        self.assertEqual(rc.open_content(carried, {"ek-1": self.event_key}), self.event)
        self.assertEqual(rc.identity_of(self.certificate), (self.agent, self.server))

    def test_a_neighbour_cannot_read_the_event(self):
        text = str(self.seal())
        # "-" and "_" are not in the alphabet of base64: no chance match.
        self.assertNotIn("secret-user-name", text)
        self.assertNotIn("user_created", text)
        with self.assertRaises(rc.RelayCryptoError):
            rc.open_content(self.seal(), {"ek-1": X25519PrivateKey.generate()})

    def test_every_change_is_noticed(self):
        envelope = self.seal()
        key = self.source_key(envelope)
        header = envelope["header"]
        ct = bytearray(rc.unb64(envelope["enc"]["ct"]))
        ct[0] ^= 1
        changed = {
            "seq": {**envelope, "header": {**header, "seq": 8}},
            "origin": {**envelope, "header": {**header, "origin": {"agent": str(uuid.uuid4()), "server": self.server}}},
            "ciphertext": {**envelope, "enc": {**envelope["enc"], "ct": rc.b64(bytes(ct))}},
            "max_hops": {**envelope, "header": {**header, "max_hops": 8}},
        }
        for name, forged in changed.items():
            with self.subTest(name), self.assertRaises(rc.RelayCryptoError):
                rc.verify_source(forged, key)
            with self.subTest(name + " content"), self.assertRaises(rc.RelayCryptoError):
                rc.open_content(forged, {"ek-1": self.event_key})

    def test_hop_entries_are_chained(self):
        first, second = rc.new_identity(), rc.new_identity()
        carried = rc.add_hop(rc.add_hop(self.seal(), first, "b", time.time()), second, "a", time.time())
        swapped = {**carried, "hops": [carried["hops"][0], {**carried["hops"][1], "received_at": 1}]}
        with self.assertRaises(rc.RelayCryptoError):
            rc.verify_hop(swapped, 1, second.public_key())
        with self.assertRaises(rc.RelayCryptoError):  # an entry made by somebody else
            rc.verify_hop(carried, 0, second.public_key())

    def test_certificates(self):
        other_key, other_ca = rc.new_ca("Other CA")
        stranger = rc.issue_agent(other_key, other_ca, self.identity.public_key(), self.agent, self.server)
        with self.assertRaises(rc.RelayCryptoError):
            rc.check_issued(stranger, self.ca)
        old = rc.issue_agent(
            self.ca_key,
            self.ca,
            self.identity.public_key(),
            self.agent,
            self.server,
            days=1,
            now=dt.datetime.now(dt.UTC) - dt.timedelta(days=3),
        )
        with self.assertRaises(rc.RelayCryptoError):
            rc.check_issued(old, self.ca)
        rc.check_issued(old, self.ca, at=time.time() - 2.5 * 86400)  # valid back then
        with self.assertRaises(rc.RelayCryptoError):
            rc.load_csr(b"-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n")

    def test_documents_of_central(self):
        signer = rc.new_identity()
        receipt = rc.sign_document(signer, "receipt", {"agent": self.agent, "event_ids": ["x"]})
        self.assertEqual(rc.verify_document(receipt, "receipt", signer.public_key())["event_ids"], ["x"])
        for forged in ({**receipt, "event_ids": ["y"]}, {**receipt, "kind": "relay_config"}):
            with self.assertRaises(rc.RelayCryptoError):
                rc.verify_document(
                    forged, receipt["kind"] if forged["kind"] == "receipt" else "relay_config", signer.public_key()
                )
        signer_certificate = rc.issue_signer(self.ca_key, self.ca, signer.public_key())
        self.assertIsNotNone(rc.check_issued(signer_certificate, self.ca))

    def test_damaged_envelopes_are_refused(self):
        envelope = self.seal()
        damaged = [
            None,
            {},
            {**envelope, "header": {**envelope["header"], "v": 1}},
            {**envelope, "header": {**envelope["header"], "seq": "7"}},
            {**envelope, "hops": "nope"},
            {**envelope, "hops": [{"agent": "x"}]},
            {**envelope, "hops": [{"agent": "x", "received_at": 1, "sig": "s"}] * 5},
        ]
        for value in damaged:
            with self.subTest(str(value)[:60]), self.assertRaises(rc.RelayCryptoError):
                rc.check_shape(value)


if __name__ == "__main__":
    unittest.main()


@unittest.skipIf(rc is None, "cryptography is not installed")
class AgentRegistrationTest(unittest.TestCase):
    """serverguard_agent.py relay-init / relay-install, as Desktop runs them over SSH (docs 3.3)."""

    def setUp(self):
        import contextlib
        import io
        import tempfile
        from unittest import mock

        from sg_agent.core import storage

        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        for name, value in (("CONFIG_DIRECTORY", self.root / "etc"), ("STATE_DIRECTORY", self.root / "var")):
            patch = mock.patch.object(storage, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        self.io, self.contextlib, self.mock = io, contextlib, mock

    def run_cli(self, *arguments, stdin=""):
        from sg_agent.core import cli

        output = self.io.StringIO()
        with (
            self.contextlib.redirect_stdout(output),
            self.contextlib.redirect_stderr(self.io.StringIO()),
            self.mock.patch("sys.stdin", self.io.StringIO(stdin)),
        ):
            code = cli.main(list(arguments))
        return code, output.getvalue()

    def answer_for(self, csr: bytes, ca_key=None, ca=None):
        import json

        if ca is None:
            ca_key, ca = rc.new_ca("Relay CA")
        agent, server = str(uuid.uuid4()), str(uuid.uuid4())
        certificate = rc.issue_agent(ca_key, ca, rc.load_csr(csr), agent, server)
        signer = rc.issue_signer(ca_key, ca, rc.new_identity().public_key())
        return json.dumps(
            {
                "agent": agent,
                "server": server,
                "certificate": rc.b64(rc.certificate_der(certificate)),
                "ca": rc.b64(rc.certificate_der(ca)),
                "signer": rc.b64(rc.certificate_der(signer)),
            }
        )

    def test_key_stays_here_and_answer_is_checked(self):
        import stat

        code, csr = self.run_cli("relay-init")
        self.assertEqual(code, 0)
        self.assertIn("BEGIN CERTIFICATE REQUEST", csr)
        key = self.root / "etc" / "relay" / "identity.key"
        self.assertEqual(stat.S_IMODE(key.stat().st_mode), 0o600)
        self.assertNotIn("PRIVATE", csr)

        # An answer for another key is refused, the right one kept.
        other = rc.make_csr(rc.new_identity())
        self.assertEqual(self.run_cli("relay-install", stdin=self.answer_for(other))[0], 2)
        code, text = self.run_cli("relay-install", stdin=self.answer_for(csr.encode()))
        self.assertEqual(code, 0, text)
        self.assertIn("Registered for Agent Relay v2", text)
