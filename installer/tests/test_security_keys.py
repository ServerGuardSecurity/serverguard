"""Security keys: registration, confirmation, signatures, loss and recovery.

The keys are software (authenticator.py). A real device and the dialogs of
Windows have to be tried by hand.
"""

import contextlib
import io
import json
import tempfile
import uuid
from datetime import date, timedelta
from pathlib import Path
from unittest import mock

from tests.test_protected_operations import OPERATIONS, ProtectedOperationsTest

KEYS = "/api/v1/security-keys"


class SecurityKeysTest(ProtectedOperationsTest):
    KEYS = True

    # ------------------------------------------------------------------ help

    def device(self, **options):
        from tests.authenticator import SoftKey

        return SoftKey(self.manufacturer, self.MODEL, **options)

    def begin(self, token, kind="primary"):
        self.confirm(token)
        answer = self.post(
            KEYS + "/register/begin", {"kind": kind, "label": "My key"}, token=token, key=uuid.uuid4().hex
        )
        self.assertEqual(answer.status_code, 200, answer.text)
        return answer.json()

    def register(self, token, device, kind="primary"):
        answer = self.post(KEYS + "/register/finish", device.create(self.begin(token, kind)), token=token)
        self.assertEqual(answer.status_code, 200, answer.text)
        return answer.json()["security_key"]["id"]

    def confirm_with(self, token, key, device):
        """(status code, code of the refusal)"""
        self.confirm(token)
        answer = self.post(f"{KEYS}/{key}/confirm/begin", token=token)
        if answer.status_code == 200:
            answer = self.post(f"{KEYS}/{key}/confirm/finish", device.get(answer.json()), token=token)
        return answer.status_code, answer.json().get("code")

    def revoke(self, token, key, confirm=True):
        if confirm:
            self.confirm(token)
        return self.post(f"{KEYS}/{key}/revoke", {"reason": "It was lost"}, token=token, key=uuid.uuid4().hex)

    def on_central(self, *arguments, answer="yes"):
        """security_admin.py; returns what it prints."""
        import security_admin

        output = io.StringIO()
        with (
            self.connect() as conn,
            conn.cursor() as cur,
            contextlib.redirect_stdout(output),
            mock.patch("builtins.input", return_value=answer),
        ):
            parsed = security_admin.parse([str(item) for item in arguments])
            parsed.action(cur, parsed)
        return output.getvalue()

    def public_id(self, device):
        return str(self.scalar("SELECT public_id FROM security_keys WHERE id=%s", device.id))

    def question(self, token, operation):
        self.confirm(token)
        answer = self.post(f"{OPERATIONS}/{operation}/challenge", token=token)
        self.assertEqual(answer.status_code, 200, answer.text)
        return answer.json()

    def send(self, token, operation, body):
        answer = self.post(f"{OPERATIONS}/{operation}/approve", body, token=token)
        return answer.json().get("code") or answer.json()["operation"]["status"]

    def waiting_for_key(self):
        boss, place = self.token(), self.infrastructure()
        return boss, self.operation(boss, "server", place["server"])

    def rejected_events(self):
        return self.scalar("SELECT COUNT(*) FROM security_events WHERE event_type='security_key_rejected'")

    # ---------------------------------------------------------- registration

    def test_whole_way_of_a_key(self):
        boss, device = self.token(), self.device()
        key = self.register(boss, device)
        shown = self.get(KEYS, boss).json()["security_keys"][0]
        self.assertEqual(
            (shown["id"], shown["model"], shown["label"], shown["confirmed_at"]), (key, "Test key", "My key", None)
        )
        place = self.infrastructure()
        operation = self.operation(boss, "server", place["server"])
        with self.refused("security_key_invalid"):  # not confirmed yet
            self.approve(boss, operation, device)
        self.assertEqual(self.confirm_with(boss, key, device), (403, "other_person_needed"))
        self.assertIn(shown["fingerprint"], self.on_central("confirm-key", key))

        backup = self.device()
        second = self.register(boss, backup, "backup")
        self.assertEqual(self.confirm_with(boss, second, device), (200, None))
        self.assertTrue(self.scalar("SELECT bool_and(vouched) FROM security_keys"))
        self.assertEqual(self.approve(boss, operation, backup), "WAITING")
        self.wait_over(operation, 301)
        self.assertEqual(self.worker.run_once(), {operation: "EXECUTED"})
        self.assertIn("not genuine: 0", self.on_central("verify"))

    def test_options_for_the_device(self):
        boss, device = self.token(), self.key("olga")
        options = self.begin(boss)["options"]
        chosen = options["authenticatorSelection"]
        self.assertEqual(
            (chosen["authenticatorAttachment"], chosen["userVerification"], options["attestation"]),
            ("cross-platform", "required", "direct"),
        )
        self.assertEqual([item["alg"] for item in options["pubKeyCredParams"]], [-7, -8])
        from tests.authenticator import websafe_encode

        # The device of somebody else cannot be used once more.
        self.assertEqual([item["id"] for item in options["excludeCredentials"]], [websafe_encode(device.credential_id)])

    def test_only_real_devices_are_registered(self):
        from tests.authenticator import COPYABLE, PRESENT, VERIFIED, Manufacturer, SoftKey

        boss = self.token()
        unknown_model = SoftKey(self.manufacturer, uuid.uuid4())
        forged = SoftKey(Manufacturer(), self.MODEL)  # same name, other key
        cases = {
            "certificate of another manufacturer": lambda q: forged.create(q),
            "model that is not allowed": lambda q: unknown_model.create(q),
            "without certificate": lambda q: self.device().create(q, self_signed=True),
            "without attestation": lambda q: self.device().create(q, fmt="none"),
            "synchronized passkey": lambda q: self.device(flags=PRESENT | VERIFIED | COPYABLE).create(q),
            "without PIN": lambda q: self.device(flags=PRESENT).create(q),
            "without touch": lambda q: self.device(flags=VERIFIED).create(q),
            "other origin": lambda q: self.device().create(q, origin="https://evil.example"),
            "garbage": lambda q: {**self.device().create(q), "attestation_object": "AAAA"},
        }
        for name, answer in cases.items():
            with self.subTest(name):
                refused = self.post(KEYS + "/register/finish", answer(self.begin(boss)), token=boss)
                self.assertEqual((refused.status_code, refused.json()["code"]), (403, "registration_invalid"))
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM security_keys"), 0)
        self.assertEqual(self.rejected_events(), len(cases))

    def test_registration_needs_password_and_model(self):
        boss = self.token()
        answer = self.post(KEYS + "/register/begin", {"kind": "primary"}, token=boss, key=uuid.uuid4().hex)
        self.assertEqual(answer.json()["code"], "confirmation_required")
        self.confirm(boss)
        self.on_central("disable-model", self.MODEL)
        answer = self.post(KEYS + "/register/begin", {"kind": "primary"}, token=boss, key=uuid.uuid4().hex)
        self.assertEqual(answer.json()["code"], "no_models")

    def test_registration_answer_works_once(self):
        boss, olga, device = self.token(), self.token("olga"), self.device()
        body = device.create(self.begin(boss))
        self.assertEqual(self.post(KEYS + "/register/finish", body, token=olga).status_code, 404)  # other session
        self.assertEqual(self.post(KEYS + "/register/finish", body, token=boss).status_code, 200)
        self.assertEqual(self.post(KEYS + "/register/finish", body, token=boss).json()["code"], "challenge_used")

    # ---------------------------------------------------------- confirmation

    def test_super_administrator_confirms_the_first_key(self):
        boss, olga, anna_key = self.token(), self.token("olga"), self.key()
        key = self.register(olga, self.device())
        self.assertEqual(self.get(KEYS, olga).json()["security_keys"][0]["id"], key)
        self.assertEqual(len(self.get(KEYS, boss).json()["security_keys"]), 2)
        self.assertEqual(self.confirm_with(boss, key, self.device()), (403, "signature_invalid"))
        self.assertEqual(self.confirm_with(boss, key, anna_key), (200, None))
        self.assertFalse(self.scalar("SELECT vouched FROM security_keys WHERE public_id=%s", key))
        self.assertEqual(self.confirm_with(boss, key, anna_key), (409, "not_open"))

    def test_limited_administrator_cannot_confirm_or_revoke_others(self):
        boss, olga = self.token(), self.token("olga")
        own, key = self.key("olga"), self.register(boss, self.device())
        self.assertEqual(self.confirm_with(olga, key, own), (404, "not_found"))
        self.assertEqual(self.revoke(olga, key).status_code, 404)
        self.assertEqual([item["own"] for item in self.get(KEYS, olga).json()["security_keys"]], [True])

    def test_stolen_password_does_not_replace_a_working_key(self):
        """A Super Administrator who knows the password of another one."""
        self.add_super()
        boss, boss_key = self.token(), self.key()
        self.key("anna")
        key = self.register(self.token("anna"), self.device(), "backup")
        self.assertEqual(self.confirm_with(boss, key, boss_key), (403, "owner_key_needed"))

    def test_stolen_account_gives_no_second_approval(self):
        """... and who revokes the real key first: the new one is not vouched for."""
        self.add_super()
        boss, boss_key, anna = self.token(), self.key(), self.token("anna")
        real, fake = self.key("anna"), self.device()
        self.assertEqual(self.revoke(boss, self.public_id(real)).status_code, 200)
        key = self.register(anna, fake)
        self.assertEqual(self.confirm_with(boss, key, boss_key), (200, None))
        self.sql("UPDATE security_keys SET confirmed_at=NOW() - INTERVAL '2 days'")
        boss, operation = self.critical()
        self.approve(boss, operation, boss_key)
        with self.refused("security_key_not_vouched"):
            self.approve(anna, operation, fake)
        self.on_central("confirm-key", key)
        self.assertEqual(self.approve(anna, operation, fake), "WAITING")

    def test_revoking_an_agent_needs_rights_and_the_own_key(self):
        place = self.infrastructure()
        self.sql(
            "INSERT INTO admin_access_grants (user_id, scope_type, target_id) VALUES (%s,'server',%s)",
            self.users["olga"][0],
            place["ids"]["server_id"],
        )
        boss, olga, key, foreign = self.token(), self.token("olga"), self.key(), self.key("olga")
        self.confirm(boss)
        self.confirm(olga)
        self.assertEqual(self.revoke_agent(olga, place["server"], foreign).json()["code"], "not_permitted")
        self.assertEqual(self.revoke_agent(boss, str(uuid.uuid4()), key).status_code, 404)
        self.assertEqual(self.revoke_agent(boss, place["server"]).json()["code"], "security_key_required")
        self.assertEqual(self.revoke_agent(boss, place["server"], foreign).json()["code"], "signature_invalid")
        self.assertEqual(self.post("/api/v1/agents/heartbeat", {}, token=place["tokens"][0]).status_code, 200)
        self.assertEqual(self.revoke_agent(boss, place["server"], key).status_code, 200)
        self.assertEqual(self.post("/api/v1/agents/heartbeat", {}, token=place["tokens"][0]).status_code, 401)

    # ------------------------------------------------------------ signatures

    def test_05_forged_signatures(self):
        from cryptography.hazmat.primitives.asymmetric import ec
        from tests.authenticator import COPYABLE, PRESENT, VERIFIED, websafe_decode, websafe_encode

        boss, operation = self.waiting_for_key()
        key = self.key()

        def other_flags(flags):
            def answer(question):
                key.flags = flags
                try:
                    return key.get(question)
                finally:
                    key.flags = PRESENT | VERIFIED

            return answer

        def changed(field):
            def answer(question):
                body = key.get(question)
                raw = bytearray(websafe_decode(body[field]))
                raw[-1] ^= 1
                return {**body, field: websafe_encode(bytes(raw))}

            return answer

        def without_pin_flag_added(question):  # the flag is set after signing
            body = other_flags(PRESENT)(question)
            raw = bytearray(websafe_decode(body["authenticator_data"]))
            raw[32] |= VERIFIED
            return {**body, "authenticator_data": websafe_encode(bytes(raw))}

        cases = {
            "other private key": lambda q: key.get(q, signer=ec.generate_private_key(ec.SECP256R1())),
            "changed signature": changed("signature"),
            "changed device data": changed("authenticator_data"),
            "garbage": lambda q: {**key.get(q), "signature": "AAAA"},
            "other origin": lambda q: key.get(q, origin="https://evil.example"),
            "other Central": lambda q: key.get(q, rp_id="other.serverguard.internal"),
            "without PIN": other_flags(PRESENT),
            "without touch": other_flags(VERIFIED),
            "copyable key": other_flags(PRESENT | VERIFIED | COPYABLE),
            "flag added": without_pin_flag_added,
        }
        for name, answer in cases.items():
            with self.subTest(name):
                self.assertEqual(
                    self.send(boss, operation, answer(self.question(boss, operation))), "signature_invalid"
                )
        self.assertEqual(self.status(operation), "PENDING_APPROVAL")
        self.assertEqual(self.rejected_events(), len(cases))
        self.assertEqual(
            self.scalar("SELECT COUNT(*) FROM audit_logs WHERE action='security_key.rejected' AND result='denied'"),
            len(cases),
        )

    def test_06_challenge_works_once(self):
        self.add_super()
        boss, operation = self.critical()
        key = self.key()
        body = key.get(self.question(boss, operation))
        self.assertEqual(self.send(boss, operation, body), "PENDING_APPROVAL")
        self.assertEqual(self.send(boss, operation, body), "challenge_used")
        self.assertEqual(self.rejected_events(), 1)

        # A refused answer spends the challenge too.
        other = self.operation(boss, "server", self.infrastructure()["server"])
        question = self.question(boss, other)
        self.assertEqual(self.send(boss, other, {**key.get(question), "signature": "AAAA"}), "signature_invalid")
        self.assertEqual(self.send(boss, other, key.get(question)), "challenge_used")

        question = self.question(boss, other)
        self.sql("UPDATE security_challenges SET expires_at=NOW() WHERE used_at IS NULL")
        self.assertEqual(self.send(boss, other, key.get(question)), "challenge_expired")

    def test_06_parallel_answers(self):
        self.add_super()
        boss, operation = self.critical()
        body = self.key().get(self.question(boss, operation))
        self.assertEqual(
            sorted(self.parallel(lambda: self.send(boss, operation, body), 4)),
            ["PENDING_APPROVAL"] + ["challenge_used"] * 3,
        )
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM operation_approvals"), 1)

    def test_06_challenge_belongs_to_one_thing(self):
        boss, operation = self.waiting_for_key()
        key, other = self.key(), self.operation(boss, "server", self.infrastructure()["server"])
        body = key.get(self.question(boss, operation))
        self.assertEqual(self.send(boss, other, body), "not_found")  # other operation
        self.assertEqual(self.send(self.token(), operation, body), "not_found")  # other session of the same person
        new = self.register(self.token("olga"), self.device())
        self.assertEqual(self.post(f"{KEYS}/{new}/confirm/finish", body, token=boss).status_code, 404)  # other purpose
        mixed = {**key.get(self.question(boss, other)), "challenge_id": body["challenge_id"]}
        self.assertEqual(self.send(boss, operation, mixed), "signature_invalid")

    def test_07_signature_covers_the_operation(self):
        boss, operation = self.waiting_for_key()
        body = self.key().get(self.question(boss, operation))
        self.sql("UPDATE protected_operations SET reason='something else'")
        self.assertEqual(self.send(boss, operation, body), "object_changed")
        self.assertEqual(self.status(operation), "PENDING_APPROVAL")

    def test_copied_key_is_noticed(self):
        boss, operation = self.waiting_for_key()
        key = self.key()
        self.sql("UPDATE security_keys SET sign_count=100")
        with self.refused("security_key_cloned"):
            self.approve(boss, operation, key)
        self.assertEqual(
            self.scalar("SELECT severity FROM security_events WHERE event_type='security_key_rejected'"), "critical"
        )

    def test_too_many_attempts(self):
        boss, operation = self.waiting_for_key()
        self.key()
        for _ in range(20):
            self.question(boss, operation)
        answer = self.post(f"{OPERATIONS}/{operation}/challenge", token=boss)
        self.assertEqual((answer.status_code, answer.json()["code"]), (429, "too_many_attempts"))

    def test_database_checks_what_it_can(self):
        """The functions called directly, as a faulty API would do it."""
        boss, operation = self.waiting_for_key()
        key = self.key()
        session = self.scalar("SELECT public_id FROM sessions WHERE status='active' ORDER BY id DESC LIMIT 1")
        from tests.authenticator import PRESENT, VERIFIED, websafe_decode

        def finish(code, **options):
            question = self.question(boss, operation)
            body = key.get(question, **options)
            with self.connect_app() as conn, self.refused(code):
                conn.execute(
                    "SELECT sg_approval_finish(%s,%s,%s,%s,%s,%s)",
                    (
                        session,
                        body["challenge_id"],
                        *(
                            websafe_decode(body[name])
                            for name in ("credential_id", "authenticator_data", "client_data", "signature")
                        ),
                    ),
                )

        finish("response_invalid", origin="https://evil.example")
        finish("response_invalid", rp_id="other.serverguard.internal")
        key.flags = PRESENT
        finish("response_invalid")
        key.flags = PRESENT | VERIFIED
        self.sql("UPDATE security_keys SET revoked_at=NOW(), revoke_reason='x'")
        self.key()  # so that there is a challenge
        finish("security_key_invalid")
        self.assertEqual(self.status(operation), "PENDING_APPROVAL")

    def test_approval_without_signature_is_not_executed(self):
        """An API under foreign control: the database cannot see a forged signature,
        but the worker and security_admin.py do."""
        from cryptography.hazmat.primitives.asymmetric import ec
        from tests.authenticator import websafe_decode

        boss, operation = self.waiting_for_key()
        body = self.key().get(self.question(boss, operation), signer=ec.generate_private_key(ec.SECP256R1()))
        session = self.scalar("SELECT public_id FROM sessions WHERE status='active' ORDER BY id DESC LIMIT 1")
        with self.connect_app() as conn:
            status = conn.execute(
                "SELECT sg_approval_finish(%s,%s,%s,%s,%s,%s)",
                (
                    session,
                    body["challenge_id"],
                    *(
                        websafe_decode(body[name])
                        for name in ("credential_id", "authenticator_data", "client_data", "signature")
                    ),
                ),
            ).fetchone()[0]
        self.assertEqual(status, "WAITING")
        with self.assertRaisesRegex(RuntimeError, "without a valid signature"):
            self.on_central("verify")
        self.wait_over(operation, 301)
        self.assertEqual(self.worker.run_once(), {operation: "FAILED"})
        self.assertEqual(self.status(operation), "FAILED:signature_invalid")

    # ------------------------------------------------------- loss and recovery

    def test_08_revoked_key_works_nowhere(self):
        boss, operation = self.waiting_for_key()
        key, backup = self.key(), self.key(kind="backup")
        other = self.operation(boss, "server", self.infrastructure()["server"])
        self.assertEqual(self.approve(boss, operation, key), "WAITING")
        self.assertEqual(
            self.revoke(self.token(), self.public_id(key), confirm=False).json()["code"], "confirmation_required"
        )
        body = key.get(self.question(boss, other))  # signed before the key was revoked
        answer = self.revoke(boss, self.public_id(key))
        self.assertEqual(answer.json()["cancelled_operations"], 1)
        self.assertEqual(self.status(operation), "CANCELLED:security_key_revoked")
        self.assertEqual(self.send(boss, other, body), "security_key_invalid")
        with self.refused("security_key_invalid"):
            self.approve(boss, other, key)
        self.assertEqual(self.approve(boss, other, backup), "WAITING")

    def test_08_disabled_model_stops_its_keys(self):
        boss, operation = self.waiting_for_key()
        key = self.key()
        self.on_central("disable-model", self.MODEL)
        with self.refused("security_key_invalid"):
            self.approve(boss, operation, key)

    def test_09_lost_key_is_replaced_with_the_backup(self):
        boss, lost, backup, new = self.token(), self.key(), self.key(kind="backup"), self.device()
        self.assertEqual(self.revoke(boss, self.public_id(lost)).status_code, 200)
        key = self.register(boss, new)
        for device in (new, lost):  # neither with itself nor with the lost one
            self.assertEqual(self.confirm_with(boss, key, device), (403, "security_key_invalid"))
        self.assertEqual(self.confirm_with(boss, key, backup), (200, None))
        operation = self.operation(boss, "server", self.infrastructure()["server"])
        self.assertEqual(self.approve(boss, operation, new), "WAITING")
        # For CRITICAL operations the new key has to be a day old.
        self.add_super()
        _, critical = self.critical()
        self.sql("UPDATE security_keys SET revoked_at=NOW(), revoke_reason='x' WHERE kind='backup'")
        with self.refused("security_key_too_new"):
            self.approve(boss, critical, new)

    def test_requirement_is_switched_by_root(self):
        self.sql("UPDATE protected_settings SET keys_required=FALSE")
        boss = self.token()
        shown = self.get(KEYS, boss).json()
        self.assertEqual((shown["required"], shown["available"]), (False, True))
        with self.assertRaisesRegex(RuntimeError, "working security key"):  # nobody could approve anything any more
            self.on_central("require-keys", "on")
        self.add_super()
        self.key()
        self.assertIn("Without a working key: anna", self.on_central("require-keys", "on"))
        self.assertTrue(self.get(KEYS, boss).json()["required"])
        self.on_central("require-keys", "on")  # nothing changes
        self.on_central("require-keys", "off")
        self.assertFalse(self.scalar("SELECT keys_required FROM protected_settings"))
        self.assertEqual(
            self.scalar("SELECT COUNT(*) FROM audit_logs WHERE action LIKE 'root.security_key%%required'"), 2
        )
        self.on_central("disable-model", self.MODEL)
        self.assertFalse(self.get(KEYS, boss).json()["available"])

    def test_09_all_keys_lost(self):
        boss, new = self.token(), self.device()
        for device in (self.key(), self.key(kind="backup")):
            self.assertEqual(self.revoke(boss, self.public_id(device)).status_code, 200)
        key = self.register(boss, new)
        self.assertEqual(self.confirm_with(boss, key, new), (403, "other_person_needed"))
        with self.assertRaisesRegex(RuntimeError, "Not confirmed"):
            self.on_central("confirm-key", key, answer="no")
        self.on_central("confirm-key", key)
        operation = self.operation(boss, "server", self.infrastructure()["server"])
        self.assertEqual(self.approve(boss, operation, new), "WAITING")

    def test_new_registration_replaces_an_unconfirmed_one(self):
        boss = self.token()
        first, second = self.register(boss, self.device()), self.register(boss, self.device())
        self.assertNotEqual(first, second)
        with self.assertRaisesRegex(RuntimeError, "no such key"):
            self.on_central("confirm-key", first)
        self.on_central("confirm-key", second)
        self.confirm(boss)
        answer = self.post(KEYS + "/register/begin", {"kind": "primary"}, token=boss, key=uuid.uuid4().hex)
        self.assertEqual(answer.json()["code"], "key_exists")

    # ------------------------------------------------- notifications, evidence

    def test_owner_is_told_about_the_own_keys(self):
        import notifications

        olga, boss_key = self.token("olga"), self.key()
        self.sql(
            "INSERT INTO admin_access_grants (user_id, scope_type, target_id) VALUES (%s,'server',1)",
            self.users["olga"][0],
        )
        self.sql(
            """INSERT INTO notification_preferences (user_id, settings) VALUES (%s,'{"in_app": false, "push": false}')
                 ON CONFLICT (user_id) DO UPDATE SET settings=EXCLUDED.settings""",
            self.users["olga"][0],
        )
        key = self.register(olga, self.device())
        boss = self.token()
        self.confirm_with(boss, key, boss_key)
        self.revoke(boss, key)
        worker = notifications.Worker(self.connect_app)
        worker.run_once()
        worker.run_once()
        for token in (olga, boss):
            found = self.get("/api/v1/notifications", token).json()["notifications"]
            self.assertLessEqual(
                {"security_key_registered", "security_key_confirmed", "security_key_revoked"},
                {item["event_type"] for item in found},
            )
        self.assertEqual(
            self.scalar("SELECT COUNT(*) FROM audit_logs WHERE action LIKE 'security_key.%%' AND resource_id=%s", key),
            3,
        )

    def test_evidence_is_final(self):
        import psycopg

        boss, operation = self.waiting_for_key()
        self.approve(boss, operation, self.key())
        for statement in ("UPDATE security_assertions SET signature='x'", "DELETE FROM security_assertions"):
            with self.subTest(statement), self.assertRaises(psycopg.errors.RaiseException):
                self.sql(statement)

    def test_key_without_registration_is_found(self):
        self.key()  # written directly into the table
        with self.assertRaisesRegex(RuntimeError, "without a valid signature"):
            self.on_central("verify")

    # ------------------------------------------------------- the FIDO list

    def fido_list(
        self, directory, host="mds.fidoalliance.org", next_update=None, status="FIDO_CERTIFIED_L2", **statement
    ):
        """A list in the format of the FIDO Alliance, signed by another test authority."""
        import base64

        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.serialization import Encoding
        from tests.authenticator import Manufacturer, der, websafe_encode

        authority, signer = Manufacturer("List authority"), ec.generate_private_key(ec.SECP256R1())
        leaf = authority.certify("List", signer.public_key(), host=host)
        self.new_model = uuid.uuid4()
        payload = {
            "legalHeader": "x",
            "no": 1,
            "nextUpdate": str(next_update or date.today() + timedelta(days=20)),
            "entries": [
                {
                    "aaguid": str(self.new_model),
                    "timeOfLastStatusChange": "2024-01-01",
                    "statusReports": [{"status": status, "effectiveDate": "2024-01-01"}],
                    "metadataStatement": {
                        "description": "Example Key 5",
                        "authenticatorVersion": 1,
                        "schema": 3,
                        "upv": [{"major": 1, "minor": 0}],
                        "aaguid": str(self.new_model),
                        "attestationTypes": ["basic_full"],
                        "keyProtection": ["hardware", "secure_element"],
                        "matcherProtection": ["on_chip"],
                        "attachmentHint": ["external", "wired"],
                        "tcDisplay": [],
                        "attestationRootCertificates": [base64.b64encode(der(self.manufacturer.root)).decode()],
                        **statement,
                    },
                }
            ],
        }
        header = {"alg": "ES256", "typ": "JWT", "x5c": [base64.b64encode(der(leaf)).decode()]}
        message = ".".join(websafe_encode(json.dumps(part).encode()) for part in (header, payload)).encode()
        signature = signer.sign(message, ec.ECDSA(hashes.SHA256()))
        blob, root = Path(directory) / "blob.jwt", Path(directory) / "root.pem"
        blob.write_bytes(message + b"." + websafe_encode(signature).encode())
        root.write_bytes(authority.root.public_bytes(Encoding.PEM))
        return "--mds", blob, "--root", root

    def test_models_come_from_the_signed_list(self):
        with tempfile.TemporaryDirectory() as directory:
            options = self.fido_list(directory)
            self.assertIn("can be allowed", self.on_central("find-model", *options, "example"))
            self.on_central("allow-model", *options, self.new_model)
            self.assertIn("Example Key 5", self.on_central("models"))
            from tests.authenticator import SoftKey

            self.register(self.token(), SoftKey(self.manufacturer, self.new_model))

            for problem, changes in {
                "FIDO Alliance": {"host": "example.com"},
                "out of date": {"next_update": date.today() - timedelta(days=1)},
                "known weakness": {"status": "REVOKED"},
                "hardware device": {"keyProtection": ["software"]},
                "origin": {"attestationTypes": ["basic_surrogate"]},
            }.items():
                with self.subTest(problem), self.assertRaisesRegex(RuntimeError, problem):
                    options = self.fido_list(directory, **changes)
                    self.on_central("allow-model", *options, self.new_model)
            options = self.fido_list(directory)
            options[1].write_bytes(options[1].read_bytes().replace(b".", b".e30", 1))
            with self.assertRaises(Exception):  # noqa: B017 - any refusal of a damaged file will do
                self.on_central("allow-model", *options, self.new_model)


def load_tests(loader, _, __):
    """Only the tests of this file, not those of the base class."""
    import unittest

    return unittest.TestSuite(SecurityKeysTest(name) for name in vars(SecurityKeysTest) if name.startswith("test_"))
