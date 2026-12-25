"""Mail of each company: rights, separation of companies, secrecy of the password."""

import json
import smtplib
import ssl
import sys
import unittest
import uuid
from pathlib import Path
from typing import ClassVar
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "fastapi"))

import mail_api

from tests.central import CentralTest

SETTINGS = "/api/v1/admin/mail/settings"
RECIPIENTS = "/api/v1/admin/mail/recipients"
CHECK = "/api/v1/admin/mail/check"
TEST = "/api/v1/admin/mail/test"
SEND = "/api/v1/admin/mail/send"
SECRET = "app-password-9f3a"
VALUES = {
    "sender_address": "guard@example.com",
    "smtp_host": "smtp.example.com",
    "smtp_port": 587,
    "security": "starttls",
    "login": "guard@example.com",
    "password": SECRET,
}


class FakeSmtp:
    """Records what would have gone to the server. ``failure`` is raised by login."""

    sessions: ClassVar[list] = []
    failure: ClassVar[Exception | None] = None
    refused: ClassVar[set] = set()

    def __init__(self, host, port, timeout=None, context=None):
        self.log = {"host": host, "port": port, "encrypted": context is not None, "messages": []}
        FakeSmtp.sessions.append(self.log)

    def starttls(self, context=None):
        self.log["encrypted"] = context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname

    def login(self, login, password):
        self.log["login"] = (login, password, self.log["encrypted"])
        if FakeSmtp.failure:
            raise FakeSmtp.failure

    def noop(self):
        pass

    def send_message(self, message):
        if message["To"] in FakeSmtp.refused:
            raise smtplib.SMTPRecipientsRefused({message["To"]: (550, b"no")})
        self.log["messages"].append(message)

    def quit(self):
        pass

    def close(self):
        pass


def fake_smtp(failure=None):
    FakeSmtp.sessions, FakeSmtp.failure, FakeSmtp.refused = [], failure, set()
    return mock.patch.multiple(mail_api.smtplib, SMTP=FakeSmtp, SMTP_SSL=FakeSmtp)


class MailSecretsTest(unittest.TestCase):
    def test_password_is_encrypted_and_bound_to_the_company(self):
        stored = mail_api.encrypt_password("s" * 48, 1, SECRET)
        self.assertNotIn(SECRET.encode(), stored)
        self.assertEqual(mail_api.decrypt_password("s" * 48, 1, stored), SECRET)
        for secret, organization in (("s" * 48, 2), ("t" * 48, 1)):
            with self.assertRaises(mail_api.Refused):
                mail_api.decrypt_password(secret, organization, stored)

    def test_errors_of_the_server_are_explained_without_its_text(self):
        echoed = b"bad credentials " + SECRET.encode()
        for error, part in (
            (smtplib.SMTPAuthenticationError(535, echoed), "login or application password"),
            (smtplib.SMTPSenderRefused(553, echoed, "a@b.c"), "sender"),
            (ssl.SSLCertVerificationError(SECRET), "certificate"),
            (ssl.SSLError(SECRET), "encrypted connection"),
            (TimeoutError(), "in time"),
            (ConnectionRefusedError(), "Could not connect"),
            (smtplib.SMTPServerDisconnected(SECRET), "closed the connection"),
        ):
            with (
                fake_smtp(error),
                self.assertLogs("serverguard.mail") as logs,
                self.assertRaises(mail_api.Refused) as refused,
            ):
                mail_api.deliver(VALUES, SECRET, [])
            text = json.dumps(refused.exception.content) + " ".join(logs.output)
            self.assertIn(part, text)
            self.assertNotIn(SECRET, text)


class MailApiTest(CentralTest):
    def setUp(self):
        super().setUp()
        with self.connect() as conn:
            conn.execute("DELETE FROM organization_mail_settings")
        self.boss = self.signed_in("boss")["token"]

    def put(self, body, token=None):
        headers = {"Authorization": "Bearer " + (token or self.boss), "X-Real-IP": "203.0.113.7"}
        return self.client.put(SETTINGS, json=body, headers=headers)

    def foreign_company(self):
        """A second company with its own administrator. Returns (company, user) public ids."""
        with self.connect() as conn:
            organization, public_id = conn.execute(
                "INSERT INTO organizations (name, slug) VALUES ('F','foreign') RETURNING id, public_id"
            ).fetchone()
            user, user_public = conn.execute(
                """INSERT INTO users (username, email, password_hash, is_active, status)
                VALUES ('eve','eve@example.com','x',TRUE,'active') RETURNING id, public_id"""
            ).fetchone()
            conn.execute(
                "INSERT INTO organization_members (organization_id, user_id) VALUES (%s,%s)", (organization, user)
            )
        return str(public_id), str(user_public)

    def test_only_the_super_administrator(self):
        token = self.signed_in("olga")["token"]
        answers = [
            self.get(SETTINGS, token),
            self.get(RECIPIENTS, token),
            self.put(VALUES, token),
            self.post(CHECK, token=token),
            self.post(TEST, token=token),
            self.post(SEND, {"recipient_id": str(self.users["boss"][1]), "subject": "s", "body": "b"}, token=token),
        ]
        self.assertEqual([answer.status_code for answer in answers], [403] * len(answers))
        self.assertEqual(self.client.get(SETTINGS).status_code, 401)

    def test_password_is_stored_encrypted_and_never_returned(self):
        saved = self.put(VALUES)
        self.assertEqual(saved.status_code, 200, saved.text)
        shown = self.get(SETTINGS, self.boss)
        self.assertNotIn(SECRET, shown.text + saved.text)
        self.assertTrue(shown.json()["settings"]["password_set"])
        self.assertNotIn(
            SECRET.encode(), bytes(self.scalar("SELECT password_encrypted FROM organization_mail_settings"))
        )
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM audit_logs WHERE details::text LIKE %s", f"%{SECRET}%"), 0)

        # An empty field keeps the password, a new one replaces it.
        self.assertEqual(self.put({**VALUES, "smtp_port": 2525, "password": ""}).status_code, 200)
        for expected, change in ((SECRET, None), ("another-secret", {**VALUES, "password": "another-secret"})):
            if change:
                self.assertEqual(self.put(change).status_code, 200)
            with fake_smtp():
                self.assertEqual(self.post(CHECK, token=self.boss).status_code, 200)
            self.assertEqual(FakeSmtp.sessions[0]["login"], ("guard@example.com", expected, True))

    def test_first_save_needs_a_password_and_bad_requests_do_not_echo_it(self):
        self.assertEqual(self.put({**VALUES, "password": ""}).status_code, 422)
        self.assertEqual(self.post(CHECK, token=self.boss).status_code, 409)
        for change in (
            {"smtp_port": "abc"},
            {"password": [SECRET]},
            {"password": SECRET * 100},
            {"security": "none"},
            {"smtp_host": "a b"},
            {"sender_address": "a@b.com\r\nBcc: c@d.com"},
        ):
            answer = self.put({**VALUES, **change})
            self.assertEqual(answer.status_code, 422, change)
            self.assertNotIn(SECRET, answer.text)

    def test_test_message_and_message_to_an_administrator(self):
        self.assertEqual(self.put(VALUES).status_code, 200)
        people = {item["name"]: item for item in self.get(RECIPIENTS, self.boss).json()["recipients"]}
        self.assertEqual(set(people), {"boss", "olga"})
        with fake_smtp():
            self.assertEqual(self.post(TEST, token=self.boss).status_code, 200)
            body = {"recipient_id": people["olga"]["id"], "subject": "Тема", "body": "Текст"}
            sent = self.post(SEND, body, token=self.boss)
        self.assertEqual(sent.status_code, 200, sent.text)
        test, message = (session["messages"][0] for session in FakeSmtp.sessions)
        self.assertEqual(test["To"], "boss@example.com")
        self.assertEqual(
            (message["From"], message["To"], message["Subject"]), ("guard@example.com", "olga@example.com", "Тема")
        )
        self.assertEqual(message.get_content().strip(), "Текст")
        for change in ({"subject": "a\r\nBcc: x@y.z"}, {"subject": " "}, {"body": ""}):
            self.assertEqual(self.post(SEND, {**body, **change}, token=self.boss).status_code, 422, change)

    def test_message_to_a_role_and_to_everyone(self):
        self.assertEqual(self.put(VALUES).status_code, 200)
        listed = self.get(RECIPIENTS, self.boss).json()
        roles = {role["code"] for role in listed["roles"]}
        self.assertIn("super_admin", roles)
        role_of_olga = next(person["roles"] for person in listed["recipients"] if person["name"] == "olga")[0]
        message = {"subject": "s", "body": "b"}
        for target, expected in (
            ({"role": role_of_olga}, ["olga@example.com"]),
            ({"everyone": True}, ["boss@example.com", "olga@example.com"]),
        ):
            with fake_smtp():
                sent = self.post(SEND, {**message, **target}, token=self.boss)
            self.assertEqual(sent.status_code, 200, sent.text)
            self.assertEqual((sorted(sent.json()["sent"]), sent.json()["failed"]), (expected, []))
            # Nobody sees the addresses of the others.
            self.assertEqual(sorted(m["To"] for m in FakeSmtp.sessions[0]["messages"]), expected)

        with fake_smtp():
            FakeSmtp.refused = {"olga@example.com"}
            sent = self.post(SEND, {**message, "everyone": True}, token=self.boss).json()
        self.assertEqual((sent["sent"], sent["failed"]), (["boss@example.com"], ["olga@example.com"]))

        for target, status in (({}, 422), ({"everyone": True, "role": "super_admin"}, 422), ({"role": "nobody"}, 404)):
            self.assertEqual(self.post(SEND, {**message, **target}, token=self.boss).status_code, status, target)

    def test_smtp_failure_is_reported_without_the_password(self):
        self.assertEqual(self.put(VALUES).status_code, 200)
        with fake_smtp(smtplib.SMTPAuthenticationError(535, SECRET.encode())):
            answer = self.post(CHECK, token=self.boss)
        self.assertEqual((answer.status_code, answer.json()["smtp_code"]), (502, 535))
        self.assertNotIn(SECRET, answer.text)

    def test_another_company_is_out_of_reach(self):
        foreign, eve = self.foreign_company()
        self.assertEqual(self.put(VALUES).status_code, 200)
        self.assertEqual(
            [item["name"] for item in self.get(SETTINGS, self.boss).json()["organizations"]],
            ["ServerGuard Organization"],
        )
        for path in (SETTINGS, RECIPIENTS):
            self.assertEqual(self.get(f"{path}?organization={foreign}", self.boss).status_code, 404, path)
        self.assertEqual(self.put({**VALUES, "organization_id": foreign}).status_code, 404)
        for path in (CHECK, TEST):
            self.assertEqual(self.post(path, {"organization_id": foreign}, token=self.boss).status_code, 404, path)
        self.assertNotIn("eve@", self.get(RECIPIENTS, self.boss).text)
        with fake_smtp():
            for recipient in (eve, str(uuid.uuid4())):
                body = {"recipient_id": recipient, "subject": "s", "body": "b"}
                self.assertEqual(self.post(SEND, body, token=self.boss).status_code, 404)
        self.assertEqual(FakeSmtp.sessions, [])


if __name__ == "__main__":
    unittest.main()
