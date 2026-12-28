"""SSH through bastions and SSH user certificates (1.15.0, stage 7).

With SERVERGUARD_TEST_SSHD (the path of an sshd binary, run as the user of the
tests on 127.0.0.1 only) the certificate is also tried against a real sshd
that trusts nothing but the CA of Central: the server itself refuses a
certificate made for another server.
"""

import os
import shutil
import socket
import subprocess
import tempfile
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import psycopg
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tests.test_access_api import AccessTestBase

pytestmark = [pytest.mark.integration, pytest.mark.security]

SSHD = os.environ.get("SERVERGUARD_TEST_SSHD")


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class SshCaTestBase(AccessTestBase):
    """A CA of Central for the tests and the helpers, without tests (shared with test_server_operations.py)."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.ca_dir = Path(tempfile.mkdtemp(prefix="sg-ssh-ca-"))
        cls.addClassCleanup(shutil.rmtree, cls.ca_dir, True)
        os.environ["SERVERGUARD_SSH_CA_DIR"] = str(cls.ca_dir)
        import ssh_ca

        ssh_ca.init(cls.ca_dir)

    def setUp(self):
        super().setUp()
        self.custom_role("ssh_operator", ["infrastructure.view", "ssh.connect", "ssh.sessions.view"])
        self.custom_role("ssh_admin", ["infrastructure.view", "ssh.connect", "ssh.connect.privileged",
                                       "ssh.bastions.manage"])
        self.key = Ed25519PrivateKey.generate()
        self.public_line = self.key.public_key().public_bytes(serialization.Encoding.OpenSSH,
                                                              serialization.PublicFormat.OpenSSH).decode() + " test"

    def with_role(self, name, role, *grants):
        self.person(name, None, *grants)
        self.request("POST", f"/api/v1/admin/administrators/{self.users[name][1]}/roles", self.boss,
                     {"role_code": role, "reason": "test"})
        return self.signed_in(name)["token"]

    def start(self, token, server="server_it", user="deploy"):
        answer = self.request("POST", "/api/v1/ssh/sessions", token, {"server": self.public[server], "login_user": user})
        self.assertEqual(answer.status_code, 200, answer.text)
        return answer.json()["session"]

    def certificates(self, token, session, key=None):
        return self.request("POST", "/api/v1/ssh/certificates", token,
                            {"session": session, "public_key": key or self.public_line})

    def bastion(self, **values):
        body = {"name": "jump", "host": "10.9.9.9", "port": 22, "username": "jump",
                "network_zone": self.public["zone_it"], **values}
        answer = self.request("POST", "/api/v1/ssh/bastions", self.boss, body)
        self.assertEqual(answer.status_code, 200, answer.text)
        return answer.json()["bastion"]


class SshBastionTest(SshCaTestBase):
    # ------------------------------------------------------------------ certificates

    def test_a_certificate_for_minutes_for_one_server_and_login(self):
        token = self.with_role("sam", "ssh_operator", ("network_zone", "zone_it"))
        session = self.start(token)
        self.assertTrue(session["certificates"])
        answer = self.certificates(token, session["id"])
        self.assertEqual(answer.status_code, 200, answer.text)
        issued = answer.json()["certificates"]["server"]
        certificate = serialization.load_ssh_public_identity(issued["certificate"].encode())
        self.assertEqual(certificate.valid_principals, [f"sg-{self.public['server_it']}-deploy".encode()])
        self.assertEqual(certificate.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw),
                         self.key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
        self.assertIn(b"permit-pty", certificate.extensions)
        self.assertNotIn(b"permit-port-forwarding", certificate.extensions)
        lifetime = certificate.valid_before - int(datetime.now(UTC).timestamp())
        self.assertTrue(0 < lifetime <= 300, lifetime)
        self.assertEqual(certificate.serial, issued["serial"])
        stored = self.scalar("SELECT certificate_serial FROM ssh_sessions")
        self.assertEqual(stored, issued["serial"])
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM audit_logs WHERE action='ssh.certificate.issue'"), 1)

    def test_no_certificate_without_access(self):
        token = self.with_role("sam", "ssh_operator", ("network_zone", "zone_it"))
        session = self.start(token)
        self.bind("sam", scope_type="server", target_id=self.public["server_it"], effect="deny")
        self.assertEqual(self.certificates(token, session["id"]).status_code, 404)  # not even visible now
        other = self.with_role("otto", "ssh_operator", ("network_zone", "zone_it"))
        self.assertEqual(self.certificates(other, session["id"]).status_code, 404)  # somebody else's session
        from cryptography.hazmat.primitives.asymmetric import ec

        ecdsa = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
            serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
        mine = self.start(other)
        self.assertEqual(self.certificates(other, mine["id"], ecdsa).status_code, 200)  # the keys the Desktop makes
        rsa = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQC7 test"
        own = self.start(other)
        self.assertEqual(self.certificates(other, own["id"], rsa).json()["code"], "invalid_key")
        self.request("POST", f"/api/v1/ssh/sessions/{own['id']}/end", other, {"reason": "closed"})
        self.assertEqual(self.certificates(other, own["id"]).json()["code"], "session_ended")

    def test_certificate_ends_with_the_access(self):
        token = self.with_role("sam", "ssh_operator")
        soon = (datetime.now(UTC) + timedelta(minutes=2)).isoformat()
        self.bind("sam", scope_type="server", target_id=self.public["server_it"], expires_at=soon)
        session = self.start(token)
        certificate = serialization.load_ssh_public_identity(
            self.certificates(token, session["id"]).json()["certificates"]["server"]["certificate"].encode())
        self.assertLessEqual(certificate.valid_before, int(datetime.fromisoformat(soon).timestamp()))

    def test_certificates_are_history(self):
        token = self.with_role("sam", "ssh_operator", ("network_zone", "zone_it"))
        self.certificates(token, self.start(token)["id"])
        with self.connect_app() as conn, conn.cursor() as cur, self.assertRaises(psycopg.Error):
            cur.execute("DELETE FROM ssh_certificates")
        with self.connect_app() as conn, conn.cursor() as cur, self.assertRaises(psycopg.Error):
            cur.execute("UPDATE ssh_certificates SET principals = ARRAY['x']")

    def test_the_server_setup_script(self):
        token = self.with_role("rita", "ssh_admin", ("network_zone", "zone_it"))
        answer = self.request("GET", "/api/v1/ssh/ca/setup", token, server=self.public["server_it"], users="deploy,root")
        self.assertEqual(answer.status_code, 200, answer.text)
        script = answer.json()["script"]
        self.assertIn("TrustedUserCAKeys /etc/ssh/serverguard_user_ca.pub", script)
        self.assertIn(f"sg-{self.public['server_it']}-root", script)
        self.assertIn("sshd -t", script)
        bad = self.request("GET", "/api/v1/ssh/ca/setup", token, server=self.public["server_it"], users="a;reboot")
        self.assertEqual(bad.status_code, 422)
        operator = self.with_role("sam", "ssh_operator", ("network_zone", "zone_it"))
        self.assertEqual(self.request("GET", "/api/v1/ssh/ca/setup", operator, server=self.public["server_it"],
                                      users="deploy").status_code, 403)
        public = self.get("/api/v1/ssh/ca", operator).json()
        self.assertTrue(public["public_key"].startswith("ssh-ed25519 "))

    # ------------------------------------------------------------------ bastions

    def test_route_through_the_bastion_of_the_zone(self):
        bastion = self.bastion(host_key_fingerprint="SHA256:" + "A" * 43)
        route = self.request("PUT", "/api/v1/ssh/routes", self.boss,
                             {"scope_type": "network_zone", "target_id": self.public["zone_it"], "bastion": bastion})
        self.assertEqual(route.status_code, 200, route.text)
        token = self.with_role("sam", "ssh_operator", ("network_zone", "zone_it"))
        session = self.start(token)
        self.assertEqual(session["route"], "bastion")
        self.assertEqual((session["bastion"]["host"], session["bastion"]["username"]), ("10.9.9.9", "jump"))
        issued = self.certificates(token, session["id"]).json()["certificates"]
        jump = serialization.load_ssh_public_identity(issued["bastion"]["certificate"].encode())
        self.assertEqual(jump.valid_principals, [f"sg-bastion-{bastion}-jump".encode()])
        self.assertIn(b"permit-port-forwarding", jump.extensions)
        self.assertNotIn(b"permit-pty", jump.extensions)  # the bastion gives no shell
        self.assertEqual(self.scalar("SELECT route FROM ssh_sessions"), "bastion")

        archived = self.request("POST", f"/api/v1/ssh/bastions/{bastion}/archive", self.boss, {"reason": "x"})
        self.assertEqual(archived.json()["code"], "bastion_in_use")
        self.request("PUT", "/api/v1/ssh/routes", self.boss,
                     {"scope_type": "network_zone", "target_id": self.public["zone_it"], "bastion": None})
        self.assertEqual(self.start(token)["route"], "direct")

    def test_who_manages_bastions(self):
        admin = self.with_role("rita", "ssh_admin", ("network_zone", "zone_it"))
        self.confirm(admin)
        mine = self.request("POST", "/api/v1/ssh/bastions", admin,
                            {"name": "it-jump", "host": "10.1.1.1", "username": "jump",
                             "network_zone": self.public["zone_it"]})
        self.assertEqual(mine.status_code, 200, mine.text)
        other = self.request("POST", "/api/v1/ssh/bastions", admin,
                             {"name": "x", "host": "10.1.1.2", "username": "jump", "network_zone": self.public["zone_x"]})
        self.assertEqual(other.status_code, 403)
        bad = self.request("POST", "/api/v1/ssh/bastions", admin,
                           {"name": "x", "host": "10.1.1.2;rm", "username": "jump", "network_zone": self.public["zone_it"]})
        self.assertEqual(bad.status_code, 422)
        operator = self.with_role("sam", "ssh_operator", ("network_zone", "zone_x"))
        self.assertEqual([b["name"] for b in self.get("/api/v1/ssh/bastions", operator).json()["bastions"]], [])
        self.assertEqual(self.request("PUT", "/api/v1/ssh/routes", operator,
                                      {"scope_type": "server", "target_id": self.public["server_x"],
                                       "bastion": None}).status_code, 403)

    # ------------------------------------------------------------------ a real sshd

    @pytest.mark.skipif(not SSHD, reason="SERVERGUARD_TEST_SSHD is not set")
    def test_a_real_sshd_trusts_only_what_central_signed(self):
        user = os.environ.get("USER") or os.getlogin()
        work = Path(tempfile.mkdtemp(prefix="sg-sshd-"))
        self.addCleanup(shutil.rmtree, work, True)
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(work / "host")], check=True)
        principals = work / "principals"
        principals.mkdir()
        (principals / user).write_text(f"sg-{self.public['server_it']}-{user}\n")
        port = free_port()
        sshd_dir = Path(SSHD).resolve().parent.parent / "lib" / "openssh"
        (work / "sshd_config").write_text("\n".join([
            f"Port {port}", "ListenAddress 127.0.0.1", f"HostKey {work / 'host'}", f"PidFile {work / 'pid'}",
            "AuthorizedKeysFile none", f"TrustedUserCAKeys {self.ca_dir / 'ca.pub'}",
            f"AuthorizedPrincipalsFile {principals}/%u", "PasswordAuthentication no", "KbdInteractiveAuthentication no",
            "UsePAM no", "StrictModes no", f"SshdSessionPath {sshd_dir / 'sshd-session'}",
            f"SshdAuthPath {sshd_dir / 'sshd-auth'}", ""]))
        server = subprocess.Popen([SSHD, "-D", "-e", "-f", str(work / "sshd_config")], stderr=subprocess.PIPE)
        self.addCleanup(server.kill)
        time.sleep(0.5)
        key_file = work / "id"
        key_file.write_bytes(self.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                                    serialization.NoEncryption()))
        key_file.chmod(0o600)

        def login(certificate: str) -> subprocess.CompletedProcess:
            (work / "id-cert.pub").write_text(certificate + "\n")
            return subprocess.run(
                ["ssh", "-p", str(port), "-i", str(key_file), "-o", f"CertificateFile={work / 'id-cert.pub'}",
                 "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=no", "-o", f"UserKnownHostsFile={work / 'kh'}",
                 "-o", "BatchMode=yes", f"{user}@127.0.0.1", "echo SIGNED_IN"],
                check=False, capture_output=True, text=True, timeout=20)

        token = self.with_role("sam", "ssh_operator", ("network_zone", "zone_it"))
        right = self.certificates(token, self.start(token, user=user)["id"]).json()["certificates"]["server"]
        self.assertIn("SIGNED_IN", login(right["certificate"]).stdout)
        self.with_role("otto", "ssh_operator", ("data_center", "plant"))
        otto = self.signed_in("otto")["token"]
        wrong = self.certificates(otto, self.start(otto, "server_ot", user=user)["id"]).json()["certificates"]["server"]
        refused = login(wrong["certificate"])  # signed for another server: this sshd refuses it
        self.assertNotIn("SIGNED_IN", refused.stdout)
        self.assertIn("Permission denied", refused.stderr)
