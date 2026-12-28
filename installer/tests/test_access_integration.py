"""Stage 12: the whole access control in one story, through the real API and,
with SERVERGUARD_TEST_SSHD, a real sshd that trusts only the CA of Central.

A Super Administrator makes a custom role, invites a night operator with two
roles and an exception, the operator signs in, opens an SSH session with a
certificate, runs a forced diagnostic, asks for temporary access to reboot,
gets it from a lead, a second administrator approves the reboot run, and the
access is finally taken back: the session is told to close and no new
certificate is signed. Every step leaves its audit record.
"""

import os
import shutil
import subprocess
import tempfile
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from tests.test_ssh_bastions import SSHD, SshCaTestBase, free_port

pytestmark = [pytest.mark.integration, pytest.mark.security]


class AccessIntegrationTest(SshCaTestBase):
    def sshd(self, login: str) -> int:
        """A real sshd that trusts the CA of Central for this login on server_it."""
        work = Path(tempfile.mkdtemp(prefix="sg-e2e-"))
        self.addCleanup(shutil.rmtree, work, True)
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(work / "host")], check=True)
        (work / "principals").mkdir()
        (work / "principals" / login).write_text(f"sg-{self.public['server_it']}-{login}\n")
        port = free_port()
        sshd_dir = Path(SSHD).resolve().parent.parent / "lib" / "openssh"
        (work / "sshd_config").write_text("\n".join([
            f"Port {port}", "ListenAddress 127.0.0.1", f"HostKey {work / 'host'}", f"PidFile {work / 'pid'}",
            "AuthorizedKeysFile none", f"TrustedUserCAKeys {self.ca_dir / 'ca.pub'}",
            f"AuthorizedPrincipalsFile {work / 'principals'}/%u", "PasswordAuthentication no",
            "KbdInteractiveAuthentication no", "UsePAM no", "StrictModes no",
            f"SshdSessionPath {sshd_dir / 'sshd-session'}", f"SshdAuthPath {sshd_dir / 'sshd-auth'}", ""]))
        server = subprocess.Popen([SSHD, "-D", "-e", "-f", str(work / "sshd_config")], stderr=subprocess.PIPE)
        self.addCleanup(server.kill)
        time.sleep(0.5)
        self.work = work
        return port

    def ssh(self, port: int, login: str, key, certificate: str, command: str) -> subprocess.CompletedProcess:
        (self.work / "id").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                                         serialization.NoEncryption()))
        (self.work / "id").chmod(0o600)
        (self.work / "id-cert.pub").write_text(certificate + "\n")
        return subprocess.run(
            ["ssh", "-p", str(port), "-i", str(self.work / "id"), "-o", f"CertificateFile={self.work / 'id-cert.pub'}",
             "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=no",
             "-o", f"UserKnownHostsFile={self.work / 'kh'}", "-o", "BatchMode=yes", f"{login}@127.0.0.1", command],
            check=False, capture_output=True, text=True, timeout=20)

    @staticmethod
    def ephemeral():
        key = ec.generate_private_key(ec.SECP256R1())
        return key, key.public_key().public_bytes(serialization.Encoding.OpenSSH,
                                                  serialization.PublicFormat.OpenSSH).decode()

    @pytest.mark.skipif(not SSHD, reason="SERVERGUARD_TEST_SSHD is not set")
    def test_the_whole_story(self):
        login = os.environ.get("USER") or os.getlogin()
        port = self.sshd(login)

        # 1. Roles: a custom role for the night shift, a lead who decides requests, a rebooter role.
        self.custom_role("night_ops", ["infrastructure.view", "ssh.connect", "ssh.sessions.view",
                                       "servers.diagnostics.run", "servers.operations.view", "access.requests.create"])
        self.custom_role("rebooter", ["infrastructure.view", "servers.reboot", "servers.operations.view"])
        self.custom_role("lead", ["infrastructure.view", "access.requests.approve", "servers.reboot",
                                  "servers.operations.view", "users.view"])
        lead = self.with_role("lena", "lead", ("data_center", "plant"))
        self.confirm(lead)

        # 2. The wizard's invitation: night_ops in the IT zone, Viewer in the other site, no access to srv-sub.
        invited = self.request("POST", "/api/v1/admin/invitations", self.boss, {
            "first_name": "Nina", "last_name": "Night", "username": "nina", "email": "nina@example.com",
            "role_code": "night_ops", "role_reason": "night shift", "expires_in_minutes": 15,
            "access_grants": [{"scope": "network_zone", "target_id": self.public["zone_it"]}],
            "additional_roles": [{"role_code": "viewer", "access_grants": [
                {"scope": "data_center", "target_id": self.public["other"]}]}],
            "denies": [{"scope": "server", "target_id": self.public["server_sub"]}],
        })
        self.assertEqual(invited.status_code, 200, invited.text)
        with self.connect() as conn:
            conn.execute("UPDATE users SET must_change_password=FALSE WHERE username='nina'")
        nina = self.login("nina", password=invited.json()["temporary_password"]).json()["token"]
        workspace = self.get("/api/v1/auth/workspace", nina).json()
        self.assertEqual({r["code"] for r in workspace["roles"]}, {"night_ops", "viewer"})
        self.assertEqual(self.check(nina, "ssh.connect", "server_sub")[0], 404)  # the exception
        self.assertEqual(self.check(nina, "ssh.connect", "server_x")[1], "scope_denied")  # Viewer there: no SSH

        # 3. An SSH session with a certificate of Central: the real sshd lets her in.
        session = self.request("POST", "/api/v1/ssh/sessions", nina,
                               {"server": self.public["server_it"], "login_user": login}).json()["session"]
        key, line = self.ephemeral()
        issued = self.request("POST", "/api/v1/ssh/certificates", nina, {"session": session["id"], "public_key": line})
        self.assertEqual(issued.status_code, 200, issued.text)
        shell = self.ssh(port, login, key, issued.json()["certificates"]["server"]["certificate"], "echo IN_SHELL")
        self.assertIn("IN_SHELL", shell.stdout, shell.stderr)

        # 4. A diagnostic run: the certificate forces Central's command.
        run = self.request("POST", f"/api/v1/servers/{self.public['server_it']}/operations", nina,
                           {"operation": "memory", "login_user": login}).json()["run"]
        key2, line2 = self.ephemeral()
        forced = self.request("POST", f"/api/v1/operation-runs/{run['id']}/certificate", nina,
                              {"public_key": line2}).json()["certificates"]["server"]["certificate"]
        result = self.ssh(port, login, key2, forced, "echo NOT_THIS")
        self.assertIn("Mem:", result.stdout)
        self.assertNotIn("NOT_THIS", result.stdout)
        self.request("POST", f"/api/v1/operation-runs/{run['id']}/result", nina,
                     {"exit_code": result.returncode, "output": result.stdout})

        # 5. Temporary access to reboot, given by the lead; the reboot waits for a second person.
        asked = self.request("POST", "/api/v1/access/requests", nina, {
            "role_code": "rebooter", "scope_type": "server", "target_id": self.public["server_it"],
            "reason": "kernel update tonight", "expires_at": (datetime.now(UTC) + timedelta(hours=8)).isoformat()})
        self.assertEqual(asked.status_code, 200, asked.text)
        approved = self.request("POST", f"/api/v1/access/requests/{asked.json()['request']}/approve", lead,
                                {"reason": "planned"})
        self.assertEqual(approved.json()["status"], "approved", approved.text)
        nina = self.login("nina", password=invited.json()["temporary_password"]).json()["token"]
        self.confirm_as(nina, invited.json()["temporary_password"])
        reboot = self.request("POST", f"/api/v1/servers/{self.public['server_it']}/operations", nina,
                              {"operation": "reboot", "login_user": login}).json()["run"]
        self.assertEqual(reboot["status"], "pending_approval")
        self.assertEqual(self.request("POST", f"/api/v1/operation-runs/{reboot['id']}/approve", lead,
                                      {"reason": "window"}).json()["status"], "authorized")

        # 6. The access is taken back: the session is told to close, no new certificate.
        bindings = self.get(f"/api/v1/admin/administrators/{self.users_id('nina')}/bindings", self.boss).json()["bindings"]
        zone = next(b for b in bindings if b["scope_type"] == "network_zone" and b["state"] == "active")
        revoked = self.request("POST", f"/api/v1/admin/bindings/{zone['id']}/revoke", self.boss, {"reason": "shift over"})
        self.assertEqual(revoked.status_code, 200, revoked.text)
        beat = self.request("POST", f"/api/v1/ssh/sessions/{session['id']}/heartbeat", nina).json()
        self.assertEqual(beat["reason"], "access_ended")
        again = self.request("POST", "/api/v1/ssh/certificates", nina, {"session": session["id"], "public_key": line})
        self.assertIn(again.status_code, (403, 404))

        # 7. The audit tells the story.
        with self.connect() as conn:
            actions = {row[0] for row in conn.execute("SELECT action FROM audit_logs").fetchall()}
        for action in ("role.custom.create", "ssh.session.start", "ssh.certificate.issue", "server.operation.request",
                       "server.operation.result", "access.request.create", "access.request.approve",
                       "server.operation.approve", "access.binding.revoke"):
            self.assertIn(action, actions)

    def users_id(self, name):
        return self.scalar("SELECT public_id FROM users WHERE username=%s", name)

    def confirm_as(self, token, password):
        answer = self.post("/api/v1/auth/confirm", {"password": password}, token=token)
        self.assertEqual(answer.status_code, 200, answer.text)
