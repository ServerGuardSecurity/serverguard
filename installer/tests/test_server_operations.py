"""Administrative operations of stage 9: Central makes the command, the
certificate of the run forces it on the server, the journal is history."""

import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

import psycopg
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from tests.test_ssh_bastions import SSHD, SshCaTestBase, free_port

pytestmark = [pytest.mark.integration, pytest.mark.security]


class ServerOperationsTest(SshCaTestBase):
    def setUp(self):
        super().setUp()
        self.custom_role("ops_admin", ["infrastructure.view", "servers.diagnostics.run", "servers.services.manage",
                                       "servers.reboot", "servers.operations.view"])

    def run_op(self, token, operation, server="server_it", user="deploy", **parameters):
        return self.request("POST", f"/api/v1/servers/{self.public[server]}/operations", token,
                            {"operation": operation, "login_user": user, "parameters": parameters})

    def ecdsa_line(self):
        key = ec.generate_private_key(ec.SECP256R1())
        return key, key.public_key().public_bytes(serialization.Encoding.OpenSSH,
                                                  serialization.PublicFormat.OpenSSH).decode()

    def test_what_each_role_may_run(self):
        operator = self.person("oleg", "operator", ("data_center", "plant"))
        listed = {op["code"]: op["allowed"] for op in
                  self.get(f"/api/v1/servers/{self.public['server_it']}/operations", operator).json()["operations"]}
        self.assertTrue(listed["uptime"])
        self.assertFalse(listed["service_restart"])
        self.assertFalse(listed["reboot"])
        self.assertEqual(self.run_op(operator, "reboot").json()["code"], "permission_denied")
        viewer = self.person("vera", "viewer", ("data_center", "plant"))
        self.assertEqual(self.run_op(viewer, "uptime").status_code, 403)
        self.assertEqual(self.run_op(operator, "uptime", server="server_x").status_code, 404)

    def test_central_makes_the_command(self):
        operator = self.person("oleg", "operator", ("data_center", "plant"))
        answer = self.run_op(operator, "service_status", service="nginx.service")
        self.assertEqual(answer.status_code, 200, answer.text)
        run = answer.json()["run"]
        self.assertEqual((run["status"], run["command"]),
                         ("authorized", "systemctl status --no-pager --lines=20 -- nginx.service"))
        for bad in ("nginx; reboot", "$(reboot)", "a b", "x'y"):
            with self.subTest(service=bad):
                self.assertEqual(self.run_op(operator, "service_status", service=bad).json()["code"],
                                 "invalid_parameters")
        root = self.run_op(operator, "journal_tail", service="ssh", lines=50).json()["run"]
        self.assertEqual(root["command"], "sudo -n sh -c 'journalctl --no-pager -n 50 -u ssh'")
        self.assertEqual(self.run_op(operator, "journal_tail", service="ssh", lines=5000).status_code, 422)
        self.assertEqual(self.run_op(operator, "uptime", command="reboot").status_code, 422)

    def test_changes_need_the_password_and_dangerous_ones_a_second_person(self):
        token = self.with_role("ada", "ops_admin", ("network_zone", "zone_it"))
        self.assertEqual(self.run_op(token, "service_restart", service="nginx").json()["code"], "confirmation_required")
        self.confirm(token)
        restart = self.run_op(token, "service_restart", service="nginx").json()["run"]
        self.assertEqual(restart["status"], "authorized")
        reboot = self.run_op(token, "reboot").json()["run"]
        self.assertEqual(reboot["status"], "pending_approval")
        _, line = self.ecdsa_line()
        refused = self.request("POST", f"/api/v1/operation-runs/{reboot['id']}/certificate", token, {"public_key": line})
        self.assertEqual(refused.json()["code"], "run_not_ready")

    def test_the_certificate_forces_the_command(self):
        operator = self.person("oleg", "operator", ("data_center", "plant"))
        run = self.run_op(operator, "uptime").json()["run"]
        _, line = self.ecdsa_line()
        answer = self.request("POST", f"/api/v1/operation-runs/{run['id']}/certificate", operator, {"public_key": line})
        self.assertEqual(answer.status_code, 200, answer.text)
        certificate = serialization.load_ssh_public_identity(answer.json()["certificates"]["server"]["certificate"].encode())
        self.assertEqual(certificate.critical_options, {b"force-command": run["command"].encode()})
        self.assertNotIn(b"permit-pty", certificate.extensions)
        other = self.person("otto", "operator", ("data_center", "plant"))
        self.assertEqual(self.request("POST", f"/api/v1/operation-runs/{run['id']}/certificate", other,
                                      {"public_key": line}).status_code, 404)  # not his run

        result = self.request("POST", f"/api/v1/operation-runs/{run['id']}/result", operator,
                              {"exit_code": 0, "output": "x" * 50000})
        self.assertEqual(result.json()["status"], "succeeded")
        again = self.request("POST", f"/api/v1/operation-runs/{run['id']}/result", operator, {"exit_code": 1})
        self.assertEqual(again.json()["code"], "run_not_ready")
        self.assertEqual(len(self.scalar("SELECT output FROM server_operation_runs")), 16000)
        late = self.request("POST", f"/api/v1/operation-runs/{run['id']}/certificate", operator, {"public_key": line})
        self.assertEqual(late.json()["code"], "run_not_ready")

    def test_journal_and_history(self):
        operator = self.person("oleg", "operator", ("data_center", "plant"))
        self.run_op(operator, "uptime")
        auditor = self.person("aud", "auditor", ("data_center", "plant"))
        runs = self.get("/api/v1/operation-runs", auditor).json()["runs"]
        self.assertEqual([(r["administrator"], r["operation"]) for r in runs], [("oleg", "uptime")])
        stranger = self.person("sid", "auditor", ("data_center", "other"))
        self.assertEqual(self.get("/api/v1/operation-runs", stranger).json()["runs"], [])
        with self.connect_app() as conn, conn.cursor() as cur, self.assertRaises(psycopg.Error):
            cur.execute("UPDATE server_operation_runs SET command='reboot'")
        with self.connect_app() as conn, conn.cursor() as cur, self.assertRaises(psycopg.Error):
            cur.execute("DELETE FROM server_operation_runs")

    @pytest.mark.skipif(not SSHD, reason="SERVERGUARD_TEST_SSHD is not set")
    def test_a_real_sshd_runs_only_the_forced_command(self):
        user = os.environ.get("USER") or os.getlogin()
        work = Path(tempfile.mkdtemp(prefix="sg-ops-"))
        self.addCleanup(shutil.rmtree, work, True)
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(work / "host")], check=True)
        (work / "principals").mkdir()
        (work / "principals" / user).write_text(f"sg-{self.public['server_it']}-{user}\n")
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

        operator = self.person("oleg", "operator", ("data_center", "plant"))
        run = self.run_op(operator, "memory", user=user).json()["run"]
        key, line = self.ecdsa_line()
        certificate = self.request("POST", f"/api/v1/operation-runs/{run['id']}/certificate", operator,
                                   {"public_key": line}).json()["certificates"]["server"]["certificate"]
        (work / "id").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                                    serialization.NoEncryption()))
        (work / "id").chmod(0o600)
        (work / "id-cert.pub").write_text(certificate + "\n")
        # The client asks for something else: the server runs the forced "free -m" all the same.
        done = subprocess.run(
            ["ssh", "-p", str(port), "-i", str(work / "id"), "-o", f"CertificateFile={work / 'id-cert.pub'}",
             "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=no", "-o", f"UserKnownHostsFile={work / 'kh'}",
             "-o", "BatchMode=yes", f"{user}@127.0.0.1", "echo NOT_FORCED"],
            check=False, capture_output=True, text=True, timeout=20)
        self.assertNotIn("NOT_FORCED", done.stdout)
        self.assertIn("Mem:", done.stdout)
