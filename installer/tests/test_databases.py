"""Databases of stage 10: the registry below a server, discovery from runs,
access on the level of a database, reading queries only."""

import pytest

from tests.test_ssh_bastions import SshCaTestBase

pytestmark = [pytest.mark.integration, pytest.mark.security]


class DatabaseTest(SshCaTestBase):
    def setUp(self):
        super().setUp()
        self.custom_role("dba", ["infrastructure.view", "databases.view", "databases.manage", "databases.query.read",
                                 "servers.operations.view"])
        self.token = self.with_role("dora", "dba", ("network_zone", "zone_it"))
        self.confirm(self.token)

    def register(self, server="server_it"):
        return self.request("POST", "/api/v1/databases", self.token,
                            {"server": self.public[server], "name": "main postgres"})

    def run_op(self, operation, **parameters):
        return self.request("POST", f"/api/v1/servers/{self.public['server_it']}/operations", self.token,
                            {"operation": operation, "login_user": "deploy", "parameters": parameters})

    def finish(self, run, output):
        return self.request("POST", f"/api/v1/operation-runs/{run['id']}/result", self.token,
                            {"exit_code": 0, "output": output}).json()

    def discovered(self):
        self.assertEqual(self.register().status_code, 200)
        listed = self.run_op("db_list").json()["run"]
        self.assertIn("sudo -n -u postgres sh -c", listed["command"])
        self.assertEqual(self.finish(listed, "app\npostgres\n'; drop\n")["discovered"], 2)
        schemas = self.run_op("db_schemas", database="app").json()["run"]
        self.assertEqual(self.finish(schemas, "information_schema\npg_catalog\npublic\nsales\n")["discovered"], 2)
        return {d["name"]: d for d in self.get("/api/v1/databases", self.token).json()["databases"][0]["databases"]}

    def test_registry_and_discovery(self):
        self.assertEqual(self.register("server_x").status_code, 404)
        databases = self.discovered()
        self.assertEqual(set(databases), {"app", "postgres"})
        self.assertEqual({s["name"] for s in databases["app"]["schemas"]}, {"public", "sales"})
        self.assertTrue(databases["app"]["can_read"])
        self.assertFalse(databases["app"]["can_restore"])
        operator = self.person("oleg", "operator", ("data_center", "plant"))
        self.assertEqual(self.get("/api/v1/databases", operator).json()["databases"][0]["databases"][0]["can_read"],
                         False)  # system roles only look (databases.view)

    def test_deny_on_one_database(self):
        databases = self.discovered()
        denied = self.bind("dora", scope_type="database", target_id=databases["postgres"]["id"], effect="deny")
        self.assertEqual(denied.status_code, 200, denied.text)
        visible = {d["name"] for d in self.get("/api/v1/databases", self.token).json()["databases"][0]["databases"]}
        self.assertEqual(visible, {"app"})
        self.assertEqual(self.run_op("db_query_read", database="postgres", query="SELECT 1").json()["code"], "scope_denied")
        allowed = self.run_op("db_query_read", database="app", query="SELECT count(*) FROM sales.orders")
        self.assertEqual(allowed.status_code, 200, allowed.text)
        run = allowed.json()["run"]
        self.assertIn("default_transaction_read_only=on", run["command"])
        self.assertIn("-f -", run["command"])
        self.assertEqual(run["stdin"], "SELECT count(*) FROM sales.orders;\n")
        self.assertNotIn("orders", run["command"])  # the query goes to standard input, not into the command

    def test_only_reading_queries(self):
        self.discovered()
        for query in ("SELECT 1; DROP TABLE x", "DELETE FROM x", "WITH x AS (DELETE FROM y RETURNING *) SELECT 1",
                      "SELECT 1 /* */; COMMIT", "", "SET ROLE postgres"):
            with self.subTest(query=query):
                self.assertEqual(self.run_op("db_query_read", database="app", query=query).json()["code"],
                                 "invalid_parameters")
        self.assertEqual(self.run_op("db_query_read", database="app; rm", query="SELECT 1").json()["code"],
                         "invalid_parameters")

    def test_backup_needs_the_password_and_restore_a_second_person(self):
        self.discovered()
        backup = self.run_op("db_backup", database="app")
        self.assertEqual(backup.status_code, 200, backup.text)
        self.assertIn("pg_dump -Fp app", backup.json()["run"]["command"])
        self.custom_role("db_restorer", ["infrastructure.view", "databases.view", "databases.restore"])
        restorer = self.with_role("rex", "db_restorer", ("network_zone", "zone_it"))
        self.confirm(restorer)
        restore = self.request("POST", f"/api/v1/servers/{self.public['server_it']}/operations", restorer,
                               {"operation": "db_restore", "login_user": "deploy",
                                "parameters": {"database": "app", "file": "/var/backups/serverguard/app-1.sql.gz"}})
        self.assertEqual(restore.json()["run"]["status"], "pending_approval")
        outside = self.request("POST", f"/api/v1/servers/{self.public['server_it']}/operations", restorer,
                               {"operation": "db_restore", "login_user": "deploy",
                                "parameters": {"database": "app", "file": "/etc/shadow"}})
        self.assertEqual(outside.json()["code"], "invalid_parameters")
