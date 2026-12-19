"""Updates: releases, plans, waves and the reports of agents, through the real API and database.

Signatures are not part of this: updates/tests. The catalog is filled directly,
as serverguard-update-fetch would do after checking it.
"""

import json
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest import mock

from tests import test_protected_operations as base

UPDATES = "/api/v1/updates"
MODULES = {"telemetry": "1.0.0", "security.users": "1.0.0"}


def release(component, version, product="agent", **fields):
    channel = "beta" if "beta" in version else "stable"
    release_id = f"{product}-{component.replace(':', '.')}-{version}"
    return {"release_id": release_id, "product": product, "component": component, "version": version, "channel": channel,
            "released_at": "2026-12-19T00:00:00Z", "source_commit": "a" * 40, "mandatory": False, "severity": "normal", "requires": {},
            "dependencies": [], "artifacts": [], "info": {"changelog": {"ru": [f"Что нового в {version}"]}}} | fields


def core(version, **fields):
    return release("core", version, provides={"module_api": 1, "modules": MODULES}, **fields)


def central(version, schema_from=("1.8.0",), kind="compatible"):
    return release("api", version, "central", migration={"schema_from": list(schema_from), "schema_to": "1.9.0", "class": kind, "expected_minutes": 2})


def catalog(*releases, revoked=(), **fields):
    manifests = {}
    for item in releases:
        manifest = manifests.setdefault(f"{item['product']}-{item['channel']}", {"releases": [], "revoked": []})
        manifest["releases"].append({"release": item, "published_at": "2026-12-19T00:00:00Z"})
    for release_id in revoked:
        manifests.setdefault("agent-stable", {"releases": [], "revoked": []})["revoked"].append(
            {"release_id": release_id, "reason": "x", "revoked_at": "2026-12-19T00:00:00Z"})
    return {"checked_at": 1.8e9, "expires": "2099-01-01T00:00:00Z", "error": None, "central_updater": "1.0.0", "manifests": manifests} | fields


class UpdatesTest(base.ProtectedOperationsTest):
    def setUp(self):
        super().setUp()
        import updates_api

        self.updates = updates_api
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.cache = Path(directory.name)
        patch = mock.patch.object(updates_api, "CACHE", self.cache)
        patch.start()
        self.addCleanup(patch.stop)

    # ------------------------------------------------------------------ help

    def offer_releases(self, *releases, **fields):
        content = catalog(*releases, **fields)
        (self.cache / "catalog.json").write_text(json.dumps(content), encoding="utf-8")
        with self.connect_app() as conn, conn.cursor() as cur:
            self.updates.store_catalog(cur, content)

    def beat(self, token, version="1.5.0", updater="1.0.0", modules=None, update=True):
        """A heartbeat. Returns the job in the answer."""
        state = {"configuration_version": 0, "modules": [], "interval_seconds": 5, "security_scan_interval": 15}
        if update:
            state["update"] = {"updater_version": updater, "set_id": "a" * 16, "previous_set_id": "b" * 16, "python": "3.12.3",
                               "openssl": "3.0.13", "modules": modules or MODULES}
        answer = self.post("/api/v1/agents/heartbeat", {"agent_version": version, "hostname": "h", "state": state}, token=token)
        self.assertEqual(answer.status_code, 200, answer.text)
        return answer.json().get("update")

    def report(self, token, job, status, code=None):
        answer = self.post("/api/v1/agents/update-status", {"job_id": job["job_id"], "status": status, "progress": 10, "error_code": code}, token=token)
        self.assertEqual(answer.status_code, 200, answer.text)
        return answer.json()["continue"]

    def finish(self, token, job, status="SUCCEEDED", code=None):
        self.assertTrue(self.report(token, job, "DOWNLOADING"))
        self.assertTrue(self.report(token, job, status, code))

    def servers(self, count):
        created = self.infrastructure(servers=count)
        for token in created["tokens"]:
            self.beat(token)
        return created

    def plan(self, token, zone=None, code=200, **fields):
        body = {"product": "agent", "release_ids": ["agent-core-1.6.0"], "soak_seconds": 0,
                "target": {"type": "network_zone", "ids": [zone]} if zone else None} | fields
        answer = self.post(UPDATES + "/plans", body, token=token, key=uuid.uuid4().hex)
        self.assertEqual(answer.status_code, code, answer.text)
        return answer.json()

    def start(self, token, plan, confirm=True):
        if confirm:
            self.confirm(token)
        return self.post(f"{UPDATES}/plans/{plan['plan']['id']}/start", token=token, key=uuid.uuid4().hex)

    def start_protected(self, token, plan, action="update.agents"):
        operation = self.operation(token, "update_plan", plan["plan"]["id"], action)
        self.assertEqual(self.approve(token, operation, None), "WAITING")
        self.wait_over(operation, 301)
        self.worker.run_once()
        return self.status(operation)

    def tick(self):
        self.scalar("SELECT sg_update_tick()")

    def shown(self, token, plan):
        return self.get(f"{UPDATES}/plans/{plan['plan']['id']}", token).json()["plan"]

    def control(self, token, plan, command, confirm=True):
        if confirm:
            self.confirm(token)
        return self.post(f"{UPDATES}/plans/{plan['plan']['id']}/{command}", {"reason": "Test"}, token=token, key=uuid.uuid4().hex)

    # ----------------------------------------------------------------- tests

    def test_one_agent(self):
        boss, place = self.token(), self.servers(1)
        agent = place["tokens"][0]
        self.offer_releases(core("1.6.0"))
        plan = self.plan(boss, place["network_zone"])
        self.assertEqual(plan["confirmation"], {"type": "password"})
        self.assertIsNone(self.beat(agent))  # a draft does nothing
        self.assertEqual(self.start(boss, plan, confirm=False).json()["code"], "confirmation_required")
        self.assertEqual(self.start(boss, plan).status_code, 200)
        job = self.beat(agent)
        self.assertEqual((job["kind"], job["channel"], job["release_ids"]), ("install", "stable", ["agent-core-1.6.0"]))
        self.assertEqual(set(job), {"job_id", "kind", "channel", "release_ids", "deadline"})
        self.assertEqual(self.beat(agent)["job_id"], job["job_id"])  # until it is taken
        self.finish(agent, job)
        self.assertFalse(self.report(agent, job, "DOWNLOADING"))  # late reports change nothing
        self.tick()
        self.assertEqual(self.shown(boss, plan)["status"], "COMPLETED")
        self.beat(agent, "1.6.0")
        self.assertEqual(self.plan(boss, place["network_zone"], code=409)["code"], "no_servers")

    def test_waves_and_failures(self):
        boss, place = self.token(), self.servers(10)
        self.offer_releases(core("1.6.0"))
        plan = self.plan(boss, place["network_zone"])
        self.assertEqual(sorted(job["wave"] for job in plan["plan"]["jobs"]), [0, 1, 1, 1, 1, 2, 2, 2, 2, 2])
        self.assertEqual(self.start(boss, plan).json()["code"], "protected_operation_required")
        self.assertEqual(self.start_protected(boss, plan), "EXECUTED")

        def offers():
            self.tick()
            return {token: job for token in place["tokens"] if (job := self.beat(token))}

        first = offers()
        self.assertEqual(len(first), 1)
        for token, job in first.items():
            self.finish(token, job, "ROLLED_BACK", "health_timeout")
        self.assertEqual(offers(), {})
        self.assertEqual((self.shown(boss, plan)["status"], self.shown(boss, plan)["reason"]), ("PAUSED", "failures"))
        self.assertEqual(self.scalar("SELECT COUNT(*) FROM security_events WHERE event_type='update_paused'"), 1)
        self.assertEqual(self.control(boss, plan, "resume").status_code, 200)
        second = {}
        for _ in range(4):
            second = second or offers()
        self.assertEqual(len(second), 4)
        for token, job in second.items():
            self.finish(token, job)
        third = {}
        for _ in range(4):
            third = third or offers()
        self.assertEqual(len(third), 5)
        answer = self.control(boss, plan, "cancel")
        self.assertEqual(answer.json()["plan"]["status"], "CANCELLED")
        self.assertFalse(self.report(next(iter(third)), next(iter(third.values())), "DOWNLOADING"))

    def test_who_may(self):
        place = self.servers(2)
        self.offer_releases(core("1.6.0"), central("1.9.0"))
        olga = self.token("olga")
        self.assertEqual(self.plan(olga, place["network_zone"], code=403)["code"], "not_permitted")
        self.assertEqual(self.get(UPDATES + "/servers", olga).json()["servers"], [])
        self.sql("INSERT INTO admin_access_grants (user_id, scope_type, target_id) VALUES (%s,'server',%s)", self.users["olga"][0], place["ids"]["server_id"])
        self.assertEqual(len(self.get(UPDATES + "/servers", olga).json()["servers"]), 1)
        self.assertFalse(self.get(UPDATES + "/overview", olga).json()["can_manage"])
        self.assertEqual(self.get(UPDATES + "/desktop-policy", olga).json()["channel"], "stable")
        self.assertEqual(self.client.get(UPDATES + "/desktop-policy").status_code, 401)
        for path in ("/overview", "/plans", "/servers"):
            self.assertEqual(self.client.get(UPDATES + path).status_code, 401)

    def test_api_cannot_go_around_the_functions(self):
        import psycopg

        for statement in ("INSERT INTO update_plans (organization_id) VALUES (1)", "UPDATE update_jobs SET status='QUEUED'", "UPDATE update_settings SET agent_channel='beta'",
                          "UPDATE update_releases SET release='{}'", "DELETE FROM update_job_events", "SELECT sg_update_claim_central()",
                          "SELECT sg_update_report_central(gen_random_uuid(), 'SUCCEEDED', '', '')", "SELECT sg_audit_update_job(1, 'x', '', '')"):
            with self.subTest(statement), self.connect_app() as conn, self.assertRaises(psycopg.errors.InsufficientPrivilege):
                conn.execute(statement)

    def test_changed_plan_is_not_carried_out(self):
        boss, place = self.token(), self.servers(3)
        self.offer_releases(core("1.6.0"))
        plan = self.plan(boss, place["network_zone"])
        operation = self.operation(boss, "update_plan", plan["plan"]["id"], "update.agents")
        self.approve(boss, operation, None)
        self.wait_over(operation, 301)
        self.offer_releases(core("1.6.0"), revoked=["agent-core-1.6.0"])
        self.worker.run_once()
        self.assertTrue(self.status(operation).startswith("FAILED"), self.status(operation))
        self.tick()
        self.assertIsNone(self.beat(place["tokens"][0]))
        self.assertEqual(self.plan(boss, place["network_zone"], code=409)["code"], "release_unavailable")

    def test_unsuitable_agents(self):
        boss, place = self.token(), self.infrastructure(servers=4)
        old, missing, newer, good = place["tokens"]
        self.beat(old, "1.4.0", update=False)
        self.beat(missing, updater="0.9.0")
        self.beat(newer, "1.7.0")
        self.beat(good)
        self.offer_releases(core("1.6.0", requires={"updater": "1.0.0", "python": "3.10"}))
        plan = self.plan(boss, place["network_zone"])
        self.assertEqual(sorted(item["reason"] for item in plan["skipped"]), ["agent_too_old", "incompatible", "newer_installed"])
        self.assertEqual(len(plan["plan"]["jobs"]), 1)

    def test_emergency_stop_and_silence(self):
        boss, place = self.token(), self.servers(1)
        agent = place["tokens"][0]
        self.offer_releases(core("1.6.0"))
        plan = self.plan(boss, place["network_zone"])
        self.start(boss, plan)
        self.sql("UPDATE protected_settings SET execution_enabled=FALSE")
        self.assertIsNone(self.beat(agent))
        self.sql("UPDATE protected_settings SET execution_enabled=TRUE")
        job = self.beat(agent)
        self.report(agent, job, "INSTALLING")
        self.sql("UPDATE update_jobs SET updated_at=NOW() - INTERVAL '1 hour'")
        self.tick()
        self.assertEqual(self.shown(boss, plan)["jobs"][0]["error"], "timeout")
        self.assertTrue(self.report(agent, job, "SUCCEEDED"))  # the truth is still welcome
        self.assertEqual(self.shown(boss, plan)["jobs"][0]["status"], "SUCCEEDED")

    def test_controller_and_its_servers_do_not_go_together(self):
        boss, place = self.token(), self.servers(3)
        self.offer_releases(core("1.6.0"))
        controller = place["ids"]["server_id"]
        self.sql("UPDATE servers SET metadata=jsonb_build_object('connection', jsonb_build_object('parent', %s::text)) WHERE id <> %s", str(controller), controller)
        plan = self.plan(boss, place["network_zone"], waves=[{"percent": 100}])
        self.assertEqual(self.start_protected(boss, plan), "EXECUTED")
        self.tick()
        jobs = [self.beat(token) for token in place["tokens"]]
        self.assertIsNotNone(jobs[0])
        self.assertEqual(jobs[1:], [None, None])
        self.finish(place["tokens"][0], jobs[0])
        self.assertIsNotNone(self.beat(place["tokens"][1]))

    def test_foreign_job_and_files(self):
        boss, place = self.token(), self.servers(2)
        self.offer_releases(core("1.6.0"))
        plan = self.plan(boss, place["network_zone"], waves=[{"percent": 100}])
        self.start_protected(boss, plan)
        self.tick()
        job = self.beat(place["tokens"][0])
        answer = self.post("/api/v1/agents/update-status", {"job_id": job["job_id"], "status": "FAILED"}, token=place["tokens"][1])
        self.assertEqual(answer.status_code, 404)
        (self.cache / "repository/metadata").mkdir(parents=True)
        (self.cache / "repository/metadata/timestamp.json").write_bytes(b"data")
        get = lambda path, token: self.client.get("/api/v1/agents/updates/" + path, headers={"Authorization": "Bearer " + token})
        self.assertEqual(get("metadata/timestamp.json", place["tokens"][0]).content, b"data")
        self.assertEqual(get("metadata/timestamp.json", "x" * 40).status_code, 401)
        for path in ("metadata/../../catalog.json", "targets/../../catalog.json", "targets/central/" + "a" * 64 + ".stable.json", "other/x"):
            with self.subTest(path):
                self.assertIn(get(path, place["tokens"][0]).status_code, (404, 422))

    def test_central(self):
        boss = self.token()
        body = {"product": "central", "release_ids": ["central-api-1.9.0"], "target": None}
        self.offer_releases(central("1.9.0"), central_updater=None)
        self.assertEqual(self.plan(boss, code=409, **body)["code"], "updater_missing")
        self.offer_releases(central("1.9.0"), central("1.10.0", schema_from=("1.9.0",)))
        self.assertEqual(self.plan(boss, code=409, **body | {"release_ids": ["central-api-1.10.0"]})["code"], "incompatible")
        plan = self.plan(boss, **body)
        self.assertEqual(plan["confirmation"]["action"], "update.central")
        self.assertEqual(self.scalar("SELECT sg_update_claim_central()"), None)
        self.assertEqual(self.start_protected(boss, plan, "update.central"), "EXECUTED")
        order = self.scalar("SELECT sg_update_claim_central()")
        self.assertEqual((order["release_ids"], order["busy"]), (["central-api-1.9.0"], []))
        self.assertEqual(self.control(boss, plan, "cancel").json()["code"], "busy")
        self.sql("SELECT sg_update_report_central(%s::uuid,'ROLLED_BACK','health_timeout','x')", order["job_id"])
        self.assertEqual((self.shown(boss, plan)["status"], self.shown(boss, plan)["reason"]), ("FAILED", "health_timeout"))

    def test_settings(self):
        boss = self.token()
        values = {"central_channel": "stable", "agent_channel": "beta", "desktop_channel": "stable", "desktop_pinned_version": "1.3.0", "desktop_minimum_version": None}
        put = lambda body: self.client.put(UPDATES + "/settings", json=body, headers={"Authorization": "Bearer " + boss, "Idempotency-Key": uuid.uuid4().hex})
        self.assertEqual(put(values).json()["code"], "confirmation_required")
        self.confirm(boss)
        self.assertEqual(put(values).json()["settings"], values)
        self.assertEqual(put(values | {"desktop_pinned_version": "latest"}).status_code, 422)
        self.assertEqual(self.get(UPDATES + "/desktop-policy", boss).json()["pinned_version"], "1.3.0")


def fill(test, places) -> None:
    """Something to look at for tests/desktop_central.py."""
    import updates_api

    updates_api.CACHE = Path(tempfile.mkdtemp(prefix="sg-updates-"))
    (updates_api.CACHE / "catalog.json").write_text(json.dumps(catalog(
        core("1.5.0"), core("1.6.0"), release("module:telemetry", "1.1.0", module={"name": "telemetry", "module_api": 1, "state_reversible": True},
                                              dependencies=[{"component": "core", "range": ">=1.5.0,<2.0.0"}]), central("1.9.0"))), encoding="utf-8")
    for place in places:
        for number, token in enumerate(place["tokens"]):
            UpdatesTest.beat(test, token, "1.4.0" if number == 1 else "1.5.0", update=number != 1)


def load_tests(loader, suite, pattern):
    """Without the tests of the base class."""
    return unittest.TestSuite(UpdatesTest(name) for name in vars(UpdatesTest) if name.startswith("test_"))


if __name__ == "__main__":
    unittest.main()
