"""Retention: temporary records expire after 7 days, important events stay.

Needs SERVERGUARD_TEST_DSN.
"""

import unittest
import uuid

from tests.central import CentralTest

ROUTINE = (("ssh_login_success", "info"), ("ssh_login_failed", "low"), ("port_closed", "info"))
IMPORTANT = (
    ("ssh_login_failed", "medium"),  # looks like guessing a password
    ("reverse_shell", "critical"),
    ("server_lost", "high"),
    ("server_back", "info"),
    ("agent_settings_changed", "info"),
    ("something_new", "info"),  # an unknown type is never removed by mistake
)


class RetentionTest(CentralTest):
    def setUp(self):
        super().setUp()
        with self.connect() as conn:
            conn.execute("TRUNCATE purged_event_ids")
            conn.execute("UPDATE retention_policies SET keep_days=NULL WHERE data_class='important_events'")

    def add(self, kind, severity, age, source="agent", occurred=None):
        public_id = uuid.uuid4()
        with self.connect() as conn:
            conn.execute(
                """INSERT INTO security_events
                   (public_id, event_type, severity, source, title, received_at, occurred_at)
                   VALUES (%s,%s,%s,%s,'t',NOW() - %s::interval,NOW() - %s::interval)""",
                (public_id, kind, severity, source, age, occurred or age),
            )
        return public_id

    def clean(self):
        with self.connect_app() as conn:
            return conn.execute("SELECT sg_apply_retention()").fetchone()[0]

    def kept(self):
        with self.connect() as conn:
            return {row[0] for row in conn.execute("SELECT public_id FROM security_events")}

    def test_routine_events_expire_and_important_ones_stay(self):
        old = [self.add(kind, severity, "8 days") for kind, severity in ROUTINE]
        young = [self.add(kind, severity, "6 days") for kind, severity in ROUTINE]
        important = [self.add(kind, severity, "2 years") for kind, severity in IMPORTANT]
        self.assertEqual(self.clean(), len(old))
        self.assertEqual(self.kept(), set(young + important))
        self.assertEqual(self.clean(), 0)

    def test_nothing_temporary_outlives_seven_days(self):
        # The next round comes an hour later: what would expire before it goes now.
        self.add("port_closed", "info", "6 days 23 hours 30 minutes")
        young = self.add("port_closed", "info", "6 days 22 hours")
        self.assertEqual(self.clean(), 1)
        self.assertEqual(self.kept(), {young})

    def test_age_is_counted_from_the_arrival(self):
        late = self.add("port_closed", "info", "1 minute", occurred="30 days")
        self.add("port_closed", "info", "8 days", occurred="-30 days")  # a clock far ahead
        self.clean()
        self.assertEqual(self.kept(), {late})

    def test_important_events_have_their_own_limit(self):
        old = self.add("reverse_shell", "critical", "40 days")
        young = self.add("reverse_shell", "critical", "20 days")
        self.clean()
        self.assertEqual(self.kept(), {old, young})
        with self.connect() as conn:
            conn.execute("UPDATE retention_policies SET keep_days=30 WHERE data_class='important_events'")
        self.clean()
        self.assertEqual(self.kept(), {young})

    def test_limits_cannot_be_loosened_or_changed_by_the_api(self):
        import psycopg

        for statement in (
            "UPDATE retention_policies SET keep_days=8 WHERE data_class='routine_events'",
            "UPDATE retention_policies SET keep_days=NULL WHERE data_class='telemetry'",
            "UPDATE retention_policies SET keep_days=1 WHERE data_class='important_events'",
            "UPDATE retention_policies SET keep_days=30 WHERE data_class='audit'",
        ):
            with self.subTest(statement), self.assertRaises(psycopg.errors.CheckViolation), self.connect() as conn:
                conn.execute(statement)
        for statement in ("UPDATE retention_policies SET keep_days=1", "DELETE FROM security_events"):
            with (
                self.subTest(statement),
                self.assertRaises(psycopg.errors.InsufficientPrivilege),
                self.connect_app() as conn,
            ):
                conn.execute(statement)

    def test_removed_event_does_not_come_back(self):
        token = self.infrastructure_with_agent()
        event = {"event_id": str(uuid.uuid4()), "event_type": "ssh_login_success", "detected_at": 1_700_000_000}

        def send():
            answer = self.client.post(
                "/api/v1/agents/security-events",
                json={"events": [event]},
                headers={"Authorization": "Bearer " + token},
            )
            self.assertEqual(answer.status_code, 200, answer.text)
            return answer.json()["stored"]

        self.assertEqual((send(), send()), (1, 0))
        with self.connect() as conn:
            conn.execute("UPDATE security_events SET received_at=NOW() - INTERVAL '8 days'")
        self.clean()
        self.assertEqual(send(), 0)
        self.assertEqual(self.kept(), set())

    def test_heartbeats_expire(self):
        self.infrastructure_with_agent()
        with self.connect() as conn:
            for age in ("8 days", "6 days"):
                conn.execute(
                    """INSERT INTO server_agent_heartbeats (agent_id, received_at)
                       SELECT id, NOW() - %s::interval FROM server_agents""",
                    (age,),
                )
        self.assertEqual(self.clean(), 1)

    def test_worker_cleans_up(self):
        from protected_operations import OperationWorker

        self.add("port_closed", "info", "8 days")
        OperationWorker(self.connect_app).run_once()
        self.assertEqual(self.kept(), set())

    def infrastructure_with_agent(self) -> str:
        """A server whose agent has the returned token."""
        token = "retention" * 6
        self.tree(self.main_organization(), agent_token=token)
        return token


if __name__ == "__main__":
    unittest.main()
