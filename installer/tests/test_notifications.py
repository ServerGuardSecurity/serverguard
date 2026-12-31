"""Notification rules; no database needed, only the API packages.

    cd installer && python3 -m unittest discover -s tests -t .

The SQL is checked on Central itself by ``migrate.py --check``.
"""

import sys
import unittest
from datetime import datetime, timedelta, UTC
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "fastapi"))
try:
    import notifications as n
except ImportError:  # fastapi or psycopg is not installed
    n = None

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)


def event(kind="ssh_login_failed", level="medium", server=1, **values):
    return n.Event(
        **{
            "id": 1,
            "type": kind,
            "level": level,
            "category": n.category_of(kind),
            "source": "agent",
            "title": kind,
            "occurred_at": NOW,
            "server_id": server,
            "server": f"p{server}" if server else None,
            "zone": 7,
            **values,
        }
    )


def user(servers=None, categories=None, view=True, **preferences):
    """A user with access to everything or only to the given servers."""
    access = SimpleNamespace(
        full=servers is None, can=lambda action: view, server_ok=lambda i: servers is None or i in servers
    )
    return n.Recipient(
        id=1,
        username="u",
        access=access,
        categories=set(categories or n.CATEGORIES),
        preferences=n.Preferences(**preferences),
    )


@unittest.skipUnless(n, "fastapi and psycopg are not installed")
class RecipientsTest(unittest.TestCase):
    def decide(self, recipient, item, now=NOW, **policy):
        return n.decide(recipient, item, n.Policy(**policy), now)

    def test_rights_come_before_everything(self):
        critical = event("server_lost", "critical")
        self.assertEqual(self.decide(user(servers={1}), critical), (True, "pending"))
        self.assertEqual(self.decide(user(servers={2}), critical), (False, None))
        self.assertEqual(self.decide(user(view=False), critical), (False, None))
        # Events without a server are only for users who see everything.
        self.assertEqual(self.decide(user(servers={1}), event("login_failed", "critical", None)), (False, None))
        # 1.19.0: a Viewer is told about the security of its own servers, never about administration.
        viewer = user(servers={1}, categories=n.VIEWER_CATEGORIES)
        self.assertEqual(self.decide(viewer, event("ssh_key_added", "critical")), (True, "pending"))
        self.assertEqual(self.decide(user(servers={2}, categories=n.VIEWER_CATEGORIES),
                                     event("ssh_key_added", "critical")), (False, None))
        self.assertEqual(self.decide(viewer, event("administrator_created", "critical")), (False, None))
        self.assertEqual(self.decide(viewer, critical), (True, "pending"))

    def test_mandatory_critical_cannot_be_switched_off(self):
        silent = user(
            in_app=False,
            push=False,
            categories=[],
            levels=[],
            all_servers=False,
            quiet=True,
            quiet_from="00:00",
            quiet_to="23:59",
        )
        item = event("controller_lost", "critical")
        self.assertEqual(self.decide(silent, item), (True, "pending"))
        self.assertEqual(self.decide(silent, item, mandatory_critical=False), (False, None))
        self.assertEqual(self.decide(silent, item, mandatory_categories=["security"]), (False, None))
        self.assertEqual(self.decide(silent, event("controller_lost", "high")), (False, None))

    def test_personal_settings(self):
        self.assertEqual(self.decide(user(), event(level="high")), (True, "pending"))
        self.assertEqual(self.decide(user(), event(level="medium")), (True, None))
        self.assertEqual(self.decide(user(levels=["high"]), event(level="medium")), (False, None))
        self.assertEqual(self.decide(user(in_app=False), event(level="high")), (False, "pending"))
        self.assertEqual(self.decide(user(push=False), event(level="high")), (True, None))

        chosen = user(all_servers=False)
        chosen.preferences.servers, chosen.preferences.groups = ["p1"], ["g2"]
        self.assertTrue(self.decide(chosen, event(server=1))[0])
        self.assertTrue(self.decide(chosen, event(server=5, group="g2"))[0])
        self.assertFalse(self.decide(chosen, event(server=5, group="g3"))[0])

    def test_quiet_hours(self):
        night = user(quiet=True, quiet_from="22:00", quiet_to="07:00")
        for hour, push in ((21, "pending"), (22, "suppressed"), (3, "suppressed"), (7, "pending")):
            self.assertEqual(self.decide(night, event(level="high"), NOW.replace(hour=hour)), (True, push), hour)
        day = n.Preferences(quiet=True, quiet_from="09:00", quiet_to="10:00")
        self.assertTrue(n.is_quiet(day, NOW.replace(hour=9)))
        self.assertFalse(n.is_quiet(day, NOW.replace(hour=10)))
        self.assertFalse(n.is_quiet(day.model_copy(update={"quiet": False}), NOW.replace(hour=9)))


@unittest.skipUnless(n, "fastapi and psycopg are not installed")
class GroupingTest(unittest.TestCase):
    def test_lost_servers_join_their_controller(self):
        controller = event("controller_lost", "critical", 10)
        self.assertEqual(n.group_keys(controller), ["controller_lost:10"])
        self.assertEqual(n.group_keys(event("server_lost", server=1, controller=10))[0], "controller_lost:10")
        # Without a lost controller the servers of one zone stay together.
        alone = [n.group_keys(event("server_lost", server=i, controller=c))[-1] for i, c in ((1, 10), (2, 11))]
        self.assertEqual(alone[0], alone[1])
        # Parent 0 is Central itself.
        self.assertEqual(n.group_keys(event("server_lost", server=1, controller=0)), ["server_lost:zone:7"])

    def test_other_events(self):
        self.assertNotEqual(n.group_keys(event(server=1)), n.group_keys(event(server=2)))
        first, second = (event("login_failed", server=None, details={"username": name}) for name in ("a", "b"))
        self.assertNotEqual(n.group_keys(first), n.group_keys(second))

    def test_levels(self):
        self.assertEqual(n.level_of("info", "server_back", "normal"), "low")
        self.assertEqual(n.level_of("high", "server_lost", "critical"), "critical")
        self.assertEqual(n.level_of("high", "disk_high", "critical"), "high")


@unittest.skipUnless(n, "fastapi and psycopg are not installed")
class DigestTest(unittest.TestCase):
    def test_interval(self):
        preferences = n.Preferences(digest="interval", digest_hours=4)
        self.assertFalse(n.digest_due(preferences, NOW - timedelta(hours=3), NOW))
        self.assertTrue(n.digest_due(preferences, NOW - timedelta(hours=4), NOW))
        self.assertFalse(n.digest_due(n.Preferences(), NOW - timedelta(days=9), NOW))

    def test_daily_comes_once_a_day(self):
        preferences = n.Preferences(digest="daily", digest_time="09:00")
        morning = NOW.replace(hour=9)
        self.assertFalse(n.digest_due(preferences, morning, NOW))
        self.assertTrue(n.digest_due(preferences, morning - timedelta(minutes=1), NOW))
        # Before 09:00 the summary of yesterday counts.
        self.assertFalse(n.digest_due(preferences, morning - timedelta(hours=20), morning - timedelta(hours=1)))


@unittest.skipUnless(n, "fastapi and psycopg are not installed")
class HealthTest(unittest.TestCase):
    def run_values(self, values, **fixed):
        """Feed values one minute apart; returns the event types of each step."""
        state, result = {}, []
        for minute, value in enumerate(values):
            arguments = {"disk": None, "memory": None, "failed_modules": {}, **fixed, **value}
            state, events = n.check_health(state, policy=n.Policy(), now=minute * 60.0, **arguments)
            result.append([item[0] for item in events])
        return result

    def test_disk_reports_changes_once(self):
        steps = self.run_values([{"disk": v} for v in (50, 91, 92, 88, 96, 94, 91, 80, 96)])
        self.assertEqual(steps, [[], ["disk_high"], [], [], ["disk_critical"], [], [], ["disk_ok"], ["disk_critical"]])

    def test_memory_needs_time(self):
        steps = self.run_values([{"memory": v} for v in [97] * 5 + [50] + [97] * 11 + [92, 80]])
        self.assertEqual([i for i, types in enumerate(steps) if types], [16, 18])
        self.assertEqual((steps[16], steps[18]), (["memory_high"], ["memory_ok"]))

    def test_modules(self):
        broken = {"failed_modules": {"ssh": "no file"}}
        steps = self.run_values([{}, broken, broken, {}, {}])
        self.assertEqual(steps, [[], ["agent_module_failed"], [], ["agent_module_ok"], []])

    def test_missing_values(self):
        self.assertIsNone(n.percent({}))
        self.assertIsNone(n.percent({"used_bytes": 1, "total_bytes": 0}))
        self.assertEqual(n.percent({"used_bytes": 1, "total_bytes": 4}), 25)


if __name__ == "__main__":
    unittest.main()
