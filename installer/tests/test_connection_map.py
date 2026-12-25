"""Controller hierarchy tests; no database needed, only the API packages.

cd installer && python3 -m unittest discover -s tests -t .
"""

import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "fastapi"))
try:
    import connection_map as cm
except ImportError:  # fastapi or psycopg is not installed
    cm = None


def node(number, zone=1, **values):
    return cm.Node(
        **{
            "id": number,
            "public_id": f"p{number}",
            "name": f"s{number}",
            "zone": zone,
            "address": f"10.0.{zone}.{number}",
            "last_heartbeat": 1.0,
            "checking": True,
            **values,
        }
    )


def store(nodes, parents):
    for item in nodes:
        item.connection["parent"] = parents[item.id]


@unittest.skipUnless(cm, "fastapi and psycopg are not installed")
class TreeTest(unittest.TestCase):
    def check(self, nodes, parents, settings):
        children = cm.children_of(parents)
        self.assertEqual(set(parents), {n.id for n in nodes})
        for parent, below in children.items():
            limit = settings.central_limit if parent == cm.CENTRAL else settings.controller_limit
            self.assertLessEqual(len(below), limit)
        for current in parents:  # everything leads to Central
            for _ in range(len(parents) + 1):
                current = parents.get(current, cm.CENTRAL)
            self.assertEqual(current, cm.CENTRAL)
        return children

    def test_controller_count_follows_the_formula(self):
        for central, limit in ((5, 3), (1, 1), (2, 4)):
            settings = cm.MapSettings(central_limit=central, controller_limit=limit)
            for count in range(1, 70):
                nodes = [node(i) for i in range(1, count + 1)]
                children = self.check(nodes, cm.build_tree(nodes, settings), settings)
                controllers = len([p for p in children if p != cm.CENTRAL])
                # A last controller without servers yet is shown as a server.
                self.assertIn(cm.controllers_needed(count, central, limit) - controllers, (0, 1), (central, count))
        self.assertEqual([cm.controllers_needed(n, 5, 3) for n in (4, 20, 21, 24)], [1, 5, 6, 7])

    def test_new_server_does_not_move_the_others(self):
        settings = cm.MapSettings()
        nodes = []
        for number in range(1, 40):
            before = {n.id: n.connection["parent"] for n in nodes}
            nodes.append(node(number, zone=number % 3))
            parents = cm.build_tree(nodes, settings)
            self.assertEqual({k: parents[k] for k in before}, before)
            store(nodes, parents)
        self.check(nodes, parents, settings)

    def test_servers_stay_in_their_network(self):
        nodes = [node(i, zone=1 + i % 2) for i in range(1, 9)]
        parents = cm.build_tree(nodes, cm.MapSettings())
        by_id = {n.id: n for n in nodes}
        for child, parent in parents.items():
            if parent != cm.CENTRAL:
                self.assertEqual(by_id[child].zone, by_id[parent].zone)

    def test_deleted_controller_and_lower_limits(self):
        settings = cm.MapSettings()
        nodes = [node(i) for i in range(1, 31)]
        store(nodes, cm.build_tree(nodes, settings))
        left = [n for n in nodes if n.id not in (1, 6)]
        self.check(left, cm.build_tree(left, settings), settings)
        tight = cm.MapSettings(central_limit=2, controller_limit=2)
        self.check(nodes, cm.build_tree(nodes, tight), tight)

    def test_damaged_places_are_repaired(self):
        nodes = [node(i) for i in range(1, 6)]
        for item, parent in zip(nodes, (2, 1, 3, 99, 0), strict=True):  # loop, itself, missing, Central
            item.connection["parent"] = parent
        self.check(nodes, cm.build_tree(nodes, cm.MapSettings()), cm.MapSettings())

    def test_server_without_agent_is_not_a_controller(self):
        nodes = [node(1, last_heartbeat=None), node(2), node(3)]
        self.assertEqual(cm.build_tree(nodes, cm.MapSettings()), {2: 0, 3: 2, 1: 2})

    def test_backup_takes_the_place_of_a_failed_controller(self):
        nodes = {i: node(i) for i in range(1, 8)}
        parents = {1: 0, 2: 1, 3: 1, 4: 1, 5: 2, 6: 2, 7: 2}
        children = cm.children_of(parents)
        nodes[1].offline = True
        self.assertEqual(cm.choose_backup(1, nodes, parents, children), 3)  # has no servers of its own
        nodes[1].connection["failover"] = 3
        self.assertEqual(cm.effective_parents(nodes, parents), {1: 0, 3: 0, 2: 3, 4: 3, 5: 2, 6: 2, 7: 2})
        # Two levels fail at once: both the controller and its backup.
        nodes[1].connection["failover"] = 2
        nodes[2].connection["failover"] = 5
        self.assertEqual(cm.effective_parents(nodes, parents), {1: 0, 2: 0, 3: 2, 4: 2, 5: 0, 6: 5, 7: 5})

    def test_link_states(self):
        controller, server = node(1), node(2)
        state = lambda: cm.link_state(controller, server)
        self.assertEqual(state(), ("unknown", "not_checked_yet"))
        controller.checks = {"p2": {"ok": True, "ever": True}}
        self.assertEqual(state(), ("ok", "ping_ok"))
        server.offline = True
        self.assertEqual(state(), ("lost", "agent_silent_ping_ok"))
        server.offline = False
        controller.checks = {"p2": {"ok": False, "ever": True}}
        self.assertEqual(state(), ("warning", "ping_failed"))
        controller.checks = {"p2": {"ok": False, "ever": False}}
        self.assertEqual(state(), ("unknown", "ping_never_worked"))
        server.address = "127.0.0.1"
        self.assertEqual(state(), ("unknown", "address_not_reachable"))
        controller.offline = True
        self.assertEqual(state(), ("warning", "controller_lost"))
        self.assertEqual(cm.link_state(None, server), ("ok", "agent_reports"))
        server.last_heartbeat = None
        self.assertEqual(cm.link_state(None, server), ("unknown", "no_agent"))

    def test_private_address_is_checked_only_inside_its_network(self):
        self.assertTrue(cm.can_check(node(1), node(2)))
        self.assertFalse(cm.can_check(node(1), node(2, zone=2)))
        self.assertTrue(cm.can_check(node(1), node(2, zone=2, address="8.8.8.8")))
        self.assertFalse(cm.can_check(node(1), node(2, address=None)))

    def test_map_hides_servers_outside_the_scope(self):
        nodes = [node(i) for i in range(1, 6)]
        shown = cm.describe_map(nodes, cm.MapSettings(), lambda server: server == 2)
        self.assertEqual(
            [(n["id"], n["parent"], n["hidden"], n["name"]) for n in shown],
            [("hidden-1", "central", True, ""), ("p2", "hidden-1", False, "s2")],
        )


@unittest.skipUnless(cm, "fastapi and psycopg are not installed")
class SweepTest(unittest.TestCase):
    """One controller with three servers goes away and comes back."""

    def setUp(self):
        self.nodes = [node(i) for i in range(1, 5)]
        self.now = 1000.0
        self.events = []
        for name, value in (
            ("load_settings", lambda cur: cm.MapSettings()),
            ("load_nodes", lambda cur, settings, uptime: (self.nodes, self.now)),
            ("add_event", lambda cur, n, kind, *rest: self.events.append((n.id, kind))),
        ):
            patch = mock.patch.object(cm, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        self.map = cm.ConnectionMap(mock.MagicMock())

    def sweep(self, seconds=0):
        self.now += seconds
        self.events.clear()
        self.map.sweep()
        return list(self.events)

    def watched(self):
        return {
            controller: sorted(t["id"] for t in targets) for controller, (_, targets) in self.map.watch_lists.items()
        }

    def shown(self):
        return {
            n["id"]: (n["parent"], n["role"], n["status"])
            for n in cm.describe_map(self.nodes, cm.MapSettings(), lambda server: True)
        }

    def test_backup_and_return(self):
        self.assertIsNone(self.map.watch_for(1))
        self.assertEqual(self.sweep(), [])
        self.assertEqual(self.watched(), {1: ["p2", "p3", "p4"]})

        self.nodes[0].offline = True
        self.assertEqual(self.sweep(15), [(1, "controller_lost")])
        self.assertEqual(self.sweep(15), [])  # only once
        self.assertEqual(self.shown()["p2"], ("p1", "server", "warning"))

        self.assertEqual(self.sweep(170), [(1, "controller_replaced")])
        self.assertEqual(self.watched(), {2: ["p3", "p4"]})
        self.assertEqual(
            self.shown(),
            {
                "p1": ("central", "server", "offline"),
                "p2": ("central", "controller", "online"),
                "p3": ("p2", "server", "online"),
                "p4": ("p2", "server", "online"),
            },
        )

        self.nodes[1].offline = True  # the backup fails too
        self.assertEqual(self.sweep(15), [(2, "server_lost"), (1, "controller_replaced")])
        self.assertEqual(self.watched(), {3: ["p2", "p4"]})

        self.nodes[0].offline = self.nodes[1].offline = False
        self.assertEqual(self.sweep(15), [(1, "server_back"), (2, "server_back")])
        self.assertEqual(self.watched(), {3: ["p2", "p4"]})  # wait until it is stable
        self.assertEqual(self.sweep(181), [(1, "controller_restored")])
        self.assertEqual(self.watched(), {1: ["p2", "p3", "p4"]})

    def test_deleted_backup(self):
        self.sweep()
        self.nodes[0].offline = True
        self.sweep(15)
        self.sweep(200)
        del self.nodes[1]
        self.assertEqual(self.sweep(15), [(1, "controller_replaced")])
        self.assertEqual(self.watched(), {3: ["p4"]})


@unittest.skipUnless(cm, "fastapi and psycopg are not installed")
class IntermediaryTest(unittest.TestCase):
    """What a controller says never counts as the server's own answer."""

    def describe(self, ok, **controller):
        first = node(1, checks={"p2": {"ok": ok, "ever": True}}, **controller)
        silent = node(2, offline=True)
        store([first, silent], {1: cm.CENTRAL, 2: 1})
        entries = cm.describe_map([first, silent], cm.MapSettings(central_limit=1), lambda _: True)
        return {entry["id"]: entry for entry in entries}["p2"]

    def test_silent_server_stays_offline_although_the_controller_sees_it(self):
        entry = self.describe(ok=True)
        self.assertEqual(entry["status"], "offline")
        self.assertEqual(entry["link"], {"state": "lost", "reason": "agent_silent_ping_ok"})
        self.assertEqual(entry["relayed"], {"by": "s1", "reachable": True})

    def test_word_of_a_lost_controller_is_not_shown(self):
        self.assertIsNone(self.describe(ok=True, offline=True)["relayed"])

    def test_only_the_heartbeat_restores_a_server(self):
        cursor = mock.Mock()
        silent = node(2, offline=True, connection={"lost_at": 10.0})
        cm.ConnectionMap._update_presence(cursor, silent, 100.0, [])
        self.assertIn("lost_at", silent.connection)
        cursor.execute.assert_not_called()


if __name__ == "__main__":
    unittest.main()
