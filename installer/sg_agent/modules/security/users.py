"""Reports created, deleted and modified Linux accounts."""

from __future__ import annotations

import pwd

from sg_agent.core.module import Module

FIELDS = ("uid", "gid", "home", "shell")


def collect() -> dict[str, dict]:
    return {
        entry.pw_name: {
            "username": entry.pw_name,
            "uid": entry.pw_uid,
            "gid": entry.pw_gid,
            "home": entry.pw_dir,
            "shell": entry.pw_shell,
        }
        for entry in pwd.getpwall()
    }


def compare(old: dict, new: dict) -> list[tuple[str, dict]]:
    events = [("user_created", new[name]) for name in sorted(new.keys() - old.keys())]
    events += [("user_deleted", old[name]) for name in sorted(old.keys() - new.keys())]
    for name in sorted(old.keys() & new.keys()):
        changes = {
            field: {"old": old[name].get(field), "new": new[name].get(field)}
            for field in FIELDS
            if old[name].get(field) != new[name].get(field)
        }
        if changes:
            events.append(("user_modified", {"username": name, "changes": changes}))
    return events


class Users(Module):
    title = "Изменения пользователей Linux"

    def run(self) -> None:
        current = collect()
        previous = self.load_state()
        if isinstance(previous, dict):  # otherwise this run is the baseline
            self.context.events.add("user_management", compare(previous, current))
        if current != previous:
            self.save_state(current)
