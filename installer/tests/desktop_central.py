"""A Central for trying out the Desktop: the real API with HTTPS and test data.

    SERVERGUARD_TEST_DSN=postgresql://... python3 -m tests.desktop_central [port] [keys]

With "keys" security keys are required, otherwise the password is enough.

Prints its address and fingerprint, then runs until it is stopped. Users: boss
and anna (Super Administrators), password in tests/central.py. The /test/ routes
stand in for what is not there: a security key, root on Central and the time.
Never for a real Central: whoever reaches it can do everything.
"""

import sys
import time
from typing import Any

import uvicorn
from fastapi import Body

from tests.authenticator import SoftKey
from tests.test_protected_operations import ProtectedOperationsTest


def main() -> None:
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 58443
    ProtectedOperationsTest.KEYS = "keys" in sys.argv[2:]
    ProtectedOperationsTest.setUpClass()
    test = ProtectedOperationsTest()
    test.setUp()
    test.add_super()
    if not test.KEYS:
        test.sql("DELETE FROM security_key_models")  # as after the installation
    devices = {"anna": test.key("anna")}
    places = [test.infrastructure(servers=2), test.infrastructure(servers=8)]
    test.sql(
        "INSERT INTO admin_access_grants (user_id, scope_type, target_id) VALUES (%s,'data_center',%s)",
        test.users["olga"][0],
        places[1]["ids"]["data_center_id"],
    )
    test.sql("UPDATE data_centers SET name='Завод' WHERE id=%s", places[1]["ids"]["data_center_id"])
    app = test.api.app

    @app.post("/test/places")
    def show_places():
        return {
            "success": True,
            "keys": test.KEYS,
            "places": [{key: value for key, value in place.items() if isinstance(value, str)} for place in places],
        }

    @app.post("/test/device")
    def device(body: dict[str, Any] = Body()):
        key = devices.setdefault(body["device"], SoftKey(test.manufacturer, test.MODEL))
        answer = key.create(body["question"]) if body["register"] else key.get(body["question"])
        return {"success": True, "answer": answer}

    @app.post("/test/ports")
    def ports():
        """What an agent with the module security.ports sends."""

        def port(number, exposure, address, **values):
            return {"protocol": "tcp", "port": number, "exposure": exposure, "addresses": [address], **values}

        nginx = {"program": "nginx", "path": "/usr/sbin/nginx", "unit": "nginx.service", "user": "root", "pid": 812}
        found = [
            port(22, "all", "0.0.0.0", program="sshd", path="/usr/sbin/sshd", user="root", service="OpenSSH")
            | {"purpose": "remote_access", "purpose_source": "program", "connections": 2, "clients": 1},
            port(443, "all", "0.0.0.0", service="nginx", purpose="web", purpose_source="program", connections=37)
            | {**nginx, "clients": 21, "risks": ["program_updated"]},
            port(5432, "all", "0.0.0.0", program="docker-proxy", path="/usr/bin/docker-proxy", user="root")
            | {"service": "PostgreSQL", "purpose": "database", "purpose_source": "port", "risks": ["exposed_service"]},
            port(6379, "local", "127.0.0.1", program="redis-server", path="/usr/bin/redis-server", user="redis")
            | {"service": "Redis", "purpose": "cache", "purpose_source": "program"},
            port(8099, "network", "10.0.0.5", program="<b>app</b>", path="/srv/app/<b>app</b>", user="app"),
            port(31337, "all", "0.0.0.0", program="x", path="/tmp/.x", user="www-data", pid=6666)
            | {"risks": ["writable_directory", "hidden_file", "backdoor_port"]},
        ]
        totals = {"tcp": 6, "udp": 0, "established": 44, "incoming": 39, "outgoing": 5, "half_open": 1}
        names = ("security", "security.ports")
        state = {
            "configuration_version": 1,
            "interval_seconds": 5,
            "security_scan_interval": 15,
            "modules": [{"name": name, "enabled": True} for name in names],
        }
        snapshot = {"collected_at": time.time(), "interval": 15, "count": 6, "totals": totals, "ports": found}
        headers = {"Authorization": f"Bearer {places[0]['tokens'][0]}"}
        for path, body in (("heartbeat", {"agent_version": "1.7.3", "state": state}), ("ports", snapshot)):
            answer = test.client.post(f"/api/v1/agents/{path}", json=body, headers=headers)
            if answer.status_code != 200:
                return {"success": False, "message": answer.text}
        return {"success": True}

    @app.post("/test/root-confirms-key")
    def confirm(body: dict[str, Any] = Body()):
        test.sql("SELECT sg_root_confirm_key(%s)", body["key"])
        test.sql("UPDATE security_keys SET confirmed_at=NOW() - INTERVAL '2 days'")
        return {"success": True}

    @app.post("/test/waiting-is-over")
    def over(body: dict[str, Any] = Body()):
        test.wait_over(body["operation"])
        return {"success": True, "result": test.worker.run_once()}

    @app.post("/test/no-second-person")
    def alone():
        test.sql("UPDATE protected_operations SET status='CANCELLED' WHERE status IN ('PENDING_APPROVAL','WAITING')")
        test.sql("UPDATE users SET is_super_admin=FALSE WHERE username='anna'")
        return {"success": True}

    print(f"READY https://127.0.0.1:{port} {test.pin}", flush=True)
    try:
        uvicorn.run(
            app,
            host="127.0.0.1",
            port=port,
            log_level="warning",
            timeout_keep_alive=75,  # like nginx
            ssl_certfile=str(test.certificate),
            ssl_keyfile=str(test.certificate.with_suffix(".key")),
        )
    finally:
        ProtectedOperationsTest.doClassCleanups()


if __name__ == "__main__":
    main()
