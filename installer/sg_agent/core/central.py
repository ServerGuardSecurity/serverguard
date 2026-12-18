"""Connection to ServerGuard Central."""

from __future__ import annotations

import json
import socket
import ssl
import urllib.request

from sg_agent import VERSION
from sg_agent.core import storage


class Central:
    def __init__(self) -> None:
        self.config = json.loads(storage.config_path().read_text(encoding="utf-8"))
        # Servers this one has to check as a controller, from the heartbeat.
        self.watch: dict = {}

    def call(self, path: str, payload: dict) -> dict:
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self.config.get("agent_token"):
            headers["Authorization"] = "Bearer " + self.config["agent_token"]
        request = urllib.request.Request(
            self.config["central_api_url"].rstrip("/") + path,
            data=json.dumps(payload).encode("utf-8"), headers=headers, method="POST")
        context = None
        # Compatibility with existing configurations. tls_verify=false disables
        # certificate verification and is insecure.
        if self.config.get("tls_verify", True) is False:
            context = ssl._create_unverified_context()
        with urllib.request.urlopen(request, timeout=10, context=context) as response:
            result = json.loads(response.read().decode("utf-8"))
        if not result.get("success", False):
            raise RuntimeError(result.get("message", "Central rejected the request."))
        return result

    def enroll_if_needed(self) -> None:
        if self.config.get("agent_token"):
            return
        result = self.call("/api/v1/agents/enroll", {
            "token": self.config["enrollment_token"],
            "agent_version": VERSION,
            "hostname": socket.gethostname(),
        })
        self.config["agent_token"] = result["agent_token"]
        self.config.pop("enrollment_token", None)
        self.save_config()

    def save_config(self) -> None:
        storage.write_json(storage.config_path(), self.config, directory_mode=0o750)

    def heartbeat(self, state: dict) -> dict:
        answer = self.call("/api/v1/agents/heartbeat", {
            # Not a secret. Older Central versions require at least 20
            # characters here; the Authorization header authenticates the agent.
            "token": "agent-heartbeat-placeholder",
            "agent_version": VERSION,
            "hostname": socket.gethostname(),
            "state": state,
        })
        if isinstance(answer.get("watch"), dict):
            self.watch = answer["watch"]
        return answer
