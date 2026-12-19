"""The form of releases and manifests. Unknown fields are refused: an old client must not ignore a new rule."""

import re
from datetime import datetime

from . import TrustError, versions

SCHEMA = 1
CHANNELS = ("stable", "beta")
COMPONENTS = {"desktop": ("app", "updater", "launcher"), "central": ("api", "updater"), "agent": ("core", "updater")}
MODULE_NAME = re.compile(r"[a-z0-9_]+(\.[a-z0-9_]+)*")  # the same pattern as in infrastructure_api.py
FILE_NAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,180}\.zip")
MAX_PACKAGE = 512 * 1024 * 1024
MAX_UNPACKED = 2048 * 1024 * 1024
MAX_FILES = 20000
SYSTEM_REQUIREMENTS = ("python", "openssl")
REQUIREMENTS = ("updater", "central", "desktop", "agent") + SYSTEM_REQUIREMENTS
MIGRATION_CLASSES = ("none", "compatible", "reversible", "irreversible")


def _need(condition, text: str) -> None:
    if not condition:
        raise TrustError("manifest_invalid", text)


def _fields(value, where: str, required: tuple, optional: tuple = ()) -> None:
    _need(isinstance(value, dict), f"{where} is not an object.")
    missing = [name for name in required if name not in value]
    unknown = [name for name in value if name not in required and name not in optional]
    _need(not missing, f"{where} lacks: {', '.join(missing)}.")
    _need(not unknown, f"{where} has unknown fields: {', '.join(name[:40] for name in unknown[:5])}.")


def _text(value, where: str, pattern: str) -> None:
    _need(isinstance(value, str) and re.fullmatch(pattern, value), f"{where} is not valid.")


def _number(value, where: str, low: int, high: int) -> None:
    _need(type(value) is int and low <= value <= high, f"{where} is out of range.")


def _list(value, where: str, low: int = 0, high: int = 1000) -> None:
    _need(isinstance(value, list) and low <= len(value) <= high, f"{where} is not a list of the expected length.")


def _time(value, where: str) -> None:
    _text(value, where, r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
    try:
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        raise TrustError("manifest_invalid", f"{where} is not a date.") from None


def _component(product: str, component) -> None:
    _need(isinstance(component, str) and len(component) <= 128, "component is not valid.")
    if product == "agent" and component.startswith("module:"):
        _need(MODULE_NAME.fullmatch(component[7:]), "The module name is not valid.")
    else:
        _need(component in COMPONENTS[product], f"{product} has no component {component[:40]}.")


def make_release_id(product: str, component: str, version: str) -> str:
    return f"{product}-{component.replace(':', '.')}-{version}"


def tag_name(product: str, component: str, version: str) -> str:
    if component.startswith("module:"):
        return f"agent-module-{component[7:]}-v{version}"
    main = {"desktop": "app", "central": "api", "agent": "core"}
    return f"{product}-v{version}" if main[product] == component else f"{product}-{component}-v{version}"


def package_directory(product: str, channel: str, version: str) -> str:
    return f"packages/{product}/{channel}/{version}/"


def check_release(release) -> None:
    required = ("release_id", "product", "component", "version", "channel", "released_at", "source_commit",
                "mandatory", "severity", "requires", "dependencies", "artifacts", "info")
    _fields(release, "release", required, ("migration", "module", "provides"))
    product, component, version, channel = (release[name] for name in ("product", "component", "version", "channel"))
    _need(isinstance(product, str) and product in COMPONENTS, "The product is unknown.")
    _component(product, component)
    _need(channel in CHANNELS, "The channel is unknown.")
    _need(versions.is_beta(version) == (channel == "beta"), f"Version {version} does not belong to channel {channel}.")
    _need(release["release_id"] == make_release_id(product, component, version),
          "release_id does not match product, component and version.")
    _time(release["released_at"], "released_at")
    _text(release["source_commit"], "source_commit", r"[0-9a-f]{40}")
    _need(isinstance(release["mandatory"], bool), "mandatory is not true or false.")
    _need(release["severity"] in ("normal", "security"), "severity is unknown.")

    _fields(release["requires"], "requires", (), REQUIREMENTS)
    for name, minimum in release["requires"].items():
        (versions.parse_system if name in SYSTEM_REQUIREMENTS else versions.parse)(minimum)

    _list(release["dependencies"], "dependencies", high=100)
    for item in release["dependencies"]:
        _fields(item, "dependency", ("component", "range"))
        _component(product, item["component"])
        _need(item["component"] != component, "A release depends on itself.")
        versions.parse_range(item["range"])
    _unique([item["component"] for item in release["dependencies"]], "dependencies")

    _list(release["artifacts"], "artifacts", 1, 20)
    platforms = []
    for artifact in release["artifacts"]:
        _check_artifact(artifact, package_directory(product, channel, version))
        platforms += [(artifact["os"], artifact["arch"], name) for name in artifact.get("os_versions", ["min"])]
    _unique(platforms, "platforms")
    _unique([artifact["url"] for artifact in release["artifacts"]], "package names")

    # New fields may appear in info: it is only shown, never acted on.
    _need(isinstance(release["info"], dict), "info is not an object.")
    changelog = release["info"].get("changelog")
    _need(isinstance(changelog, dict) and changelog, "info.changelog is missing.")
    for language, lines in changelog.items():
        _text(language, "changelog language", r"[a-z]{2}")
        _list(lines, "changelog", 1, 200)
        _need(all(isinstance(line, str) and 0 < len(line) <= 1000 for line in lines), "A changelog line is not valid.")

    _need(("migration" in release) == (release["release_id"].startswith("central-api-")),
          "Exactly the releases of the Central API describe a migration.")
    if "migration" in release:
        _check_migration(release["migration"])
    _need(("module" in release) == component.startswith("module:"), "Exactly the releases of modules describe a module.")
    if "module" in release:
        module = release["module"]
        _fields(module, "module", ("name", "module_api", "state_reversible"))
        _need(module["name"] == component[7:], "The module name does not match the component.")
        _number(module["module_api"], "module_api", 1, 1000)
        _need(isinstance(module["state_reversible"], bool), "state_reversible is not true or false.")
    if "provides" in release:
        _need((product, component) == ("agent", "core"), "Only the agent core provides modules.")
        _fields(release["provides"], "provides", ("module_api", "modules"))
        _number(release["provides"]["module_api"], "module_api", 1, 1000)
        _need(isinstance(release["provides"]["modules"], dict), "provides.modules is not an object.")
        for name, module_version in release["provides"]["modules"].items():
            _need(MODULE_NAME.fullmatch(name), "The module name is not valid.")
            versions.parse(module_version)


def _unique(values: list, where: str) -> None:
    _need(len(set(values)) == len(values), f"Duplicates in {where}.")


def _check_artifact(artifact, directory: str) -> None:
    _fields(artifact, "artifact", ("os", "arch", "url", "size", "sha256", "unpacked_size", "file_count"),
            ("os_min", "os_versions", "python"))
    _need(artifact["os"] in ("windows", "ubuntu", "linux"), "The operating system is unknown.")
    _need(artifact["arch"] in ("x86_64", "aarch64", "any"), "The architecture is unknown.")
    if artifact["os"] == "windows":
        _need("os_min" in artifact and "os_versions" not in artifact, "A Windows package needs os_min only.")
        versions.parse_system(artifact["os_min"])
    else:
        _need("os_versions" in artifact and "os_min" not in artifact, "A Linux package needs os_versions only.")
        _list(artifact["os_versions"], "os_versions", 1, 20)
        for name in artifact["os_versions"]:
            _text(name, "os_versions", r"any|[0-9]{1,2}\.[0-9]{2}")
        _unique(artifact["os_versions"], "os_versions")
    if "python" in artifact:
        versions.parse_system(artifact["python"])
    url = artifact["url"]
    _need(isinstance(url, str) and url.startswith(directory) and FILE_NAME.fullmatch(url[len(directory):])
          and ".." not in url, f"The package must be a ZIP file directly in {directory}.")
    _number(artifact["size"], "size", 1, MAX_PACKAGE)
    _text(artifact["sha256"], "sha256", r"[0-9a-f]{64}")
    _number(artifact["unpacked_size"], "unpacked_size", 1, MAX_UNPACKED)
    _number(artifact["file_count"], "file_count", 2, MAX_FILES)


def _check_migration(migration) -> None:
    _fields(migration, "migration", ("schema_from", "schema_to", "class", "expected_minutes"))
    _list(migration["schema_from"], "schema_from", 1, 50)
    target = versions.parse(migration["schema_to"])
    sources = [versions.parse(item) for item in migration["schema_from"]]
    _unique(sources, "schema_from")
    _need(all(item <= target for item in sources), "A migration must not lead to an older schema.")
    _need(migration["class"] in MIGRATION_CLASSES, "The migration class is unknown.")
    if migration["class"] == "none":
        _need(sources == [target], "Without a migration the schema stays the same.")
    _number(migration["expected_minutes"], "expected_minutes", 0, 1440)


def check_signature(signature) -> None:
    _fields(signature, "signature", ("keyid", "alg", "sig"))
    _text(signature["keyid"], "keyid", r"[0-9a-f]{64}")
    _need(signature["alg"] == "ed25519", "Only Ed25519 signatures are accepted.")
    _text(signature["sig"], "sig", r"[A-Za-z0-9+/]{86}==")


def check_manifest(manifest, product: str, channel: str) -> None:
    """product and channel are what the client asked for, not what the document says."""
    _fields(manifest, "manifest", ("schema", "product", "channel", "manifest_version", "releases", "revoked"))
    _need(type(manifest["schema"]) is int and manifest["schema"] == SCHEMA, "The manifest has an unknown schema.")
    _need((manifest["product"], manifest["channel"]) == (product, channel), "The manifest belongs to another stream.")
    _number(manifest["manifest_version"], "manifest_version", 1, 2 ** 31)
    _list(manifest["releases"], "releases")
    for entry in manifest["releases"]:
        _fields(entry, "entry", ("release", "signature", "published_at"))
        check_release(entry["release"])
        _need((entry["release"]["product"], entry["release"]["channel"]) == (product, channel),
              "A release belongs to another stream.")
        check_signature(entry["signature"])
        _time(entry["published_at"], "published_at")
    _unique([entry["release"]["release_id"] for entry in manifest["releases"]], "releases")
    _list(manifest["revoked"], "revoked", high=10000)
    for item in manifest["revoked"]:
        _fields(item, "revoked", ("release_id", "reason", "revoked_at"))
        _text(item["release_id"], "release_id", r"[a-z0-9._-]{1,160}")
        _need(isinstance(item["reason"], str) and 0 < len(item["reason"]) <= 1000, "The reason is not valid.")
        _time(item["revoked_at"], "revoked_at")
