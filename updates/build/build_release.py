"""Builds the packages of one component and describes them in release.json.

    py updates/build/build_release.py agent.core --tag agent-v1.5.0
    py updates/build/build_release.py agent.module.security.users --tag agent-module-security.users-v1.1.0
    py updates/build/build_release.py central.api --tag central-v1.8.0 --wheels D:/wheels
    py updates/build/build_release.py desktop.app --tag desktop-v1.3.0 --qt C:/Qt/6.12.0/mingw_64 --mingw C:/Qt/Tools/mingw1310_64

A release is built from the tagged commit, never from the working directory.
--dev builds the working directory instead, to try something out. Such a build
carries a mark that makes every signature and every client refuse it.
"""

import argparse
import io
import json
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "installer"), str(Path(__file__).resolve().parent)]

import layouts  # noqa: E402
from sg_trust import TrustError, archive, schema, versions  # noqa: E402


def git(*arguments: str, root: Path = ROOT) -> bytes:
    # The same line ends on every computer, whatever git is configured to do.
    result = subprocess.run(["git", "-c", "core.autocrlf=false", "-c", "core.eol=lf", *arguments], cwd=root,
                            capture_output=True)
    if result.returncode:
        layouts.refuse(f"git {arguments[0]}: {result.stderr.decode('utf-8', 'replace').strip()}")
    return result.stdout


def parse_component(name: str) -> tuple[str, str]:
    product, _, component = name.partition(".")
    if product == "agent" and component.startswith("module."):
        return product, "module:" + component[7:]
    return product, component


def export(tag: str | None, target: Path, root: Path) -> tuple[str, datetime]:
    """Puts the sources into target. Returns the commit and its time."""
    commit = git("rev-parse", "--verify", f"refs/tags/{tag}^{{commit}}" if tag else "HEAD", root=root).decode().strip()
    moment = datetime.fromtimestamp(int(git("show", "-s", "--format=%ct", commit, root=root)), timezone.utc)
    if tag:
        with tarfile.open(fileobj=io.BytesIO(git("archive", "--format=tar", commit, root=root))) as source:
            source.extractall(target, filter="data")
    else:
        for name in git("ls-files", "-z", "--cached", "--others", "--exclude-standard", root=root).decode().split("\0"):
            if name and (root / name).is_file():
                (target / name).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(root / name, target / name)
    return commit, moment


def find_entry(source: Path, product: str, component: str) -> dict:
    table = tomllib.loads((source / "versions.toml").read_text(encoding="utf-8")).get(product, {})
    if component.startswith("module:"):
        name = component[7:]
        entry = table.get("module", {}).get(name)
        return (entry and entry | {"name": name}) or layouts.refuse(f"versions.toml has no [agent.module.\"{name}\"].")
    return table.get(component) or layouts.refuse(f"versions.toml has no [{product}.{component}].")


def build(options, root: Path = ROOT) -> Path:
    product, component = parse_component(options.component)
    layout = {("desktop", "app"): layouts.desktop, ("central", "api"): layouts.central,
              ("agent", "core"): layouts.agent_core, ("agent", "updater"): layouts.agent_updater,
              ("desktop", "updater"): layouts.desktop_updater, ("central", "updater"): layouts.central_updater}.get((product, component))
    if component.startswith("module:"):
        layout = layouts.agent_module
    if layout is None:
        layouts.refuse(f"{options.component} cannot be built yet.")

    # ignore_cleanup_errors: a virus scanner may still hold a new program.
    with tempfile.TemporaryDirectory(prefix="sgb", ignore_cleanup_errors=True) as directory:
        work = Path(directory).resolve()
        source = work / "source"
        source.mkdir()
        commit, moment = export(options.tag, source, root)
        entry = find_entry(source, product, component)
        version = entry["version"]
        if options.tag and options.tag != schema.tag_name(product, component, version):
            layouts.refuse(f"The tag for this version is {schema.tag_name(product, component, version)}, not {options.tag}.")
        if options.tag and not git("branch", "--remotes", "--contains", commit, root=root).strip():
            print("WARNING: the commit is on no remote branch. Push it before you publish the release.", file=sys.stderr)

        channel = "beta" if versions.is_beta(version) else "stable"
        release_id = schema.make_release_id(product, component, version)
        output = Path(options.out).resolve() / (release_id + ("-dev" if options.dev else ""))
        if output.exists():
            layouts.refuse(f"{output} already exists.")
        result = work / "result"
        result.mkdir()

        options.released_at = moment.strftime("%Y-%m-%dT%H:%M:%SZ")
        artifacts = []
        for platform in entry["platforms"]:
            system = platform["os"] + "".join(platform.get("os_versions", []))
            suffix = "" if system == "linuxany" else f"-{system}-{platform['arch']}"
            name = release_id + suffix + ".zip"
            files = layout(source, entry, platform, options, work)
            artifacts.append(platform | {"url": schema.package_directory(product, channel, version) + name}
                             | archive.write(result / name, release_id, files))

        release = {
            "release_id": release_id, "product": product, "component": component, "version": version,
            "channel": channel, "released_at": options.released_at, "source_commit": commit,
            "mandatory": entry["mandatory"], "severity": entry["severity"], "requires": entry["requires"],
            "dependencies": [{"component": name, "range": text} for name, text in entry.get("dependencies", {}).items()],
            "artifacts": artifacts, "info": {"changelog": {"ru": entry["changelog"]}},
        }
        if "migration" in entry:
            release["migration"] = entry["migration"]
        provides = layouts.agent_provides(source) if product == "agent" else None
        if component == "core" and provides:
            release["provides"] = provides
        if component.startswith("module:"):
            release["module"] = {"name": component[7:], "module_api": provides["module_api"],
                                 "state_reversible": entry["state_reversible"]}
        schema.check_release(release)
        for artifact in artifacts:
            archive.read(result / artifact["url"].rpartition("/")[2], artifact, release_id)
        if options.dev:
            release["dev"] = True  # an unknown field: no signature, no installation
        (result / "release.json").write_text(json.dumps(release, ensure_ascii=False, indent=2) + "\n",
                                             encoding="utf-8", newline="\n")
        output.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(result, output)
    return output


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("component", help="desktop.app, central.api, agent.core or agent.module.NAME")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--tag", help="the tag of the release")
    source.add_argument("--dev", action="store_true", help="build the working directory, cannot be signed")
    parser.add_argument("--out", default=str(ROOT / "dist"), help="default: dist")
    parser.add_argument("--qt", help="Qt directory, for the desktop")
    parser.add_argument("--mingw", help="MinGW directory, for the desktop")
    parser.add_argument("--wheels", help="directory with one subdirectory of wheels per Ubuntu version, for Central")
    options = parser.parse_args()
    try:
        output = build(options)
    except (TrustError, KeyError, OSError, tomllib.TOMLDecodeError) as error:
        print(f"Build refused: {error!r}" if isinstance(error, KeyError) else f"Build refused: {error}", file=sys.stderr)
        return 1
    for path in sorted(output.iterdir()):
        print(f"{archive.measure(path)[1]}  {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
