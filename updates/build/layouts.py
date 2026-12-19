"""What goes into the package of every component, and where the sources name its version."""

import ast
import os
import re
import subprocess
from pathlib import Path

from sg_trust import TrustError, schema, versions
from sg_trust.bundle import SOURCE_SUFFIXES

ROOT = Path(__file__).resolve().parents[2]

FORBIDDEN_DIRECTORIES = {".git", "CMakeFiles", "__pycache__", ".venv", "tests"}


def refuse(text: str):
    raise TrustError("build_refused", text)


def expect(where: str, found, wanted: str) -> None:
    if found != wanted:
        refuse(f"{where} says {found}, versions.toml says {wanted}.")


def text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def constant(path: Path, name: str):
    """The value of a constant, without running the file."""
    for node in ast.parse(text(path)).body:
        if isinstance(node, ast.Assign) and any(isinstance(item, ast.Name) and item.id == name for item in node.targets):
            return ast.literal_eval(node.value)
    return None


def collect(root: Path, prefix: str, unix_text: bool = False) -> dict[str, bytes]:
    files = {}
    for path in sorted(root.rglob("*")):
        parts = path.relative_to(root).parts
        if path.is_symlink():
            refuse(f"{path} is a link.")
        if path.is_file() and not FORBIDDEN_DIRECTORIES & set(parts):
            data = path.read_bytes()
            if unix_text and path.suffix in (".py", ".sql", ".sh", ".lock"):
                data = data.replace(b"\r\n", b"\n")
            files[prefix + "/".join(parts)] = data
    if not files:
        refuse(f"{root} contains no files.")
    return files


# ---------------------------------------------------------------------------
# Desktop
# ---------------------------------------------------------------------------

def run_cmake(sources: Path, build: Path, target: Path, compiler: Path, work: Path, settings: list[str], root: Path, path: list[str] = ()) -> None:
    """Neither the time nor the directory of the build may reach the program."""
    environment = os.environ | {
        "PATH": os.pathsep.join([str(compiler), *path, os.environ["PATH"]]),
        "CXXFLAGS": f"-ffile-prefix-map={root.as_posix()}=/source -ffile-prefix-map={build.as_posix()}=/build",
        "LDFLAGS": "-Wl,--no-insert-timestamp",
        "SOURCE_DATE_EPOCH": "315532800",
    }
    for command in (
            ["cmake", "-S", sources, "-B", build, "-G", "MinGW Makefiles", "-DCMAKE_BUILD_TYPE=Release",
             f"-DCMAKE_CXX_COMPILER={(compiler / 'g++.exe').as_posix()}",
             f"-DCMAKE_MAKE_PROGRAM={(compiler / 'mingw32-make.exe').as_posix()}", *settings],
            ["cmake", "--build", build, "--parallel", str(os.cpu_count())],
            ["cmake", "--install", build, "--prefix", target]):
        log = work / "build.log"
        with open(log, "ab") as output:
            if subprocess.run([str(part) for part in command], env=environment, stdout=output,
                              stderr=subprocess.STDOUT).returncode:
                refuse("CMake failed:\n" + "\n".join(log.read_text("utf-8", "replace").splitlines()[-30:]))


def desktop(source: Path, entry: dict, platform: dict, options, work: Path) -> dict[str, bytes]:
    match = re.search(r"project\(Server VERSION ([0-9.]+)", text(source / "CMakeLists.txt"))
    # CMake knows no beta versions.
    expect("CMakeLists.txt", match and match[1], versions.core(entry["version"]))
    if not options.qt or not options.mingw:
        refuse("The desktop needs --qt and --mingw.")

    qt, compiler, build, target = Path(options.qt), Path(options.mingw) / "bin", work / "build", work / "install"
    run_cmake(source, build, target, compiler, work, [f"-DCMAKE_PREFIX_PATH={qt.as_posix()}"], source, [str(qt / "bin")])
    files = collect(target, "")
    if not entry.get("bundled_installer", False):
        files = {path: data for path, data in files.items() if not path.startswith("bin/installer/")}
    sources = [path for path in files if Path(path).suffix.lower() in SOURCE_SUFFIXES]
    if sources:
        refuse(f"Sources of the desktop in its package: {', '.join(sources[:5])}.")
    for needed in ("bin/Server.exe", "bin/Qt6Core.dll", "bin/libcrypto-3-x64.dll", "plugins/platforms/qwindows.dll"):
        if needed not in files:
            refuse(f"{needed} is missing in the package.")
    return files


def need_root(source: Path, options) -> Path:
    """The trust anchor of every client. Created once, see KEY_CEREMONY.md."""
    root = source / "installer/sg_trust/root.json"
    if not root.is_file():
        refuse("installer/sg_trust/root.json is missing: the keys have not been created yet (updates/signing/KEY_CEREMONY.md).")
    return root


def desktop_updater(source: Path, entry: dict, platform: dict, options, work: Path) -> dict[str, bytes]:
    if not options.mingw:
        refuse("The updater needs --mingw.")
    root, compiler, build, target = need_root(source, options), Path(options.mingw) / "bin", work / "build", work / "install"
    moment = options.released_at
    run_cmake(source / "updates/desktop", build, target, compiler, work, [
        f"-DSERVERGUARD_ROOT_JSON={root.as_posix()}", f"-DSERVERGUARD_UPDATER_VERSION={entry['version']}",
        f"-DSERVERGUARD_BUILD_TIME={moment}", f"-DSERVERGUARD_LIBRARIES={(ROOT / 'vcpkg/installed/x64-mingw-static-release').as_posix()}"], source)
    files = collect(target, "")
    if set(files) != {"ServerGuardUpdater.exe", "ServerGuardSetup.exe", "ServerGuardLauncher.exe"}:
        refuse(f"Unexpected files: {', '.join(files)}.")
    return files


# ---------------------------------------------------------------------------
# Central
# ---------------------------------------------------------------------------

def central(source: Path, entry: dict, platform: dict, options, work: Path) -> dict[str, bytes]:
    api, modules = source / "installer/fastapi", source / "installer/modules"
    schema_version = entry["migration"]["schema_to"]
    expect("version.py", constant(api / "version.py", "VERSION"), entry["version"])
    expect("04_postgresql_database.py", constant(modules / "postgresql/04_postgresql_database.py",
                                                 "EXPECTED_SCHEMA_VERSION"), schema_version)
    expect("migrate.py", constant(api / "migrate.py", "MIGRATIONS")[-1][0], schema_version)
    installed = re.findall(r"INSERT INTO schema_versions \(version, description\)\s*VALUES\s*\(\s*'([0-9.]+)'",
                           text(modules / "postgresql/schema.sql"))
    expect("schema.sql", installed and installed[-1], schema_version)
    if entry["migration"]["class"] == "reversible" and not (api / f"rollback_{schema_version}.sql").is_file():
        refuse(f"A reversible migration needs rollback_{schema_version}.sql.")

    trust = collect(source / "installer/sg_trust", "app/sg_trust/", True)
    files = collect(api, "app/", True) | collect(modules, "modules/", True)
    files |= {name: data for name, data in trust.items() if not name.endswith(("/roles.py", "/bundle.py", "/root.json"))}
    lock = api / "requirements.lock"
    if options.wheels and lock.is_file():
        wheels = collect(Path(options.wheels) / platform["os_versions"][0], "wheels/")
        check_wheels(text(lock), wheels)
        files |= wheels
    elif not options.dev:
        refuse("A Central release needs requirements.lock and --wheels: nothing is downloaded during an update.")
    return files


def central_updater(source: Path, entry: dict, platform: dict, options, work: Path) -> dict[str, bytes]:
    folder = source / "installer/central_updater"
    expect("serverguard_central_updater.py", constant(folder / "serverguard_central_updater.py", "VERSION"), entry["version"])
    files = collect(folder, "", True) | trust_files(source / "installer", need_root(source, options))
    return {name: data.replace(b"\r\n", b"\n") if name.endswith((".service", ".path", ".timer")) else data for name, data in files.items()}


def check_wheels(lock: str, wheels: dict[str, bytes]) -> None:
    """Every package of the lock file is there once, with a listed hash, and nothing else."""
    import hashlib
    locked = {}
    for line in lock.replace("\\\n", " ").splitlines():
        if line.strip() and not line.lstrip().startswith("#"):
            match = re.match(r"([A-Za-z0-9._-]+)==([^\s;]+)", line)
            hashes = set(re.findall(r"--hash=sha256:([0-9a-f]{64})", line))
            if not match or not hashes:
                refuse(f"requirements.lock: {line.strip()[:80]!r} has no exact version or no hash.")
            locked[(_name(match[1]), match[2])] = hashes
    found = set()
    for path, data in wheels.items():
        parts = Path(path).name.split("-")
        key = (_name(parts[0]), parts[1]) if path.endswith(".whl") and len(parts) >= 5 else None
        if key not in locked or key in found or hashlib.sha256(data).hexdigest() not in locked[key]:
            refuse(f"{path} is not the package of requirements.lock.")
        found.add(key)
    if found != locked.keys():
        refuse(f"Packages are missing: {', '.join(name for name, _ in sorted(locked.keys() - found))}.")


def _name(text_: str) -> str:
    return re.sub(r"[-_.]+", "-", text_).lower()


# ---------------------------------------------------------------------------
# Agent
# ---------------------------------------------------------------------------

def agent_modules(source: Path) -> dict[str, Path]:
    """Module names as the agent itself builds them, for example security.users."""
    root = source / "installer/sg_agent/modules"
    return {".".join(path.relative_to(root).with_suffix("").parts): path
            for path in sorted(root.rglob("*.py")) if path.name != "__init__.py"}


def agent_provides(source: Path) -> dict | None:
    """None for agents up to 1.4.0: they have no separate versions and take no separate modules."""
    api = constant(source / "installer/sg_agent/__init__.py", "MODULE_API")
    if api is None:
        return None
    found = {name: constant(path, "VERSION") for name, path in agent_modules(source).items()}
    missing = [name for name, version in found.items() if version is None]
    if missing:
        refuse(f"Modules without VERSION: {', '.join(missing)}.")
    return {"module_api": api, "modules": found}


def agent_core(source: Path, entry: dict, platform: dict, options, work: Path) -> dict[str, bytes]:
    expect("sg_agent/__init__.py", constant(source / "installer/sg_agent/__init__.py", "VERSION"), entry["version"])
    files = collect(source / "installer/sg_agent", "sg_agent/", True)
    launcher = (source / "installer/serverguard_agent.py").read_bytes().replace(b"\r\n", b"\n")
    return files | {"serverguard_agent.py": launcher}


def agent_updater(source: Path, entry: dict, platform: dict, options, work: Path) -> dict[str, bytes]:
    folder = source / "installer/agent_updater"
    expect("serverguard_agent_updater.py", constant(folder / "serverguard_agent_updater.py", "VERSION"), entry["version"])
    files = collect(folder, "", True) | trust_files(source / "installer", need_root(source, options))
    return {name: data.replace(b"\r\n", b"\n") if name.endswith((".service", ".path")) else data for name, data in files.items()}


def trust_files(installer: Path, root: Path) -> dict[str, bytes]:
    """The part of sg_trust that needs nothing but Python."""
    files = collect(installer / "sg_trust", "sg_trust/", True)
    return {name: data for name, data in files.items() if name not in ("sg_trust/roles.py", "sg_trust/bundle.py")} | {"sg_trust/root.json": root.read_bytes()}


def agent_module(source: Path, entry: dict, platform: dict, options, work: Path) -> dict[str, bytes]:
    name = entry["name"]
    path = agent_modules(source).get(name) if schema.MODULE_NAME.fullmatch(name) else None
    provides = agent_provides(source)
    if path is None or provides is None:
        refuse(f"There is no separately versioned module {name}.")
    expect(path.name, provides["modules"][name], entry["version"])
    return {"sg_agent/modules/" + name.replace(".", "/") + ".py": path.read_bytes().replace(b"\r\n", b"\n")}
