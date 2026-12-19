"""Keys and signatures of ServerGuard releases. Runs on the signing computer, without a network.

    sg_sign.py keygen stable --out E:/keys
    sg_sign.py init --root root-1.pub.json --root root-2.pub.json --root root-3.pub.json --online online.pub.json
        --stable stable.pub.json --beta beta-release.pub.json --url https://updates.serverguard.site/ --out trust
    sg_sign.py root trust --key E:/keys/root-1.key.pem        (twice, with two different root keys)
    sg_sign.py release dist/desktop-app-1.3.0 --key E:/keys/stable.key.pem --trust trust --beta dist/desktop-app-1.3.0-beta.2
    sg_sign.py verify dist/desktop-app-1.3.0 --trust trust
    sg_sign.py approve draft --key E:/keys/stable.key.pem --trust trust --history E:/history --out signed

Approving a draft publishes it: the Update Controller cannot do this itself.
Everything is checked again here, whatever the build or the Controller has
already checked. See KEY_CEREMONY.md.
"""

import argparse
import base64
import getpass
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "updates/common"))

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from sg_trust import TrustError, bundle, canonical, release as releases, roles, schema, versions  # noqa: E402

MIN_PASSPHRASE = 20
SIGNATURE = bundle.SIGNATURE


def refuse(text: str):
    raise TrustError("signing_refused", text)


def write_new(path: Path, data: bytes, mode: int = 0o644) -> None:
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), mode), "wb") as output:
        output.write(data)


def pretty(value) -> bytes:
    return (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


# ---------------------------------------------------------------------------
# Keys
# ---------------------------------------------------------------------------

def keygen(options) -> None:
    if not re.fullmatch(r"[a-z0-9-]{1,40}", options.name):
        refuse("A key name consists of small letters, digits and hyphens.")
    out = Path(options.out).resolve()
    if any((parent / ".git").exists() for parent in (out, *out.parents)):
        refuse("Private keys must not be kept in a git repository.")
    private, public = out / f"{options.name}.key.pem", out / f"{options.name}.pub.json"
    if private.exists() or public.exists():
        refuse(f"There is already a key named {options.name}.")
    passphrase = getpass.getpass(f"New passphrase, at least {MIN_PASSPHRASE} characters: ")
    if len(passphrase) < MIN_PASSPHRASE:
        refuse("The passphrase is too short.")
    if getpass.getpass("Again: ") != passphrase:
        refuse("The passphrases differ.")
    key = Ed25519PrivateKey.generate()
    raw = key.public_key().public_bytes_raw()
    out.mkdir(parents=True, exist_ok=True)
    write_new(private, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                         serialization.BestAvailableEncryption(passphrase.encode())), 0o600)
    write_new(public, pretty({"name": options.name, "alg": "ed25519", "keyid": releases.key_id(raw),
                              "public": base64.b64encode(raw).decode()}))
    print(f"Private key: {private}\nPublic key:  {public}\nKey id:      {releases.key_id(raw)}")


def load_key(path: Path) -> Ed25519PrivateKey:
    data = path.read_bytes()
    if b"BEGIN ENCRYPTED PRIVATE KEY" not in data:
        refuse("The key is not protected by a passphrase.")
    try:
        key = serialization.load_pem_private_key(data, getpass.getpass(f"Passphrase of {path.name}: ").encode())
    except ValueError:
        refuse("The passphrase is wrong or the key is damaged.")
    if not isinstance(key, Ed25519PrivateKey):
        refuse("This is not an Ed25519 key.")
    return key


def load_public(path: str) -> bytes:
    return roles.raw_key(canonical.loads(Path(path).read_bytes()))


# ---------------------------------------------------------------------------
# root and targets
# ---------------------------------------------------------------------------

def init(options) -> None:
    """Writes unsigned root and targets metadata. --previous continues an earlier trust directory."""
    now, out = datetime.now(timezone.utc), Path(options.out)
    root_version = targets_version = serial = 1
    if options.previous:
        old = roles.load_trust(Path(options.previous))
        root_version, targets_version = old.root.signed.version + 1, old.targets.signed.version + 1
        serial = canonical.loads(old.files[roles.ENDPOINTS])["serial"] + 1
    online = load_public(options.online)
    files = roles.make_trust_files([load_public(path) for path in options.stable], [load_public(path) for path in options.beta],
                                   options.url, serial)
    root = roles.make_root(root_version, [load_public(path) for path in options.root], online, now)
    targets = roles.make_targets(targets_version, [load_public(path) for path in options.stable], online, files, now)
    if out.exists():
        refuse(f"{out} already exists.")
    (out / "trust").mkdir(parents=True)
    if options.previous:  # a client follows the chain of root files one by one
        for path in Path(options.previous).glob("*.root.json"):
            shutil.copy(path, out)
    write_new(out / f"{root_version}.root.json", root.to_bytes())
    write_new(out / f"{targets_version}.targets.json", targets.to_bytes())
    for path, data in files.items():
        write_new(out / path, data)
    print(f"Written to {out}. Now sign it with two root keys: sg_sign.py root {out} --key ...")
    if options.previous:
        print("If root keys changed, two of the previous keys have to sign as well.")


def sign_root(options) -> None:
    """Adds the signature of one root key to the newest root and targets metadata."""
    directory = Path(options.directory)
    paths = roles.newest(directory, "root"), roles.newest(directory, "targets")
    if None in paths:
        refuse(f"{directory} contains no metadata.")
    root, targets = roles.parse(paths[0].read_bytes(), roles.Root), roles.parse(paths[1].read_bytes(), roles.Targets)
    print(f"root {root.signed.version}, valid until {root.signed.expires:%Y-%m-%d}")
    for name, role in root.signed.roles.items():
        print(f"  {name}: {role.threshold} of {', '.join(sorted(role.keyids))}")
    print(f"targets {targets.signed.version}, valid until {targets.signed.expires:%Y-%m-%d}")
    for name, role in targets.signed.delegations.roles.items():
        print(f"  {name}: {', '.join(role.keyids)}")
    for path, target in targets.signed.targets.items():
        data = (directory / path).read_bytes()
        roles.check_file(target, data)
        print(f"  {path}: {data.decode()}")
    wanted = f"root {root.signed.version}"
    if input(f"\nCompare the key ids with your paper. Type {wanted} to sign: ").strip() != wanted:
        refuse("Not confirmed.")
    key = load_key(Path(options.key))
    keyid = releases.key_id(key.public_key().public_bytes_raw())
    previous = directory / f"{root.signed.version - 1}.root.json"
    old_keys = roles.parse(previous.read_bytes(), roles.Root).signed.roles["root"].keyids if previous.exists() else []
    new_keys = root.signed.roles["root"].keyids
    if keyid not in new_keys and keyid not in old_keys:
        refuse("This is not a root key.")
    for path, metadata in zip(paths, (root, targets)):
        if metadata is root or keyid in new_keys:
            metadata.sign(roles.signer(key), append=True)
            temporary = path.with_suffix(".new")
            temporary.write_bytes(metadata.to_bytes())
            os.replace(temporary, path)
    print(f"Signed by {keyid}. Signatures: {len(targets.signatures)} of {root.signed.roles['targets'].threshold}.")


# ---------------------------------------------------------------------------
# Releases
# ---------------------------------------------------------------------------

def show(release: dict) -> None:
    print(f"\n{release['release_id']}  channel {release['channel']}, {release['severity']}"
          f"{', MANDATORY' if release['mandatory'] else ''}")
    print(f"  commit    {release['source_commit']}  {release['released_at']}")
    print(f"  requires  {release['requires']}  {release['dependencies'] or ''}")
    if "migration" in release:
        print(f"  MIGRATION {release['migration']}")
    for artifact in release["artifacts"]:
        print(f"  package   {artifact['url'].rpartition('/')[2]}  {artifact['size']} bytes, {artifact['file_count']} files")
        print(f"            {artifact['sha256']}")
    for line in release["info"]["changelog"].get("ru", []):
        print(f"  - {line}")


def compare(release: dict, content: dict, beta: dict, beta_content: dict, repository: str | None) -> None:
    if (beta["product"], beta["component"], beta["channel"]) != (release["product"], release["component"], "beta") \
            or versions.core(beta["version"]) != release["version"]:
        refuse(f"{beta['release_id']} is not a beta of {release['release_id']}.")
    print(f"\nChanges since {beta['release_id']}:")
    if content.keys() != beta_content.keys():
        print(f"  PLATFORMS DIFFER: {sorted(beta_content)} -> {sorted(content)}")
    for platform in sorted(content.keys() & beta_content.keys()):
        new, old = content[platform], beta_content[platform]
        changed = [path for path in sorted(new.keys() | old.keys()) if new.get(path) != old.get(path)]
        print(f"  {' '.join(platform)}: {len(changed)} of {len(new)} files differ")
        for path in changed:
            print(f"    {'added  ' if path not in old else 'removed' if path not in new else 'changed'} {path}")
    for field in ("requires", "dependencies", "migration", "provides", "module", "mandatory"):
        if release.get(field) != beta.get(field):
            print(f"  {field}: {beta.get(field)} -> {release.get(field)}")
    if repository:
        result = subprocess.run(["git", "--no-pager", "diff", beta["source_commit"], release["source_commit"]],
                                cwd=repository, capture_output=True)
        if result.returncode:
            refuse("git cannot compare the two commits.")
        print(result.stdout.decode("utf-8", "replace") or "  The sources are the same.")
    else:
        print("  Sources were not compared: give --repo to see every changed line.")


def sign(options) -> None:
    directory = Path(options.directory)
    release, content = bundle.check(directory)
    if (directory / SIGNATURE).exists():
        refuse("The release is already signed.")
    keys = roles.load_trust(Path(options.trust)).release_keys
    show(release)
    if release["channel"] == "stable":
        if options.beta:
            beta, beta_content = bundle.verify(Path(options.beta), keys)
            compare(release, content, beta, beta_content, options.repo)
        elif options.without_beta:
            print("\nWARNING: this stable release was never a beta.")
        else:
            refuse("Give the signed beta with --beta, or --without-beta.")
    if input(f"\nType {release['release_id']} to sign it: ").strip() != release["release_id"]:
        refuse("Not confirmed.")
    signature = releases.sign(release, load_key(Path(options.key)))
    releases.verify(release, signature, keys)  # a key of another channel ends here
    if bundle.check(directory) != (release, content):
        refuse("The files changed while you were reading.")
    write_new(directory / SIGNATURE, pretty(signature))
    print(f"Signed by {signature['keyid']}.")


def verify(options) -> None:
    release, _ = bundle.verify(Path(options.directory), roles.load_trust(Path(options.trust)).release_keys)
    show(release)
    print("\nSignature and packages are valid.")


# ---------------------------------------------------------------------------
# Approval of a stable stream
# ---------------------------------------------------------------------------

def approve(options) -> None:
    """Signs the role of one stable stream. What was signed before comes from --history, not from the Controller."""
    draft, history, out = Path(options.draft), Path(options.history), Path(options.out)
    trust = roles.load_trust(Path(options.trust))
    data = (draft / "manifest.json").read_bytes()
    manifest = canonical.loads(data)
    stream = f"{manifest.get('product')}-{manifest.get('channel')}" if isinstance(manifest, dict) else ""
    if not stream.endswith("-stable") or stream not in roles.STREAMS:
        refuse("This is not the draft of a stable stream.")
    schema.check_manifest(manifest, *roles.STREAMS[stream])
    if canonical.dumps(manifest) != data:
        refuse("The manifest is not canonical.")

    place, version = history / stream, manifest["manifest_version"]
    before = {"releases": [], "revoked": []}
    latest = roles.newest(place, "manifest") if place.is_dir() else None
    if latest:
        before = canonical.loads(latest.read_bytes())
        if version <= before["manifest_version"]:
            refuse(f"Version {before['manifest_version']} was already signed. Make a draft with --version {before['manifest_version'] + 1}.")
    elif version != 1 and not options.new_history:
        refuse("There is no history of this stream. Find it, or accept the loss with --new-history.")

    known = {entry["release"]["release_id"]: entry for entry in before["releases"]}
    offered = {entry["release"]["release_id"]: entry for entry in manifest["releases"]}
    print(f"{stream}, version {before.get('manifest_version', 0)} -> {version}")
    lost = [item["release_id"] for item in before["revoked"] if item not in manifest["revoked"]]
    if lost:
        refuse(f"Revocations have disappeared: {', '.join(lost)}.")
    for release_id, entry in offered.items():
        releases.verify(entry["release"], entry["signature"], trust.release_keys)
        if release_id in known:
            if known[release_id] != entry:
                refuse(f"{release_id} differs from what was signed before.")
            continue
        directory = draft / "releases" / release_id
        if not directory.is_dir():
            refuse(f"The packages of {release_id} are missing in the draft.")
        release, _ = bundle.verify(directory, trust.release_keys)
        if release != entry["release"]:
            refuse(f"{release_id} in the manifest is not the one in the draft.")
        for older in before["releases"]:
            if older["release"]["component"] == release["component"]:
                releases.check_upgrade(release["version"], older["release"]["version"])
        print("\nNEW RELEASE", end="")
        show(release)
    for release_id in known.keys() - offered.keys():
        print(f"\nNo longer offered: {release_id}")
    for item in manifest["revoked"]:
        if item not in before["revoked"]:
            print(f"\nREVOKED: {item['release_id']}: {item['reason']}")

    wanted = f"{stream} {version}"
    if input(f"\nType {wanted} to publish this: ").strip() != wanted:
        refuse("Not confirmed.")
    role = roles.make_stream(manifest, data, datetime.now(timezone.utc))
    role.sign(roles.signer(load_key(Path(options.key))))
    trust.check_stream(stream, role, data)
    place.mkdir(parents=True, exist_ok=True)
    out.mkdir(parents=True, exist_ok=True)
    write_new(out / f"{stream}.json", role.to_bytes())
    write_new(out / f"{stream}.manifest.json", data)
    write_new(place / f"{version}.manifest.json", data)
    print(f"Signed until {role.signed.expires:%Y-%m-%d}. Bring {out} back to the Update Controller.")


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(required=True)
    command = commands.add_parser("keygen", help="create a key")
    command.add_argument("name", help="root-1, root-2, root-3, stable, beta-release or online")
    command.add_argument("--out", required=True)
    command.set_defaults(run=keygen)
    command = commands.add_parser("init", help="prepare root and targets metadata")
    for name in ("root", "stable", "beta", "url"):
        command.add_argument(f"--{name}", action="append", required=True)
    command.add_argument("--online", required=True)
    command.add_argument("--previous", help="the trust directory to replace")
    command.add_argument("--out", required=True)
    command.set_defaults(run=init)
    command = commands.add_parser("root", help="sign root and targets metadata")
    command.add_argument("directory")
    command.add_argument("--key", required=True)
    command.set_defaults(run=sign_root)
    command = commands.add_parser("release", help="check and sign a release")
    command.add_argument("directory")
    command.add_argument("--key", required=True)
    command.add_argument("--trust", required=True, help="trust directory")
    command.add_argument("--beta", help="directory of the signed beta")
    command.add_argument("--without-beta", action="store_true")
    command.add_argument("--repo", help="repository, to show the changed lines")
    command.set_defaults(run=sign)
    command = commands.add_parser("verify", help="check a signed release")
    command.add_argument("directory")
    command.add_argument("--trust", required=True)
    command.set_defaults(run=verify)
    command = commands.add_parser("approve", help="sign the draft of a stable stream")
    command.add_argument("draft")
    command.add_argument("--key", required=True)
    command.add_argument("--trust", required=True)
    command.add_argument("--history", required=True, help="kept on the signing computer: what was approved before")
    command.add_argument("--new-history", action="store_true")
    command.add_argument("--out", required=True)
    command.set_defaults(run=approve)
    options = parser.parse_args(arguments)
    try:
        options.run(options)
    except (TrustError, OSError, KeyError, ValueError) as error:
        print(f"Refused: {type(error).__name__ + ' ' if not isinstance(error, TrustError) else ''}{error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
