#!/usr/bin/env python3
"""Security keys and Super Administrators, for root on Central.

    cd /opt/serverguard/installer/fastapi
    PY=.venv/bin/python
    sudo $PY security_admin.py find-model --mds blob.jwt yubikey   # search the FIDO list
    sudo $PY security_admin.py allow-model --mds blob.jwt AAGUID   # allow one model
    sudo $PY security_admin.py disable-model AAGUID                # its keys stop working
    sudo $PY security_admin.py models
    sudo $PY security_admin.py keys
    sudo $PY security_admin.py confirm-key ID                      # first key, recovery, second approver
    sudo $PY security_admin.py appoint USERNAME                    # second Super Administrator
    sudo $PY security_admin.py verify                              # check all stored signatures again
    sudo $PY security_admin.py require-keys on                     # the password alone is no longer enough

blob.jwt is the signed list of the FIDO Alliance, https://mds3.fidoalliance.org/.
Its signature is checked before anything is read from it.

The API cannot do any of this: it has no right to these tables and functions.
"""

from __future__ import annotations

import argparse
import base64
import json
import sys
from datetime import date, datetime, UTC
from pathlib import Path
from uuid import UUID

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from fido2 import mds3
from fido2.utils import websafe_decode

import migrate
import security_keys
from notifications import record_event

MDS_ROOT = Path("/etc/ssl/certs/GlobalSign_Root_CA_-_R3.pem")  # named by the FIDO Alliance
MDS_HOST = "mds.fidoalliance.org"
# A model with one of these has a known weakness.
BAD_STATUS = {
    "REVOKED",
    "USER_VERIFICATION_BYPASS",
    "ATTESTATION_KEY_COMPROMISE",
    "USER_KEY_REMOTE_COMPROMISE",
    "USER_KEY_PHYSICAL_COMPROMISE",
}


def read_list(path: Path, root: Path) -> mds3.MetadataBlobPayload:
    """The FIDO list, after checking that the FIDO Alliance signed it."""
    blob = path.read_bytes().strip()
    chain = [
        x509.load_der_x509_certificate(base64.b64decode(item))
        for item in json.loads(websafe_decode(blob.split(b".")[0])).get("x5c", [])
    ]
    trusted = x509.load_pem_x509_certificate(root.read_bytes())
    payload = mds3.parse_blob(blob, trusted.public_bytes(Encoding.DER))
    # The library does not look at names and dates, and the root signs many others.
    names = chain[0].extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    if MDS_HOST not in names.get_values_for_type(x509.DNSName):
        raise RuntimeError("The list was not signed by the FIDO Alliance.")
    now = datetime.now(UTC)
    if any(not item.not_valid_before_utc <= now <= item.not_valid_after_utc for item in chain):
        raise RuntimeError("The certificate of the list is not valid today.")
    if payload.next_update < date.today():
        raise RuntimeError(f"The list is out of date since {payload.next_update}. Download it again.")
    return payload


def problem(entry: mds3.MetadataBlobPayloadEntry) -> str | None:
    """Why a model cannot be used."""
    statement = entry.metadata_statement
    if not entry.aaguid or statement is None:
        return "not a FIDO2 device"
    bad = BAD_STATUS & {str(report.status) for report in entry.status_reports}
    if bad:
        return "known weakness: " + ", ".join(sorted(bad))
    if "hardware" not in statement.key_protection or "internal" in (statement.attachment_hint or []):
        return "not a separate hardware device"
    if "basic_full" not in statement.attestation_types or not statement.attestation_root_certificates:
        return "cannot prove its origin"
    return None


def find_model(cur, arguments) -> None:
    for entry in read_list(arguments.mds, arguments.root).entries:
        statement = entry.metadata_statement
        if entry.aaguid and statement and arguments.text.lower() in statement.description.lower():
            print(entry.aaguid, "|", statement.description, "|", problem(entry) or "can be allowed")


def allow_model(cur, arguments) -> None:
    payload = read_list(arguments.mds, arguments.root)
    entry = next((e for e in payload.entries if e.aaguid and UUID(str(e.aaguid)) == arguments.aaguid), None)
    reason = "not in the list" if entry is None else problem(entry)
    if reason:
        raise RuntimeError(f"This model is not allowed: {reason}.")
    name, roots = entry.metadata_statement.description, list(entry.metadata_statement.attestation_root_certificates)
    cur.execute(
        """INSERT INTO security_key_models (aaguid, name, roots) VALUES (%s,%s,%s)
                   ON CONFLICT (aaguid) DO UPDATE SET name=EXCLUDED.name, roots=EXCLUDED.roots, disabled_at=NULL""",
        (arguments.aaguid, name[:255], roots),
    )
    journal(cur, "model_allowed", "Разрешена модель ключей безопасности", arguments.aaguid, name)
    print("Allowed:", name)


def disable_model(cur, arguments) -> None:
    cur.execute(
        "UPDATE security_key_models SET disabled_at=NOW() WHERE aaguid=%s AND disabled_at IS NULL RETURNING name",
        (arguments.aaguid,),
    )
    row = cur.fetchone()
    if row is None:
        raise RuntimeError("This model is not allowed at the moment.")
    journal(cur, "model_disabled", "Запрещена модель ключей безопасности", arguments.aaguid, row[0])
    print("Disabled:", row[0])


def journal(cur, event: str, title: str, aaguid: UUID, name: str) -> None:
    details = {"username": "root", "model": name, "aaguid": str(aaguid)}
    cur.execute(
        "SELECT sg_audit(NULL,%s,'security_key_model',%s,'success',%s::jsonb)",
        ("root.security_key_" + event, str(aaguid), json.dumps(details)),
    )
    record_event(cur, "security_key_" + event, "high", title, details=details)


def list_models(cur, arguments) -> None:
    cur.execute("SELECT aaguid, name, disabled_at IS NULL FROM security_key_models ORDER BY name")
    for aaguid, name, allowed in cur.fetchall():
        print(aaguid, "|", name, "|", "allowed" if allowed else "disabled")


KEYS = """SELECT k.public_id, u.username, k.kind, k.label, m.name, k.fingerprint,
                 CASE WHEN k.revoked_at IS NOT NULL THEN 'revoked' WHEN k.confirmed_at IS NULL THEN 'not confirmed'
                      WHEN k.vouched THEN 'confirmed on Central' ELSE 'confirmed' END
          FROM security_keys k JOIN users u ON u.id=k.user_id JOIN security_key_models m ON m.aaguid=k.aaguid"""


def list_keys(cur, arguments) -> None:
    cur.execute(KEYS + " ORDER BY u.username, k.id")
    for row in cur.fetchall():
        print(" | ".join(str(value) for value in row))


def confirm_key(cur, arguments) -> None:
    cur.execute(KEYS + " WHERE k.public_id=%s AND k.revoked_at IS NULL", (arguments.key,))
    row = cur.fetchone()
    if row is None:
        raise RuntimeError("There is no such key, or it was revoked.")
    print(f"Owner:       {row[1]}\nKey:         {row[2]} {row[3]} ({row[4]})\nFingerprint: {row[5]}")
    print("Ask the owner in person or by phone to read the fingerprint from their screen.")
    if not arguments.yes and input("Is it the same? Type yes: ").strip().lower() != "yes":
        raise RuntimeError("Not confirmed.")
    cur.execute("SELECT sg_root_confirm_key(%s)", (arguments.key,))
    print("Confirmed. It can be used for CRITICAL operations 24 hours after its first confirmation.")


def appoint(cur, arguments) -> None:
    cur.execute("SELECT sg_root_appoint_super_admin(%s)", (arguments.username,))
    print("Super Administrator:", arguments.username)


def require_keys(cur, arguments) -> None:
    """Switches the requirement of the policy on or off. Operations that were
    approved with the password before are not carried out any more."""
    required = arguments.state == "on"
    if required:
        cur.execute("""SELECT u.username, EXISTS (SELECT 1 FROM security_keys k WHERE sg_key_usable(k.id, u.id))
                       FROM users u WHERE sg_is_super(u.id) ORDER BY u.username""")
        people = cur.fetchall()
        if not any(has_key for _, has_key in people):
            raise RuntimeError("No Super Administrator has a working security key.")
        for name, has_key in people:
            if not has_key:
                print("Without a working key:", name)
    cur.execute(
        "UPDATE protected_settings SET keys_required=%s WHERE keys_required<>%s RETURNING 1", (required, required)
    )
    if cur.fetchone():
        event = "security_key_required" if required else "security_key_not_required"
        title = "Ключи безопасности теперь обязательны" if required else "Ключи безопасности больше не обязательны"
        cur.execute(
            "SELECT sg_audit(NULL,%s,'protected_settings','keys_required','success','{}'::jsonb)", ("root." + event,)
        )
        record_event(cur, event, "high" if required else "critical", title, details={"username": "root"})
    print("Security keys are required." if required else "The password is enough, keys are not required.")


def verify(cur, arguments) -> None:
    """Finds approvals and keys that were written without a real device."""
    failures = passwords = 0
    cur.execute("SELECT id, public_id FROM security_keys ORDER BY id")
    checks = [("key", public_id, security_keys.check_key, key) for key, public_id in cur.fetchall()]
    cur.execute("""SELECT public_id FROM protected_operations o
                   WHERE status='EXECUTED' OR EXISTS (SELECT 1 FROM operation_approvals WHERE operation_id=o.id)
                   ORDER BY id""")
    checks += [("operation", row[0], security_keys.check_approvals, row[0]) for row in cur.fetchall()]
    for kind, public_id, check, argument in checks:
        try:
            passwords += check(cur, argument) or 0
        except security_keys.Rejected as error:
            failures += 1
            print(f"NOT GENUINE: {kind} {public_id}: {error}")
    print(f"Checked: {len(checks)}, not genuine: {failures}")
    if passwords:
        print(f"Approved with the password, so there is no signature to check: {passwords}")
    if failures:
        raise RuntimeError("There are records without a valid signature.")


def parse(arguments: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Security keys of ServerGuard, for root on Central.")
    commands = parser.add_subparsers(required=True, metavar="command")

    def command(name: str, action, text: str) -> argparse.ArgumentParser:
        added = commands.add_parser(name, help=text)
        added.set_defaults(action=action)
        return added

    for name, action, text in (
        ("find-model", find_model, "search the FIDO list"),
        ("allow-model", allow_model, "allow a model of security keys"),
    ):
        item = command(name, action, text)
        item.add_argument("--mds", type=Path, required=True, help="the file from https://mds3.fidoalliance.org/")
        item.add_argument("--root", type=Path, default=MDS_ROOT, help="certificate that signs the list")
        item.add_argument(
            *(("text",) if action is find_model else ("aaguid",)), type=str if action is find_model else UUID
        )
    command("disable-model", disable_model, "keys of this model stop working").add_argument("aaguid", type=UUID)
    command("models", list_models, "show the allowed models")
    command("keys", list_keys, "show all security keys")
    item = command("confirm-key", confirm_key, "confirm a key after comparing its fingerprint")
    item.add_argument("key", type=UUID)
    item.add_argument("--yes", action="store_true", help="the fingerprint was compared already")
    command("appoint", appoint, "make an administrator a Super Administrator").add_argument("username")
    command("verify", verify, "check all stored signatures again")
    command("require-keys", require_keys, "whether approvals need a security key").add_argument(
        "state", choices=("on", "off")
    )
    return parser.parse_args(arguments)


def main() -> int:
    arguments = parse()
    with migrate.connect(migrate.load_config()) as connection, connection.cursor() as cur:
        arguments.action(cur, arguments)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:  # noqa: BLE001 - last resort of a command line program: report and exit
        print(f"FAILED: {error}", file=sys.stderr)
        raise SystemExit(1) from None
