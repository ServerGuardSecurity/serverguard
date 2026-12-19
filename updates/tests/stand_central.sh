#!/bin/bash
# Tries the API and the database of Central on the throwaway system sg-stand.
# See docs/UPDATE_TESTING.md. Root. NEVER on a server that is in use: it creates
# a database superuser with a known password.
#
#   bash updates/tests/stand_central.sh tests [module]   the tests of installer/tests
#   bash updates/tests/stand_central.sh desktop          a trial Central for the desktop, until Ctrl+C
set -e

if [ "$(hostname)" != "sg-stand" ] || [ "$(id -u)" != 0 ]; then
    echo "This script works only as root on the test system sg-stand."
    exit 1
fi
SOURCE=$(cd "$(dirname "$0")/../.." && pwd)
WHEELS="$SOURCE/build/wheels/24.04"
TESTWHEELS="$SOURCE/build/testwheels"
for folder in "$WHEELS" "$TESTWHEELS"; do
    [ -d "$folder" ] || { echo "$folder is missing, see docs/UPDATE_TESTING.md."; exit 1; }
done

VENV=/root/central-venv
[ -d "$VENV" ] || python3 -m venv "$VENV"
"$VENV/bin/pip" install -q --disable-pip-version-check --no-index --find-links "$WHEELS" --require-hashes -r "$SOURCE/installer/fastapi/requirements.lock"
"$VENV/bin/pip" install -q --disable-pip-version-check --no-index --find-links "$TESTWHEELS" --find-links "$WHEELS" httpx2

systemctl start postgresql
runuser -u postgres -- psql -X -q -v ON_ERROR_STOP=1 -d postgres <<'SQL'
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sgtest') THEN
        CREATE ROLE sgtest SUPERUSER LOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'serverguard_app') THEN
        CREATE ROLE serverguard_app LOGIN;
    END IF;
END $$;
ALTER ROLE sgtest PASSWORD 'sgtest';
ALTER ROLE serverguard_app PASSWORD 'sgtest';
ALTER ROLE postgres PASSWORD 'sgtest';
SQL

# A copy: the tests write files and must not change the project.
WORK=$(mktemp -d /root/central.XXXXXX)
trap 'rm -rf "$WORK"' EXIT
cp -r "$SOURCE/installer" "$WORK/"
cd "$WORK/installer"
export PYTHONDONTWRITEBYTECODE=1
export SERVERGUARD_TEST_DSN="host=127.0.0.1 user=sgtest password=sgtest dbname=postgres"

case "${1:-tests}" in
    tests)
        if [ -n "$2" ]; then
            "$VENV/bin/python" -m unittest "$2"
        else
            "$VENV/bin/python" -m unittest discover -s tests -t .
        fi ;;
    desktop)
        "$VENV/bin/python" -m tests.desktop_central 58443 ;;
    *)
        echo "Unknown command: $1"
        exit 1 ;;
esac
