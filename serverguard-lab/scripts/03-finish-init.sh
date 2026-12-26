#!/usr/bin/env bash
# ServerGuard Agent Lab — завершение шагов E и F скрипта 02 (sudo).
# Пул, настройки сервера и мост sglab0 уже созданы скриптом 02.
# Отличие от 02: без limits.memory.swap=false — в ограниченном проекте это
# "низкоуровневый" ключ, а разрешать все низкоуровневые ключи (raw.lxc и т.п.)
# небезопасно. Сеть хоста этот скрипт НЕ меняет.
set -euo pipefail
if [[ $EUID -ne 0 ]]; then exec sudo --preserve-env=SUDO_USER bash "$0" "$@"; fi
USER_NAME="${SUDO_USER:?run via sudo from your user}"
LAB_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BASE="$LAB_DIR/data/host-baseline"
ok() { echo "  [OK]   $*"; }

echo "== E. Профиль проекта sglab"
incus profile show default --project sglab | grep -q 'pool: sglab' \
  || incus profile device add default root disk path=/ pool=sglab size=4GiB --project sglab
incus profile show default --project sglab | grep -q 'network: sglab0' \
  || incus profile device add default eth0 nic network=sglab0 name=eth0 --project sglab
incus profile set default --project sglab limits.memory=512MiB limits.cpu=1 limits.processes=1000
incus profile show default --project sglab
ok "профиль: 512 MiB, 1 CPU, 1000 процессов, диск 4 GiB, сеть sglab0"

echo "== F. Доступ лаборатории"
FP=$(openssl x509 -in "$LAB_DIR/data/incus-client.crt" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d : | tr A-F a-f)
if incus config trust list --format csv | grep -qi "${FP:0:12}"; then
  ok "сертификат уже доверен"
else
  incus config trust add-certificate "$LAB_DIR/data/incus-client.crt" --name sglab-backend \
    --restricted --projects sglab
fi
incus config trust list
gpasswd -d "$USER_NAME" incus-admin >/dev/null 2>&1 || true
ok "сертификат только для проекта sglab; $USER_NAME удалён из incus-admin"

echo "== Изменения хоста"
nft list ruleset > "$BASE/nft.after" 2>&1 || true
sysctl net.ipv4.ip_forward net.ipv6.conf.all.forwarding > "$BASE/sysctl.after"
ip -br addr > "$BASE/ip.after"
ss -ltnupH | grep -E ':8443|10\.77\.' > "$BASE/listen.after" || true
chown -R "$USER_NAME:$USER_NAME" "$BASE"
diff "$BASE/sysctl.before" "$BASE/sysctl.after" || true
diff "$BASE/ip.before" "$BASE/ip.after" || true
cat "$BASE/listen.after"
echo "  nftables таблицы: $(grep '^table' "$BASE/nft.after" | tr '\n' ' ')"
echo "== Готово."
