#!/usr/bin/env bash
# ServerGuard Agent Lab — этап 1: установка пакетов хоста.
#
# Что делает (и ничего больше):
#   1. Сохраняет снимок состояния хоста ДО установки в data/host-baseline/
#      (список пакетов, правила nftables, sysctl ip_forward, сетевые интерфейсы).
#   2. Ставит из официального репозитория Ubuntu, без рекомендуемых пакетов:
#        incus-base  — демон Incus только для контейнеров (без QEMU/VM)
#        btrfs-progs — утилиты btrfs для пула хранения
#      11 пакетов, ~30 МБ загрузки, ~105 МБ на диске.
#   3. Добавляет пользователя в группу incus-admin (доступ к сокету Incus).
#
# НЕ делает: не создаёт сети, мосты, пулы, не трогает UFW/nftables хоста.
# Это делается следующими шагами, отдельно.
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  exec sudo --preserve-env=SUDO_USER bash "$0" "$@"
fi
USER_NAME="${SUDO_USER:?run via sudo from your user}"
LAB_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BASE="$LAB_DIR/data/host-baseline"
mkdir -p "$BASE"

echo "== Снимок состояния хоста до установки -> $BASE"
dpkg-query -W -f='${Package} ${Version}\n' | sort > "$BASE/packages.before"
nft list ruleset > "$BASE/nft.before" 2>&1 || true
sysctl net.ipv4.ip_forward net.ipv6.conf.all.forwarding > "$BASE/sysctl.before"
ip -br addr > "$BASE/ip.before"
df -B1 / > "$BASE/df.before"
chown -R "$USER_NAME:$USER_NAME" "$BASE"

echo "== Установка incus-base btrfs-progs (--no-install-recommends)"
apt-get update -qq
apt-get install -y --no-install-recommends incus-base btrfs-progs

echo "== Группа incus-admin для $USER_NAME"
usermod -aG incus-admin "$USER_NAME"

dpkg-query -W -f='${Package} ${Version}\n' | sort > "$BASE/packages.after"
chown "$USER_NAME:$USER_NAME" "$BASE/packages.after"
echo "== Новые пакеты:"
comm -13 "$BASE/packages.before" "$BASE/packages.after"
echo "== Готово. Сессии Claude сообщат, что установка завершена."
