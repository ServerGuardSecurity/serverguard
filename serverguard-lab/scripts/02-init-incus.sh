#!/usr/bin/env bash
# ServerGuard Agent Lab — этап 1, шаг 2: первичная настройка Incus (sudo).
#
#  A. Проверки ДО создания пула: модуль btrfs, место на /, инвариант ENOSPC.
#  B. Пул btrfs "sglab" в разреженном loop-файле 20 GiB
#     (/var/lib/incus/disks/sglab.img). Проверка: файл действительно sparse,
#     квоты btrfs (qgroups) включаются, запись сверх квоты 1 GiB отклоняется.
#  C. Настройки сервера Incus:
#       images.auto_update_interval=0  — не перекачивать образы в фоне
#       core.https_address=127.0.0.1:8443 — API только на loopback, только по
#         клиентскому сертификату; снаружи недоступен.
#  D. СЕТЬ ХОСТА (требует вашего "yes"):
#       мост sglab0 10.77.0.1/24 с NAT, без IPv6, без проброса портов.
#       Incus добавит СВОЮ таблицу nftables "inet incus" (DHCP/DNS для моста
#       и masquerade 10.77.0.0/24) и включит net.ipv4.ip_forward=1.
#       Правила UFW хоста не трогаются.
#  E. Проект "sglab" с ограничениями (только непривилегированные контейнеры,
#     без proxy-устройств = без проброса портов наружу, без монтирования путей
#     хоста, без снимков/бэкапов, только сеть sglab0) и профиль по умолчанию:
#     512 MiB RAM, 1 CPU, диск 4 GiB, не более 1000 процессов.
#  F. Доверие сертификату data/incus-client.crt ТОЛЬКО для проекта sglab
#     (restricted). Затем пользователь удаляется из incus-admin: эта группа
#     даёт права, равные root, а лаборатории она больше не нужна.
set -euo pipefail
if [[ $EUID -ne 0 ]]; then exec sudo --preserve-env=SUDO_USER bash "$0" "$@"; fi
USER_NAME="${SUDO_USER:?run via sudo from your user}"
LAB_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BASE="$LAB_DIR/data/host-baseline"
POOL=sglab POOL_SIZE_GIB=20 RESERVE_GIB=10
G=$((1024*1024*1024))
ok()  { echo "  [OK]   $*"; }
bad() { echo "  [FAIL] $*"; exit 1; }

echo "== A. Предварительные проверки"
modprobe btrfs && grep -qw btrfs /proc/filesystems && ok "модуль ядра btrfs загружен" || bad "нет btrfs в ядре"
FREE=$(( $(stat -f -c '%a*%S' /) ))
NEED=$(( (POOL_SIZE_GIB + RESERVE_GIB) * G ))
echo "  свободно на /: $((FREE / G)) GiB, нужно для пула+резерва: $((NEED / G)) GiB"
(( FREE >= NEED )) && ok "инвариант ENOSPC выполним" || bad "мало места на /"
incus storage show "$POOL" >/dev/null 2>&1 && bad "пул $POOL уже существует" || true

echo "== B. Пул btrfs"
incus storage create "$POOL" btrfs size=${POOL_SIZE_GIB}GiB
IMG=/var/lib/incus/disks/$POOL.img
APPARENT=$(stat -c %s "$IMG"); ALLOC=$(( $(stat -c %b "$IMG") * 512 ))
echo "  loop-файл: размер $((APPARENT / G)) GiB, реально занято $((ALLOC / 1024 / 1024)) MiB"
(( ALLOC < 1*G )) && ok "файл разреженный" || bad "файл не разреженный"
MNT=$(findmnt -n -o TARGET -S "$(losetup -j "$IMG" | cut -d: -f1)" | head -1)
echo "  смонтирован: $MNT ($(findmnt -n -o OPTIONS "$MNT"))"

echo "  -- тест квоты: том 1 GiB, пишем 1.3 GiB случайных данных"
incus storage volume create "$POOL" quotatest size=1GiB >/dev/null
VOL="$MNT/custom/default_quotatest"
[[ -d $VOL ]] || bad "не найден $VOL"
btrfs qgroup show "$MNT" >/dev/null 2>&1 && ok "qgroups включены" || bad "qgroups не включены"
set +e
ERR=$(dd if=/dev/urandom of="$VOL/fill" bs=1M count=1300 status=none 2>&1); RC=$?
set -e
WROTE=$(( $(stat -c %s "$VOL/fill" 2>/dev/null || echo 0) / 1024 / 1024 ))
echo "  dd rc=$RC, записано ${WROTE} MiB: ${ERR:-нет ошибки}"
(( RC != 0 && WROTE <= 1100 )) && ok "квота 1 GiB соблюдается (${ERR##*: })" || bad "квота НЕ сработала"
rm -f "$VOL/fill"; sync
incus storage volume delete "$POOL" quotatest
btrfs filesystem sync "$MNT" >/dev/null 2>&1 || true
ALLOC2=$(( $(stat -c %b "$IMG") * 512 ))
echo "  loop-файл после теста: реально $((ALLOC2 / 1024 / 1024)) MiB"
fstrim "$MNT" >/dev/null 2>&1 && ALLOC3=$(( $(stat -c %b "$IMG") * 512 )) \
  && echo "  после fstrim: $((ALLOC3 / 1024 / 1024)) MiB (место возвращается хосту)"

echo "== C. Настройки сервера Incus"
incus config set images.auto_update_interval=0
incus config set core.https_address=127.0.0.1:8443
ok "API на 127.0.0.1:8443, фоновые обновления образов выключены"

echo "== D. Сеть хоста"
cat <<'EOF'
  Сейчас будет создан мост sglab0 (10.77.0.1/24, NAT, без IPv6).
  Изменения хоста: новый интерфейс sglab0, таблица nftables "inet incus",
  net.ipv4.ip_forward=1, dnsmasq слушает только 10.77.0.1. Проброса портов нет,
  UFW хоста не меняется.
EOF
read -r -p "  Создать мост? Введите yes: " ANSWER
[[ $ANSWER == yes ]] || bad "отменено пользователем (пул и настройки C остаются)"
incus network create sglab0 ipv4.address=10.77.0.1/24 ipv4.nat=true ipv6.address=none \
  dns.domain=sglab.internal
ok "мост sglab0 создан"

echo "== E. Проект sglab и профиль"
incus project create sglab \
  -c features.images=false -c features.profiles=true -c features.storage.volumes=true \
  -c features.networks=false \
  -c restricted=true \
  -c restricted.containers.privilege=unprivileged -c restricted.containers.nesting=block \
  -c restricted.containers.lowlevel=block -c restricted.devices.proxy=block \
  -c restricted.devices.disk=managed -c restricted.devices.nic=managed \
  -c restricted.devices.unix-char=block -c restricted.devices.unix-block=block \
  -c restricted.devices.gpu=block -c restricted.devices.usb=block -c restricted.devices.pci=block \
  -c restricted.devices.infiniband=block \
  -c restricted.virtual-machines.lowlevel=block -c restricted.networks.access=sglab0 \
  -c restricted.snapshots=block -c restricted.backups=block \
  -c limits.instances=6 -c limits.virtual-machines=0 -c limits.containers=6 \
  -c limits.memory=6GiB -c limits.cpu=6 -c limits.processes=6000 \
  -c limits.disk=${POOL_SIZE_GIB}GiB
incus profile device add default root disk path=/ pool="$POOL" size=4GiB --project sglab
incus profile device add default eth0 nic network=sglab0 name=eth0 --project sglab
incus profile set default --project sglab \
  limits.memory=512MiB limits.cpu=1 limits.processes=1000
ok "проект и профиль созданы"

echo "== F. Доступ лаборатории"
incus config trust add-certificate "$LAB_DIR/data/incus-client.crt" --name sglab-backend \
  --restricted --projects sglab
gpasswd -d "$USER_NAME" incus-admin >/dev/null || true
ok "сертификат доверен только для проекта sglab; $USER_NAME удалён из incus-admin"

echo "== Изменения хоста"
nft list ruleset > "$BASE/nft.after" 2>&1 || true
sysctl net.ipv4.ip_forward net.ipv6.conf.all.forwarding > "$BASE/sysctl.after"
ip -br addr > "$BASE/ip.after"
ss -ltnupH | grep -E '8443|10\.77' > "$BASE/listen.after" || true
chown -R "$USER_NAME:$USER_NAME" "$BASE"
diff "$BASE/sysctl.before" "$BASE/sysctl.after" || true
diff "$BASE/ip.before" "$BASE/ip.after" || true
cat "$BASE/listen.after"
echo "  nftables: было $(grep -c table "$BASE/nft.before") таблиц, стало $(grep -c table "$BASE/nft.after")"
echo "== Готово."
