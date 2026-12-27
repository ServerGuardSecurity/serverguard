#!/usr/bin/env bash
# ServerGuard Agent Lab — исправление сигналов внутри контейнеров (sudo).
#
# Проблема: Ubuntu 26.04 включает kernel.apparmor_restrict_unprivileged_unconfined=1,
# процессы непривилегированных контейнеров получают «стековую» метку
# incus-<имя>//&unconfined, а профиль Incus 6.0.5 разрешает сигналы только
# peer=@{profile_name}. Итог: systemd в контейнере не может остановить ни одну
# службу (агент ServerGuard продолжает работать после «stop»).
#
# Исправление (только для контейнеров проекта sglab, ядро и хост не меняются):
#   профиль default проекта sglab получает raw.apparmor:
#       signal peer=@{profile_name}//&unconfined,
#       ptrace peer=@{profile_name}//&unconfined,
#   Правила разрешают сигналы/ptrace ТОЛЬКО между процессами одного и того же
#   контейнера (@{profile_name} = профиль этого контейнера).
#
# Цена: Incus принимает raw.apparmor только если в проекте разрешены
# низкоуровневые ключи (restricted.containers.lowlevel=allow). Профиль может
# достаться и виртуальной машине, поэтому Incus проверяет и
# restricted.virtual-machines.lowlevel; ВМ в проекте всё равно невозможны
# (limits.virtual-machines=0), это разрешение ничего не открывает. Остальные
# ограничения проекта остаются: только непривилегированные контейнеры, без
# proxy-устройств, без путей хоста, без вложенности, только сеть sglab0.
# Код лаборатории сам отказывается отправлять raw.*/security.*/linux.* ключи
# (sglab/incus_api.py: guard_body).
set -euo pipefail
if [[ $EUID -ne 0 ]]; then exec sudo --preserve-env=SUDO_USER bash "$0" "$@"; fi
ok() { echo "  [OK]   $*"; }

echo "== Текущее состояние"
sysctl kernel.apparmor_restrict_unprivileged_unconfined
incus project get sglab restricted.containers.lowlevel || true
incus project get sglab restricted.virtual-machines.lowlevel || true
incus project get sglab limits.virtual-machines || true
echo
cat <<'EOF'
  Будет сделано:
    1) проект sglab: restricted.containers.lowlevel=allow и
       restricted.virtual-machines.lowlevel=allow (ВМ запрещены: limits.virtual-machines=0)
    2) профиль default проекта sglab: raw.apparmor с двумя правилами
       signal/ptrace peer=@{profile_name}//&unconfined
  Ядро, sysctl, UFW и сеть хоста НЕ меняются.
EOF
read -r -p "  Применить? Введите yes: " ANSWER
[[ $ANSWER == yes ]] || { echo "  отменено"; exit 1; }

[[ $(incus project get sglab limits.virtual-machines) == 0 ]] || { echo "  в проекте разрешены ВМ — не продолжаю"; exit 1; }
incus project set sglab restricted.containers.lowlevel=allow
incus project set sglab restricted.virtual-machines.lowlevel=allow
incus profile set default --project sglab raw.apparmor="signal peer=@{profile_name}//&unconfined,
ptrace peer=@{profile_name}//&unconfined,"
ok "правило добавлено"
incus profile get default raw.apparmor --project sglab
echo "== Профиль применяется к контейнеру при его следующем запуске."
echo "   Лаборатория перезапустит agent-1 и проверит остановку служб."
echo "== Готово."
