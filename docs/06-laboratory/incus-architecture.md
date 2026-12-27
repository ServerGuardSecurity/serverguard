# Incus в лаборатории

## Версия и состав

Incus **6.0.5** из репозитория Ubuntu 26.04, пакет `incus-base` (только контейнеры). Демон `incusd`, API:

- локальный сокет `/var/lib/incus/unix.socket` — только root и `incus-admin`;
- HTTPS `127.0.0.1:8443` (`core.https_address`) — для лаборатории, по клиентскому сертификату.

Фоновое обновление образов выключено (`images.auto_update_interval=0`): образ скачивается один раз.

## Проект `sglab`

Всё, что создаёт лаборатория, живёт в отдельном проекте Incus; проект `default` не затрагивается.

| Настройка | Значение | Смысл |
|---|---|---|
| `features.images` | `false` | Образы общие с `default`: один и тот же образ не скачивается дважды |
| `features.networks` | `false` | Сети общие; проект пользуется только `sglab0` |
| `features.profiles` | `true` | Свой профиль `default` |
| `restricted` | `true` | Включены ограничения |
| `restricted.containers.privilege` | `unprivileged` | Только непривилегированные (root в контейнере — не root хоста) |
| `restricted.containers.nesting` | `block` | Без вложенных контейнеров |
| `restricted.containers.lowlevel` | `allow` | Нужно только для `raw.apparmor` в профиле (см. AppArmor ниже); сама лаборатория `raw.*` не отправляет (`guard_body`) |
| `restricted.devices.proxy` | `block` | **Нельзя пробросить порт** наружу |
| `restricted.devices.disk` | `managed` | Только тома пула, нельзя смонтировать путь хоста |
| `restricted.devices.nic` | `managed`, `restricted.networks.access=sglab0` | Только сеть `sglab0` |
| `restricted.devices.gpu/pci/usb/infiniband/unix-block/unix-char` | `block` | Никаких устройств хоста |
| `restricted.snapshots`, `restricted.backups` | `block` | Снимков и резервных копий нет: экономия места |
| `limits.virtual-machines` | 0 | ВМ запрещены; `restricted.virtual-machines.lowlevel=allow` нужен Incus для проверки профиля и ничего не открывает |
| `limits.instances`, `limits.containers` | 6 | |
| `limits.memory` | 6 GiB | второй уровень защиты поверх проверок лаборатории |
| `limits.cpu` | 6 | |
| `limits.processes` | 6000 | |
| `limits.disk` | 20 GiB | |

Профиль `default` проекта: `limits.memory=512MiB`, `limits.cpu=1`, `limits.processes=1000`, `root` (пул `sglab`, `size=4GiB`), `eth0` (сеть `sglab0`). `limits.memory.swap` задать нельзя (низкоуровневый ключ запрещён проектом), поэтому контейнер может использовать swap хоста.

## Доступ лаборатории

Клиент `sglab/incus_api.py` (stdlib): TLS к `127.0.0.1:8443` с сертификатом `data/incus-client.crt`, сертификат сервера закреплён (`data/incus-server.crt`). Сертификат доверен **только для проекта `sglab`**: лаборатория не видит и не меняет другие проекты, сети и пулы. Пользователь удалён из `incus-admin` (членство в этой группе равносильно root).

Дополнительно клиент сам отказывается (`guard_body`):

- менять профили, проекты, сети, пулы, сертификаты (`/1.0/profiles`, `/1.0/projects`, `/1.0/networks`, `/1.0/storage-pools`, `/1.0/certificates` — только `GET`);
- ставить ключи `raw.*`, `security.*`, `linux.*`, `boot.host_shutdown`;
- подключать устройства, кроме корневого диска (`path=/`, без `source`) и `nic` в `sglab0`.

## AppArmor на Ubuntu 26.04

С `kernel.apparmor_restrict_unprivileged_unconfined=1` процессы контейнера получают «стековую» метку `incus-sglab_<имя>_</var/lib/incus>//&unconfined`, а шаблон профиля Incus 6.0.5 разрешает сигналы только `peer=@{profile_name}`. Итог: **systemd внутри контейнера не может послать сигнал своим процессам** — `systemctl stop`/`restart` любой службы (агент, ssh) не завершает процесс (`Failed to kill main process: Permission denied`, `remains running after unit stopped`); после перезапуска агента работают два процесса с одним токеном. Аудит ядра: `apparmor="DENIED" operation="signal" ... peer="incus-sglab_agent-1_</var/lib/incus>//&unconfined"`.

Исправление, подготовленное в `scripts/04-apparmor-signals.sh` (запускаю вручную, нужен sudo):

```
incus project set sglab restricted.containers.lowlevel=allow
incus project set sglab restricted.virtual-machines.lowlevel=allow
incus profile set default --project sglab raw.apparmor="signal peer=@{profile_name}//&unconfined,
ptrace peer=@{profile_name}//&unconfined,"
```

Второй ключ нужен потому, что Incus проверяет настройки профиля и для контейнеров, и для ВМ: без него `raw.apparmor` отклоняется («Use of low-level config "raw.apparmor" on profile "default" … is forbidden»). ВМ в проекте всё равно невозможны (`limits.virtual-machines=0`, скрипт это проверяет).

Правила разрешают сигналы и ptrace **только между процессами одного контейнера**. Ядро и sysctl хоста не меняются. Цена: в проекте разрешаются низкоуровневые ключи; от их использования лабораторию удерживает `guard_body`, остальные ограничения проекта остаются. Остаточный риск — кража `data/incus-client.key`. Альтернатива (не выбрана): `sysctl kernel.apparmor_restrict_unprivileged_unconfined=0` ослабляет весь хост. Источник: обсуждение «AppArmor blocks sending signals on Ubuntu 25.04 host» на discuss.linuxcontainers.org.

Применено 27.12.2026. После перезапуска контейнеров `systemctl stop/start serverguard-agent` в `agent-1` и `agent-2` работает, PostgreSQL в `central-dev` останавливается и перезапускается штатно.
