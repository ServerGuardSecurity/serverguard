# Хост лаборатории

## Аппаратная платформа (на 26.12.2026)

| Параметр | Значение |
|---|---|
| Модель | Lenovo IdeaPad Slim 5 16IRH10 |
| CPU | Intel Core i7-13620H: 10 ядер (6P + 4E), 16 потоков, VT-x |
| RAM | 22 GiB (23206 MiB видно системе), swap-файл 8 GiB |
| Диск | NVMe 953,9 GiB, размечено около 94 GiB; `/` ext4 92 GB, свободно 62–65 GB |
| ОС | Ubuntu 26.04.1 LTS, ядро 7.0.0-56-generic |
| Подсистемы | cgroup v2, AppArmor, `kernel.apparmor_restrict_unprivileged_unconfined=1` |
| Сеть | Wi-Fi `wlp3s0`, на 26.12.2026 192.168.0.105/24 |
| UFW хоста | неактивен (лабораторией не меняется) |
| Python | 3.14.4 |

## Установленные пакеты (`scripts/01-install-host.sh`)

`apt-get install --no-install-recommends incus-base btrfs-progs` → 11 пакетов: `incus-base`, `incus-client`, `btrfs-progs`, `lxcfs`, `liblxc1t64`, `liblxc-common`, `libcowsql0`, `libraft0`, `libsquashfs1`, `squashfs-tools-ng`, `attr`. Загрузка 30 МБ, на диске +99,7 МБ. Пакеты QEMU/KVM (`incus` полный, `qemu-system`) **не устанавливались**. Пересобран initramfs (триггер dracut). Снимок состояния до установки — `serverguard-lab/data/host-baseline/` (пакеты, nftables, sysctl, адреса, df).

## Изменения хоста

| Что | Было | Стало | Кем |
|---|---|---|---|
| Службы | — | `lxcfs.service`, `incus.socket`, `incus-startup.service`, `incusd` | пакеты |
| `net.ipv4.ip_forward` | 0 | 1 | Incus (сеть `sglab0`) |
| Интерфейс | — | `sglab0` 10.77.0.1/24 | `02-init-incus.sh` после `yes` |
| nftables | — | таблица `inet incus` (NAT и фильтр моста) | Incus |
| Слушающие порты | — | `incusd` 127.0.0.1:8443; `dnsmasq` 10.77.0.1:53 (tcp/udp) | `02-init-incus.sh` |
| Файл пула | — | `/var/lib/incus/disks/sglab.img` (разреженный 20 GiB) | `02-init-incus.sh` |
| Группа `incus-admin` | пользователь добавлен (01) | пользователь **удалён** (03) | скрипты |
| Доверенный сертификат Incus | — | `sglab-backend`, только проект `sglab` | `03-finish-init.sh` |
| UFW, правила файрвола хоста | — | **без изменений** | |
| Проброс портов наружу | — | **нет** | запрещён проектом |

`serverguard-lab/data/` (не в git): `incus-client.crt/.key` (EC P-384, 0600), `incus-server.crt` (закреплённый сертификат incusd), `ssh/id_ed25519` (ключ лаборатории, 0600), `ssh/known_hosts`, `ui-token` (0600), `settings.json` (после первого изменения настроек), `ui.log`, `stage1.log`, `host-baseline/`.

## Потребление в покое

| Компонент | RAM |
|---|---|
| incusd | ~96–115 МБ |
| lxcfs + dnsmasq | ~8 МБ |
| Интерфейс лаборатории (когда запущен) | ~29 МБ |
| Контейнер с агентом (работает) | ~240 МБ по cgroup (включая кэш), агент сам ~27 МБ |
