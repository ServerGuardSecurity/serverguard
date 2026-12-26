# Мини-серверы (контейнеры)

Диаграмма: [17 — жизненный цикл лабораторного контейнера](../02-architecture/diagrams/17-lab-container-lifecycle.drawio).

## Атрибуты

| Атрибут | Где хранится |
|---|---|
| Идентификатор и имя | имя экземпляра Incus: `^[a-z][a-z0-9-]{1,30}[a-z0-9]$` |
| Версия Ubuntu | `user.sglab.version`, `image.release` (`jammy` / `noble`) |
| IP | `user.sglab.ip`, `devices.eth0.ipv4.address` |
| RAM (выделено) | `limits.memory` (512–1024 MiB) |
| CPU | `limits.cpu` (1–4) |
| Диск | `devices.root.size` (2–32 GiB) |
| Установленные группы пакетов | `user.sglab.provision` (JSON) |
| Фактическое потребление | `GET /1.0/instances/<имя>/state`: `memory.usage`, `cpu.usage`, `disk.root.usage`, `network`, `processes` |

## Жизненный цикл

```
create ─▶ [Stopped] ─start─▶ [Running] ─stop─▶ [Stopped]
             ▲                 │  │
             │                 │  └─restart─▶ [Running]
             │                 └─reset─▶ сохранить ключи хоста SSH в памяти → delete → create (тот же IP, лимиты) → provision → вернуть ключи
             └──────────── delete (ввести имя) ─▶ удалён, том освобождён, ключ хоста убран из known_hosts
```

### Создание (`lab.create`)

1. Проверка имени, версии, лимитов, IP; `limits.check_create` (место, лимиты лаборатории).
2. `POST /1.0/instances` из образа `ubuntu/<версия>` (сервер `images.linuxcontainers.org`), профиль `default`, `eth0` с закреплённым IP, `root` с квотой.
3. Запуск (`limits.check_start`), ожидание IP.
4. `provision`: группы пакетов `python`, `ssh`, `ufw`, `git`, `net-tools`; SSH-ключ лаборатории в `/root/.ssh/authorized_keys`; `/etc/ssh/sshd_config.d/10-sglab.conf` (`PasswordAuthentication no`, `KbdInteractiveAuthentication no`, `PermitRootLogin prohibit-password`, `X11Forwarding no`); `ufw default deny incoming`, `allow outgoing`, `allow 22/tcp`, `enable`.

### Сброс (`lab.reset`)

Пересоздаёт контейнер с теми же параметрами (около 30 с). Сохраняются IP и ключи хоста SSH — ServerGuard Desktop не получит «ключ хоста изменился». **Агент ServerGuard и все данные удаляются**: его нужно установить заново из Desktop (адрес и способ входа прежние).

### Удаление (`servers.delete`)

Требует подтверждения вводом имени сервера. Принудительная остановка, удаление экземпляра и тома, удаление ключа хоста из `data/ssh/known_hosts`. Запись сервера в Central **остаётся** — её архивирует администратор защищённой операцией.

## Пакеты (белый список, `sglab/software.py`)

| Группа | Пакеты |
|---|---|
| `python` | `python3`, `python3-pip`, `python3-venv` |
| `ssh` | `openssh-server` |
| `ufw` | `ufw` |
| `git` | `git` |
| `agent-deps` | `python3`, `systemd`, `iproute2`, `ca-certificates` (агенту нужна только stdlib) |
| `net-tools` | `iproute2`, `netcat-openbsd` (для проверки портов) |

Версии проверяются командами (`python3 --version`, `pip --version`, `ssh -V`, `ufw version`, `git --version`). Пример на 24.04: Python 3.12.3, pip 24.0, OpenSSH 9.6p1, ufw 0.36.2, Git 2.43.0.

## Команды внутри контейнера

`POST /api/servers/<имя>/exec` выполняет команду **только внутри контейнера** через `incus exec`, списком аргументов без оболочки хоста, с отказом для `rm -rf /`, `mkfs`, `dd of=/dev/`, `shutdown`, `reboot`, `halt`, `poweroff`. На хосте команды не выполняются никогда.
