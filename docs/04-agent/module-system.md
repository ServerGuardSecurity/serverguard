# Модульная система агента

Диаграмма: [04 — модульная структура агента](../02-architecture/diagrams/04-agent-modules.png).

## Загрузчик

`sg_agent/core/module.py`, `discover()`:

1. Обходит пакет `sg_agent.modules` (`pkgutil.walk_packages`).
2. **Пакет** (папка с `__init__.py`) становится группой-переключателем; заголовок — `TITLE` из `__init__.py`.
3. **Файл** импортируется; первый подкласс `Module`, объявленный в этом файле, становится модулем. Имя = путь: `security/ssh_keys.py` → `security.ssh_keys`.
4. `options` класса дают вложенные переключатели: `security.ssh_logins.successful`.
5. Ошибка импорта одного файла пишется в журнал и не мешает остальным.

Каждый модуль получает `Context(central, events, is_enabled)` и вызывается методом `run()` раз в `interval()` секунд, пока включён. При выключении вызывается `forget_state()`: при повторном включении модуль строит новое базовое состояние и **не сообщает** о том, что изменилось, пока он был выключен.

## Список модулей

| Переключатель | Файл | Заголовок | Интервал | Что отправляет |
|---|---|---|---|---|
| `telemetry` | `modules/telemetry.py` | Память, диск и система | `interval_seconds` (5, мин. 2) | `/agents/telemetry` |
| `connections` | `modules/connections.py` | Проверка связи с подконтрольными серверами | 5 с без заданий; `watch.interval` (≥10, по умолчанию 30) | `/agents/connections` |
| `agent_relay` | `modules/agent_relay.py` → `sg_agent/relay2/` | Резервная доставка событий через соседей (relay v2) | 5 с | `/agents/relay/events`, события `relay_status`, `central_outage_log` |
| `security` | `modules/security/__init__.py` | Безопасность (группа) | — | — |
| `security.users` | `security/users.py` | Изменения пользователей Linux | `security_scan_interval` (15, мин. 5) | события |
| `security.ssh_keys` | `security/ssh_keys.py` | Изменения SSH-ключей | то же | события |
| `security.ssh_logins` (+ `.successful`, `.failed`) | `security/ssh_logins.py` | Входы по SSH | то же | события |
| `security.ports` | `security/ports.py` | Открытые порты | то же | события, `/agents/ports` |

Heartbeat и отправка очереди событий — **не модули**: они в `Runner` и работают всегда, даже если выключено всё.

---

## `telemetry`

1. **Назначение.** Показать Central, что сервер жив, и сколько у него ресурсов.
2. **Функции.** Читает `/proc/meminfo`, `shutil.disk_usage("/")`, `/etc/os-release`, `platform`.
3. **Отслеживает.** Ничего не сравнивает — снимок.
4. **Данные.** `operating_system` (`name`, `pretty_name`, `version`, `kernel`), `memory` (`total_bytes`, `used_bytes` = total − MemAvailable, `available_bytes`), `storage` для `/` (`total_bytes`, `used_bytes`, `free_bytes`), `system_info` (`cpu_count`, `architecture`).
5. **Права.** Обычные (root не обязателен).
6. **Зависимости.** stdlib.
7. **Передача.** `POST /api/v1/agents/telemetry` при каждом запуске; Central пороги `disk_high`, `memory_high` превращает в события.
8. **Ошибки.** Нет `/proc/meminfo` → пустая память; сетевые ошибки — через `Runner.attempt`.
9. **Тест.** `test_heartbeat_is_accepted_and_survives_disabled_telemetry` (`installer/tests/test_agent.py`); в лаборатории — сравнить с `free -b`, `df -B1 /`.
10. **Ограничения.** Нет загрузки CPU, сети, процессов, времени работы; только корневой раздел. В контейнере Incus `/proc/meminfo` показывает лимит контейнера (lxcfs), а `df /` — размер всего пула btrfs, а не квоту.

## `connections`

1. **Назначение.** Обязанность контроллера: пинговать серверы, которые назначил Central.
2. **Функции.** Одновременный `ping -n -q -c 1 -W 2` по всем целям; только адреса, прошедшие `ipaddress.ip_address` (никаких имён в командной строке).
3. **Отслеживает.** Изменение доступности; одна потеря — не потеря (`FAILURES_BEFORE_REPORT = 2`).
4. **Данные.** `results: [{id, ok}]`.
5. **Права.** Нужна возможность отправлять ICMP (`ping` с capability или root).
6. **Зависимости.** Утилита `ping`.
7. **Передача.** `POST /api/v1/agents/connections` только при изменении результатов.
8. **Ошибки.** Зависание `ping` ограничено таймаутом, процессы убиваются.
9. **Тест.** `test_controller_reports_only_changes`, `test_only_plain_addresses_are_pinged`, `test_real_ping`.
10. **Ограничения.** Пинг говорит о сетевой доступности узла, а не о работе агента или служб.

## `agent_relay`

1. **Назначение.** Доставка событий до Central через доверенных соседей, если прямой связи нет или она запрещена политикой; сообщение о потере связи с причиной и журнал простоя после её возврата.
2. **Функции.** mTLS 1.3 на порту 51821 (только `listen_addresses`), приём и передача конвертов, квитанции, обновление подписанной конфигурации через соседей, продление сертификата. Подробно: [agent-relay.md](../02-architecture/agent-relay.md).
3. **Отслеживает.** `central.failures`, `central.last_error`, `central.last_success`.
4. **Данные.** Содержимое событий зашифровано для Central; соседи видят только ID, источник, номер и время.
5. **Права.** root (ключ в `/etc/serverguard-agent/relay/`).
6. **Зависимости.** `cryptography` — только для этого модуля; без регистрации он не импортируется.
7. **Передача.** Конверты соседям или `POST /api/v1/agents/relay/events`; при потере Central — `relay_status` с причиной (Central создаёт `central_unreachable`), после возврата — `central_outage_log`.
8. **Ошибки.** До 16 соединений, 2 от одного соседа, кадр ≤ 256 КиБ, 600 событий в минуту от соседа.
9. **Тест.** `test_agent_relay.py`, `test_relay_v2_api.py`, `test_relay_crypto.py`, `test_outbox.py`.
10. **Ограничения.** Ничего не делает, пока сервер не зарегистрирован и Central не включил relay.

Модуль `relay` (v1, TCP 47600) удалён на этапе 6. Агент, у которого он ещё есть, получает в ответе heartbeat `relay: {"enabled": false}`, закрывает порт и забывает ключи.

## `security.users`

1. **Назначение.** Обнаружить создание, удаление и изменение учётных записей Linux.
2. **Функции.** `pwd.getpwall()` — сравнение с базовым состоянием.
3. **Отслеживает.** Появление и исчезновение имени; изменение `uid`, `gid`, `home`, `shell`.
4. **Данные.** `username`, `uid`, `gid`, `home`, `shell`; для изменения — `changes: {поле: {old, new}}`.
5. **Права.** Обычные.
6. **Зависимости.** stdlib, NSS системы (учитываются и LDAP/SSSD-пользователи, если NSS их перечисляет).
7. **Передача.** События `user_created`, `user_deleted`, `user_modified` (medium), категория `user_management`.
8. **Ошибки.** Первый запуск — только базовая линия, без событий.
9. **Тест.** `test_user_events_and_new_baseline_after_enable`; в лаборатории — `useradd`/`userdel`/`usermod -s` ([сценарии](../08-testing/scenarios.md)).
10. **Ограничения.** Не видит изменения паролей (`/etc/shadow`), групп (`/etc/group`, `sudo`), sudoers.

## `security.ssh_keys`

1. **Назначение.** Обнаружить добавление и удаление ключей SSH.
2. **Функции.** Для каждого пользователя с домашним каталогом читает `~/.ssh/authorized_keys` и `authorized_keys2`, вычисляет SHA-256 отпечаток каждого ключа.
3. **Отслеживает.** Появление и исчезновение пары «файл | отпечаток».
4. **Данные.** `username`, `key_type`, `fingerprint` (`SHA256:...`), `file`, `line`. **Сам ключ не отправляется.**
5. **Права.** root (чтение чужих домашних каталогов).
6. **Зависимости.** stdlib.
7. **Передача.** `ssh_key_added` (high), `ssh_key_removed` (medium), категория `ssh_access`.
8. **Ошибки.** Нечитаемый файл не считается пустым — сохраняются прежние ключи (нет ложных «удалён»). Неверные байты заменяются.
9. **Тест.** `SshKeysTest.test_options_comments_and_bad_bytes`.
10. **Ограничения.** Не видит `AuthorizedKeysFile` в нестандартных местах, `AuthorizedKeysCommand`, ключи в `/etc/ssh/authorized_keys/%u`.

## `security.ssh_logins`

1. **Назначение.** Сообщить об удачных и неудачных входах по SSH.
2. **Функции.** `journalctl --output=json --identifier=sshd --identifier=sshd-session _UID=0` с курсора; до 5000 записей за проход.
3. **Отслеживает.** `Accepted ...`, `Failed ...`, а при отключённых паролях — «Connection closed by authenticating user».
4. **Данные.** Успех: `username`, `source_ip`, `port`, `method`, `occurred_at`, `key`. Неудачи — сгруппированы по адресу: `attempts`, до 20 имён, методы, `first_at`, `last_at`.
5. **Права.** root (журнал sshd).
6. **Зависимости.** `journalctl`.
7. **Передача.** `ssh_login_success` (info), `ssh_login_failed` (low; ≥ 10 попыток в отчёте — medium).
8. **Ошибки.** Курсор недействителен (журнал очищен) → чтение с `since`. Строки от не-root (`logger`) не учитываются — защита от подделки. Имя пользователя может содержать « from … port …»: доверяется только последний адрес.
9. **Тест.** `SshLoginsTest` (3 теста).
10. **Ограничения.** Только journald; системы с rsyslog без journald не поддерживаются.

## `security.ports`

1. **Назначение.** Знать, какие программы принимают подключения, кому они доступны и что выглядит как атака.
2. **Функции.** Читает `/proc/net/{tcp,tcp6,udp,udp6}`, сопоставляет сокеты с процессами через `/proc/<pid>/fd`, распознаёт программу (61 известная: sshd, nginx, postgres, redis, …) или «вероятно» по номеру порта (45 известных номеров).
3. **Отслеживает.** Открытие и закрытие порта (после 2 проходов подряд), смену программы на порту, риски (`memory_only`, `program_deleted`, `writable_directory`, `shell`, `hidden_file`, `backdoor_port`, `exposed_service`, `unencrypted`, `unknown_owner`), оболочку на сокете (`reverse_shell`), полуоткрытые соединения ≥ 200 и ≥ 300 соединений одного адреса (`connection_flood`).
4. **Данные.** Протокол, порт, адрес, доступность (`local`, `all`, `internet`, …), программа, путь, пользователь, назначение, риски. **Командные строки не читаются** (могут содержать пароли).
5. **Права.** root (видеть чужие процессы).
6. **Зависимости.** stdlib.
7. **Передача.** События `port_opened` (medium; локальный — low), `port_closed` (info), `port_owner_changed` (high), `port_exposed` (medium), `port_suspicious` (high), `reverse_shell` (critical), `connection_flood` (high); больше 20 изменений сразу — одно событие. Снимок (до 500 портов, опасные первыми) — `POST /api/v1/agents/ports`.
8. **Ошибки.** Опасность сообщается сразу и один раз. Временные UDP-порты событий не создают. Управляющие символы в именах очищаются.
9. **Тест.** `installer/tests/test_agent_ports.py` (18 тестов, включая реальную систему: оболочка на сокете).
10. **Ограничения.** Правила файрвола не учитываются: «доступен всем» значит «слушает на всех адресах», а не «открыт в сети». Пакеты не отправляются, ничего не закрывается.

## Чего нет

| Область | Статус | Что понадобится |
|---|---|---|
| Создание и изменение служб systemd | 📋 | Модуль, сравнивающий список юнитов и файлы `/etc/systemd/system` |
| Мониторинг состояния служб | 📋 | `systemctl show`/D-Bus, плюс колонка `services` в телеметрии |
| Изменение `sshd_config` и `/etc/ssh/sshd_config.d/` | 📋 | Хеш и разбор эффективной конфигурации (`sshd -T`) |
| Целостность системных файлов | 📋 | Хеши выбранных путей |
| Сетевые интерфейсы и маршруты | 📋 | `/proc/net/route`, `/sys/class/net` |
| sudoers, группы, `/etc/shadow` | 📋 | Расширение `security.users` |
| Синхронизация времени | 📋 | `timedatectl show` |

Как добавить — [module-development.md](module-development.md).
