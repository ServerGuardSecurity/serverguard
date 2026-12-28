# Этап 6: прямой SSH и встроенный терминал — отчёт

> Дата: 2026-12-28. Предыдущий этап: [access-control-stage5.md](access-control-stage5.md).

## Как это устроено

```text
Desktop ──(1) POST /api/v1/ssh/sessions {server, login_user}──▶ Central   ssh.connect (+ .privileged для root)
Desktop ◀─(2) host, port, session id, valid_until ──────────── Central   запись в ssh_sessions, аудит
Desktop ══(3) SSH: ключ хоста → ключ программы/выбранный способ ══▶ Server   (SshClient, как раньше)
Desktop ──(4) heartbeat раз в минуту ──────────────────────────▶ Central   права проверяются заново
Desktop ──(5) end {reason, bytes_in, bytes_out} ───────────────▶ Central
```

- SSH-трафик, пароли, ключи и содержимое терминала **не проходят** ни Central, ни Relay. Central только разрешает и ведёт журнал.
- Heartbeat закрывает сессию, если доступ к серверу закончился (отозвана роль/область, добавлен deny), администратор завершил сессию (`ssh.sessions.terminate`) или наступил `valid_until` (конец роли или привязки). За 5 минут до конца — предупреждение в терминале.
- Ни одна системная роль не получила `ssh.connect` автоматически (В4): SSH даётся пользовательской ролью.
- Ограничение: Desktop, который не выполняет heartbeat (изменённый клиент), этим не остановить — серверная проверка появится на этапе 7 (SSH-сертификаты, подписанные Central).

## Что сделано

### Central

| Файл | Что |
|---|---|
| `migration_1.14.0_ssh_sessions.sql` (+ `schema.sql`, `migrate.py`) | `ssh_sessions`: кто, сервер, маршрут, логин, root или нет, IP клиента, начало, `valid_until`, последний heartbeat, конец и причина, байты, запрос завершения. История: удалять и менять начатое нельзя (триггер), конец пишется один раз; у API нет TRUNCATE |
| `ssh_api.py` | `POST /api/v1/ssh/sessions`, `POST .../{id}/heartbeat`, `POST .../{id}/end`, `GET /api/v1/ssh/sessions` (`ssh.sessions.view`, только серверы в области; свои — всегда), `POST .../{id}/terminate` (`ssh.sessions.terminate`) |

### Desktop

| Файл | Что |
|---|---|
| `common/terminal/terminalwidget.{h,cpp}` | Экран терминала на **libvterm** (xterm-256color): цвета (палитра Tango), жирный/курсив/подчёркивание/инверсия, UTF-8 и широкие символы, альтернативный экран (mc, vim, htop), курсор, история 5000 строк (колесо, Shift+PgUp/PgDn), выделение мышью и Ctrl+Shift+C, вставка Ctrl+Shift+V / Shift+Insert / средняя кнопка (bracketed paste), изменение размера → PTY |
| `common/ssh/sshptychannel.{h,cpp}` | Канал с PTY и shell на открытой сессии libssh; неблокирующее чтение по сокету и таймеру в потоке окон; учёт окна канала при записи; счётчики байтов |
| `common/ssh/sshsessionmanager.{h,cpp}` | Запрос к Central → вход на сервер через существующий `SshClient` (проверка ключа хоста до отправки секретов, ключ программы / файл ключа / пароль по `ssh_access.dat`) → вкладка терминала; heartbeat, конец доступа, отчёт о завершении. Окно «SSH-терминалы» с вкладками |
| `super_admin/access/sshsessionsview.{h,cpp}` | Вкладка «SSH-сессии» на странице «Доступ»: журнал, состояние (открыта / нет связи / завершается / завершена), завершение чужой сессии с причиной |
| `super_admin/assets/serverdetaildialog.*`, `mainwindow.*` | Кнопка «Терминал (SSH)...» в окне сервера (если у рабочего места есть `ssh.connect`; для конкретного сервера решает Central) |
| `CMakeLists.txt`, `tools/build_linux.sh` | libvterm (MIT) связывается статически: на Linux — `libvterm-dev` или распакованный пакет в `~/.cache/serverguard-build/libvterm`, на Windows — порт vcpkg; `SERVERGUARD_VTERM_ROOT` для другого места |

Выбор библиотеки (В7): libvterm — MIT, без зависимостей, есть в Ubuntu (`libvterm-dev` 0.3.3) и в vcpkg; QTermWidget не подходит (GPL, нет Windows, рассчитан на локальный pty). Проект уже собирает libssh и OpenSSL так же — пакет на Linux, vcpkg на Windows.

## Тесты

| Набор | Результат |
|---|---|
| `installer/tests/test_ssh_api.py` | 5 — сессия внутри области (адрес, без секретов, heartbeat, конец, аудит); отказы (системный Operator без SSH, сервер вне области — 404, root без `ssh.connect.privileged`, недопустимое имя); heartbeat после deny → `access_ended`; журнал и завершение только в своей области, повторное завершение — отказ; журнал — история (DELETE/UPDATE/TRUNCATE запрещены) |
| `installer/tests/test_migration_1_13.py` | обновление 1.12.0 → 1.13.0 → 1.14.0 = новая установка |
| `tests/terminal_test.cpp` (новый, `ctest -R terminal`) | экран, цвета и UTF-8; клавиши → байты (Enter, стрелки, Ctrl+C, Tab, Backspace), после конца ввод не уходит; история; размер → PTY; **настоящий shell через SshPtyChannel** к локальному тестовому `sshd` (127.0.0.1:2222, отдельные ключи в scratchpad): команда, `$TERM`, `stty size` после изменения размера, выход. 7/7 |
| Весь набор Central | 580 пройдено, те же 23 старых падения, новых нет |

Реальные серверы и production Central не использовались: тестовый `sshd` запускался из распакованного пакета `openssh-server` от обычного пользователя только на 127.0.0.1.

## Ограничения

- Хост и порт берутся из `management_ip`/`hostname` и `management_port` сервера; маршрут через bastion — этап 7.
- Подключение (вход по SSH) идёт в потоке окон, как у установки агента: окно на несколько секунд занято.
- Код выхода shell не ждётся (`ssh_channel_get_exit_status` может блокировать) — в журнале только причина конца.
