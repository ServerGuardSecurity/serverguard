# Архитектура Desktop

Общая схема слоёв и классов — [02-architecture/desktop-architecture.md](../02-architecture/desktop-architecture.md). Диаграмма: [05 — Desktop](../02-architecture/diagrams/05-desktop.drawio).

## Запуск

`main.cpp`: обработчик сообщений Qt пишет в `%TEMP%\serverguard_client.log` (на Linux — `/tmp/serverguard_client.log`), 2 МБ с одним архивом `.old`; организация и программа — `ServerGuard`; `Theme::install`, `Language::install` (язык системы, затем выбранный); `StartWindow`; `ProgramUpdate::started` (завершение самообновления); `setQuitOnLastWindowClosed(false)`.

## Сетевой слой

| Класс | Файл | Назначение |
|---|---|---|
| `ApiClient` | `common/apiclient.{h,cpp}` | Один `QNetworkAccessManager`; добавляет `Authorization`, `X-Request-ID`, `Idempotency-Key`; проверяет сертификат по отпечатку; при `confirmation_required` спрашивает пароль (`QInputDialog`) и повторяет; режимы `Auth::Session` и `Auth::None` |
| `AuthSession` | `common/authsession.{h,cpp}` | Access и refresh token в памяти; таймер `renewInTime` продлевает заранее; одно продление на всех (повторное использование refresh-токена отозвало бы сеанс); загрузка объявленных отпечатков `GET /api/v1/server/certificate` и сохранение в `central_config.dat` |
| `ConnectionState` | `common/connectionstate.h` | «На связи» — только после ответа защищённого маршрута по проверенному TLS |
| `certificatepinning.h` | `common/` | Единственное место решения, принадлежит ли сертификат Central |

## Хранение на компьютере

| Файл (в `%APPDATA%\ServerGuard\Central` или `~/.config/ServerGuard/Central`) | Содержимое |
|---|---|
| `central_config.dat` | Адрес Central и отпечатки (паролей и токенов нет) |
| `ssh_identity.dat` | Закрытый ключ Ed25519 программы |
| `ssh_hosts.dat` | Подтверждённые ключи хостов SSH |
| `ssh_access.dat` | Способ входа на каждый сервер (метод и путь к ключу) |

Формат `SGCFG2`: AES-256-GCM, способ защиты ключа записан в файле и покрыт тегом GCM; `SGCFG1` прежних версий читается и переписывается. Файл без шифрования или изменённый не принимается (`SecureConfig::LoadState`).

## Окна по ролям

- Super Administrator и роли с изменением — `MainWindow` (`super_admin/`).
- Viewer — `ViewerWindow` (`viewer/`): инфраструктура и ответственные, только чтение (`/api/v1/viewer/*`).

## Обработка ошибок

- Ответ `{"success": false, "message"}` показывается пользователю; `code` используется для действий (`confirmation_required` → запрос пароля, `invitation_expired`, `too_many_attempts`).
- Конец сеанса (`401`) → `AuthSession::endReason`, возврат к входу.
- Ошибки SSH выводятся в окно консоли (`ConsoleWindow`) по шагам `[1/5]...[5/5]`.

## Переводы и тема

Тексты в коде английские, переводы — `translations/serverguard_<язык>.ts`; заголовки событий Central (русские) переводит `common/i18n/centraltexts.cpp`. Тема — `common/theme/theme.qss`.
