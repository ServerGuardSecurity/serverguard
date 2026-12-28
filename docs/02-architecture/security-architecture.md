# Архитектура безопасности

Диаграмма: [12 — архитектура системы безопасности](diagrams/12-security.png).

Механизмы разделены по назначению. Их нельзя подменять друг другом: шифрование транспорта не аутентифицирует пользователя, хеширование пароля не защищает файл настроек.

## 1. Защита транспорта

| Механизм | Где | Что защищает |
|---|---|---|
| TLS 1.2/1.3 на Nginx | `setup_https.py` (`ssl_protocols TLSv1.2 TLSv1.3`) | Конфиденциальность и целостность HTTP между клиентом/агентом и Central |
| **SHA-256 certificate pinning** у Desktop | `common/certificatepinning.h` | Подмену Central: принимается только сертификат с известным отпечатком (один или два — текущий и объявленный следующий), и только действующий по датам |
| **SHA-256 certificate pinning** у агента | `sg_agent/core/central.py` (`pinned_context`) | То же для агента. Сначала сертификат читается без отправки данных; если отпечатка нет в `certificate_sha256`/`certificate_sha256_next`, соединение рвётся. Без отпечатка — только сертификаты от известного центра сертификации |
| Плановая смена сертификата | `certificate.py prepare/activate` | Новый отпечаток объявляется в ответе heartbeat и при входе по уже проверенному соединению; агент принимает объявление, только если текущий отпечаток соединения есть в объявлении |
| Проверка ключа хоста SSH | `common/sshhostkey.cpp` | Подмену сервера при установке: ключ хоста запоминается и сверяется **до** отправки пароля |
| Agent Relay v2 | `relay_crypto.py`, `sg_agent/relay2/`, `relay_v2_api.py` | Посторонних на порту (mTLS 1.3, Relay CA), чтение и подмену событий посредником (шифрование для Central, подпись Ed25519 источника), петли, повторы, потерю событий у посредника. Подробно: [agent-relay.md](../02-architecture/agent-relay.md) |

## 2. Аутентификация и сеансы

| Механизм | Где | Параметры |
|---|---|---|
| **Argon2** (Argon2id, `argon2-cffi`, параметры по умолчанию) | `auth_api.py` `PasswordHasher` | Хеш пароля в `users.password_hash`. Для несуществующего пользователя проверяется фиктивный хеш — время ответа не выдаёт, есть ли учётная запись |
| Пароль | `PasswordChangeRequest` | 12–256 символов |
| **Ограничение попыток** по адресу | `too_many_failures` | 20 неудачных входов с одного IP за 15 минут → 429 |
| По учётной записи с одного адреса | `account_failures` | 5 неудач с этого адреса после последнего успешного входа за 15 минут → 429 |
| По учётной записи со всех адресов | там же | 50 неудач → 429 для всех и событие `account_locked` (high) |
| **Блокировка учётной записи** | `count_failed_password` | 5 неверных паролей **внутри сеанса** (подтверждение, смена пароля) → `locked_until = NOW() + 15 мин` и событие `account_locked`. При входе учётная запись по неудачам **не** блокируется (чтобы чужой не мог заблокировать владельца) — работают счётчики по адресу |
| **Срок действия токенов** | `sessions.py` | Access token 15 мин (клиенты без refresh — 60 мин); сеанс 12 ч; подтверждение паролем 10 мин |
| Refresh token | `sessions.py` | Одноразовый, хранится SHA-256 хеш; повторное предъявление отзывает весь сеанс |
| Формат access token | `issue_token` | `base64url(JSON).base64url(HMAC-SHA256)`, секрет `SERVERGUARD_AUTH_SECRET` (≥ 32 символа), поля `sub`, `username`, `iat`, `exp`, `iss`, `sid`. Отзыв — через строку `sessions` |
| **Смена пароля** | `POST /api/v1/auth/change-password` | Требует текущий пароль, при `must_change_password` остальные маршруты закрыты |
| Приглашения | `POST /api/v1/admin/invitations` | Срок 5–60 минут; временный пароль действует, только пока открыто приглашение |
| Агент | `infrastructure_api.py` | Enrollment token 30 мин, однократный; agent token в БД только как SHA-256; ротация с перекрытием (`next_token_hash`) |

## 3. Хранение секретов

| Механизм | Где | Что хранит |
|---|---|---|
| **AES-256-GCM** | `common/aesgcm.cpp` (OpenSSL) | Файлы Desktop: `central_config.dat`, `ssh_*.dat` (ключ Ed25519 программы, способы входа на серверы) |
| **DPAPI** (Windows) | `common/keyprotector_windows.cpp`, `CryptProtectData` | AES-ключ каждого файла, доступен только этому пользователю Windows на этом компьютере |
| Secret Service (Linux) | `common/keyprotector_unix.cpp`, QtKeychain | Мастер-ключ в связке ключей пользователя (GNOME Keyring, KWallet), им обёрнут AES-ключ файла |
| Токены сеанса Desktop | `AuthSession` | Только в памяти, на диск не пишутся |
| Пароли SSH | Desktop | Не сохраняются; Central их не принимает |
| `database.env` | Central, `/etc/serverguard/` | Пароль БД, `SERVERGUARD_AUTH_SECRET`, публичный адрес; права root |
| Ключ TLS Central | `/etc/serverguard/ssl/serverguard.key` | 0600 |
| `config.json` агента | `/etc/serverguard-agent/` | Agent token; 0600, каталог 0750 |
| Пароль SMTP | `organization_mail_settings` | Хранится зашифрованным, в ответы и журнал не попадает (`mail_api.py`) |

## 4. Разграничение доступа

| Уровень | Механизм |
|---|---|
| Роль → право | `ROLE_PERMISSIONS` (`infrastructure_api.py`): `super_admin`, `infrastructure_admin`, `ot_admin` — все права; `security_admin` — view+security; `operator`, `maintenance_support` — view+operate+security; `viewer` — view; `auditor` — view+security |
| Область | `admin_access_grants`: доступ к узлу иерархии включает всё ниже |
| Только чтение | `request_guard`: Viewer не может отправить изменяющий запрос, кроме собственных уведомлений и сеанса |
| Подтверждение | `operation_policy.ROUTES`: отзыв/настройка агента, enrollment, настройки карты и уведомлений, ключи безопасности, управление администраторами — пароль не старше 10 минут + `Idempotency-Key` |
| Защищённые операции | Удаление (архивирование) инфраструктуры и администраторов, смена полномочий: только Super Administrator, одобрение паролем или FIDO2-ключом, период ожидания, исполнение функцией БД |
| Права в БД | `serverguard_app` не может менять защищённые колонки напрямую (1.7.0) |
| Неподделываемые события | Типы событий Central (`operation_`, `security_key_`, `server_lost`, ...) от агента переименовываются в `agent.<тип>` |

## 5. Журналы и аудит

- Журнал HTTP-доступа и ошибок — JSON Lines в папке запуска, 90 дней (`audit_logger.py`, `SERVERGUARD_LOG_RETENTION_DAYS`).
- `audit_logs` в БД — без ограничения срока.
- `security_events` — важные бессрочно, обычные 7 дней (`retention_policies`, функция `sg_event_is_routine`).
- Журнал агента — journald.

## 6. Чего нет

📋 MFA при входе (таблица `user_mfa` не используется), 📋 шифрование БД на диске, 📋 mTLS для агентов, 📋 подпись обновлений агента (проверяется только SHA-256 архива клиента), 📋 ограничения systemd для службы агента кроме `NoNewPrivileges`.
