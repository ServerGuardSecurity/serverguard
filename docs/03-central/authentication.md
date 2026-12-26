# Аутентификация и разграничение доступа Central

Общая картина всех механизмов безопасности — [02-architecture/security-architecture.md](../02-architecture/security-architecture.md). Здесь — последовательности и правила для администраторов.

## Первый Super Administrator

`server.py --register-stdin` (запускается Desktop по SSH при установке). Под `pg_advisory_xact_lock` проверяет, что Super Administrator ещё не существовал, имя `[A-Za-z0-9_.-]{3,64}`, пароль ≥ 12 символов, хеширует пароль Argon2 и вызывает `sg_bootstrap_super_admin`. Повторно создать первого администратора нельзя (`403`).

## Вход

```
Desktop                         Central                                  PostgreSQL
  │ POST /auth/login ───────────▶│ account_failures / too_many_failures ─▶ login_attempts
  │                               │  ≥ порогов → 429
  │                               │ SELECT users ... FOR UPDATE
  │                               │ нет / отключён / заблокирован → фиктивная проверка Argon2 → 401
  │                               │ Argon2 verify
  │                               │  неверно → 401 (+ событие при 50 неудачах со всех адресов)
  │                               │  must_change_password и приглашение закрыто → 403
  │                               │ create_session (sessions, refresh token)
  │◀── token, refresh_token ──────│ remember_attempt(success)
```

Порог отказов: 20 неудачных попыток с адреса за 15 минут; 5 с этого адреса по одному имени после его последнего успешного входа; 50 по имени со всех адресов. Счётчики не зависят от того, существует ли имя.

## Проверка каждого запроса (`verify_token`)

1. Схема `Bearer`, подпись HMAC-SHA256 секретом `SERVERGUARD_AUTH_SECRET`, `iss = "ServerGuard Central"`, `exp` в будущем, `sid` — UUID, `sub` — число.
2. Сеанс `sid` активен, не истёк; пользователь активен, не удалён.
3. Если `must_change_password` — доступ только к смене пароля.
4. `last_activity_at` обновляется не чаще раза в минуту.

## Продление и выход

- `POST /auth/refresh` — новый access token и новый refresh token; старый refresh token становится использованным. Повтор использованного → отзыв сеанса (вероятная кража).
- Сеанс живёт не более 12 часов от входа.
- `POST /auth/logout` — отзыв текущего сеанса; Super Administrator может отозвать сеансы других.

## Подтверждение критичных действий

`POST /auth/confirm` с паролем → `sessions.confirmed_at`. Следующие 10 минут разрешены действия из `operation_policy.ROUTES`: настройка, регистрация и отзыв агента, настройки карты и уведомлений, регистрация и отзыв ключей безопасности, приглашения и права администраторов. 5 неверных паролей → блокировка учётной записи на 15 минут.

## Роли и права

| Роль | view | operate | manage | security | Примечание |
|---|:-:|:-:|:-:|:-:|---|
| `super_admin` | ✓ | ✓ | ✓ | ✓ | Плюс защищённые операции, администраторы, почта, отзыв агентов |
| `infrastructure_admin` | ✓ | ✓ | ✓ | ✓ | |
| `ot_admin` | ✓ | ✓ | ✓ | ✓ | Предназначена для АСУТП; отличий в коде от `infrastructure_admin` нет |
| `security_admin` | ✓ | | | ✓ | |
| `operator` | ✓ | ✓ | | ✓ | |
| `maintenance_support` | ✓ | ✓ | | ✓ | |
| `auditor` | ✓ | | | ✓ | |
| `viewer` | ✓ | | | | Отдельное окно Desktop; изменения запрещены `request_guard` |

`view` — видеть инфраструктуру и телеметрию; `operate` — выпускать enrollment token (установка агента); `manage` — создавать объекты и управлять модулями агента; `security` — видеть открытые порты. Удаление и отзыв агентов — только Super Administrator через защищённые операции. Каждое право действует только в области доступа (`admin_access_grants`).

## Приглашение администратора

Super Administrator: `POST /api/v1/admin/invitations` (имя, фамилия, логин, e-mail, роль, срок 5/10/15/20/25/30/60 минут, области доступа) → ссылка с токеном и отпечатком сертификата. Приглашённый открывает ссылку в Desktop (`InvitationWindow`), `POST /auth/invitation/verify`, входит временным паролем и обязан его сменить.
