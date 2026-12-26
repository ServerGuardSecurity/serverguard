# Аутентификация в Desktop

## Установка Central и первый администратор

`RegistrationWindow` (SSH по паролю) устанавливает Central, `AdministratorWindow` создаёт Super Administrator (`server.py --register-stdin`, данные идут в stdin, а не в командную строку) и забирает `/opt/serverguard/central_config.dat`. Файл проверяется (`SecureConfig`: адрес `https://`, отпечаток) и сохраняется локально зашифрованным.

## Вход

`LoginWindow` → `POST /api/v1/auth/login` с `device` (имя компьютера, ОС, версия клиента) → `AuthSession::start`:

- access token (15 мин) и refresh token хранятся **только в памяти**;
- таймер продлевает сеанс до истечения (`POST /auth/refresh`); одновременные запросы ждут одного продления;
- после входа загружаются объявленные отпечатки (`GET /api/v1/server/certificate`) и сохраняются для плановой смены сертификата;
- по роли открывается `MainWindow` или `ViewerWindow`;
- `must_change_password` → `ChangePasswordDialog` до любого другого действия.

## Приглашение

`InvitationWindow`: ссылка содержит адрес Central, отпечаток сертификата и токен; `POST /api/v1/auth/invitation/verify`, затем вход временным паролем и обязательная смена.

## Подтверждение действий

Если API ответил `403 confirmation_required`, `ApiClient` спрашивает пароль, вызывает `POST /api/v1/auth/confirm` и повторяет исходный запрос с тем же `Idempotency-Key`. Подтверждение действует 10 минут.

## Ключи безопасности (Windows)

`common/securitykeydevice.cpp` использует Windows WebAuthn API: регистрация ключа и подпись вызовов Central для защищённых операций и отзыва агента. На Linux недоступно.

## Выход и конец сеанса

Sign out → `POST /api/v1/auth/logout`. Отзыв сеанса на Central или истечение 12 часов → `401` → окно входа с причиной.
