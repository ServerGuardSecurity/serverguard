# Справочник API Central (сгенерирован из исходного кода)

> Этот файл построен автоматическим разбором `installer/fastapi/*.py` (декораторы `@app.get/post/put/delete`, модели Pydantic, вызовы проверки доступа). Он отражает код на момент аудита 26.12.2026, ветка `main`. Подробное описание ключевых маршрутов с примерами — в [api-reference.md](api-reference.md).

Всего маршрутов: **96**. Моделей запросов: **43**.

Обозначения столбца «Доступ»: _без токена_ — маршрут принимает запрос без заголовка `Authorization` (сам проверяет одноразовый токен в теле); _сеанс_ — `Authorization: Bearer <access token>`; _право view/manage/operate/security_ — сеанс плюс право роли и область доступа (`admin_access_grants`); _токен агента_ — `Authorization: Bearer <agent_token>`. Автоматическое определение доступа приблизительное: окончательный ответ даёт код по ссылке.

## Приглашения и дерево доступа

| Метод | Путь | Доступ | Тело запроса | Код |
|---|---|---|---|---|
| `GET` | `/api/v1/admin/access-tree` | Super Administrator | — | [auth_api.py:1167](../../installer/fastapi/auth_api.py#L1167) |
| `POST` | `/api/v1/admin/invitations` | Super Administrator | `AdminInvitationCreateRequest` | [auth_api.py:1267](../../installer/fastapi/auth_api.py#L1267) |

## Администраторы

| Метод | Путь | Доступ | Тело запроса | Код |
|---|---|---|---|---|
| `GET` | `/api/v1/admin/administrators` | Super Administrator | — | [auth_api.py:1707](../../installer/fastapi/auth_api.py#L1707) |
| `DELETE` | `/api/v1/admin/administrators/{admin_public_id}` | Super Administrator | — | [admin_management_api.py:371](../../installer/fastapi/admin_management_api.py#L371) |
| `GET` | `/api/v1/admin/administrators/{admin_public_id}` | Super Administrator | — | [auth_api.py:1772](../../installer/fastapi/auth_api.py#L1772) |
| `POST` | `/api/v1/admin/administrators/{admin_public_id}/access` | Super Administrator | `AccessUpdateRequest` | [admin_management_api.py:378](../../installer/fastapi/admin_management_api.py#L378) |
| `PUT` | `/api/v1/admin/administrators/{admin_public_id}/access` | Super Administrator | `AccessUpdateRequest` | [admin_management_api.py:386](../../installer/fastapi/admin_management_api.py#L386) |
| `POST` | `/api/v1/admin/administrators/{admin_public_id}/delete` | Super Administrator | — | [admin_management_api.py:364](../../installer/fastapi/admin_management_api.py#L364) |
| `POST` | `/api/v1/admin/administrators/{admin_public_id}/invitation` | Super Administrator | `InvitationRecreateRequest` | [admin_management_api.py:281](../../installer/fastapi/admin_management_api.py#L281) |
| `GET` | `/api/v1/admin/administrators/{admin_public_id}/sessions` | Super Administrator | — | [sessions.py:374](../../installer/fastapi/sessions.py#L374) |
| `POST` | `/api/v1/admin/administrators/{admin_public_id}/sessions/revoke-all` | сеанс (Bearer) | — | [sessions.py:385](../../installer/fastapi/sessions.py#L385) |
| `POST` | `/api/v1/admin/administrators/{admin_public_id}/sessions/{session_id}/revoke` | сеанс (Bearer) | — | [sessions.py:389](../../installer/fastapi/sessions.py#L389) |

## Журнал событий безопасности

| Метод | Путь | Доступ | Тело запроса | Код |
|---|---|---|---|---|
| `GET` | `/api/v1/admin/events` | сеанс + право view | — | [infrastructure_api.py:1419](../../installer/fastapi/infrastructure_api.py#L1419) |

## Почта компании

| Метод | Путь | Доступ | Тело запроса | Код |
|---|---|---|---|---|
| `POST` | `/api/v1/admin/mail/check` | Super Administrator | `CompanyRequest` | [mail_api.py:389](../../installer/fastapi/mail_api.py#L389) |
| `GET` | `/api/v1/admin/mail/recipients` | Super Administrator | — | [mail_api.py:417](../../installer/fastapi/mail_api.py#L417) |
| `POST` | `/api/v1/admin/mail/send` | Super Administrator | — | [mail_api.py:433](../../installer/fastapi/mail_api.py#L433) |
| `GET` | `/api/v1/admin/mail/settings` | Super Administrator | — | [mail_api.py:307](../../installer/fastapi/mail_api.py#L307) |
| `PUT` | `/api/v1/admin/mail/settings` | Super Administrator | — | [mail_api.py:322](../../installer/fastapi/mail_api.py#L322) |
| `POST` | `/api/v1/admin/mail/test` | Super Administrator | `CompanyRequest` | [mail_api.py:397](../../installer/fastapi/mail_api.py#L397) |

## Уведомления

| Метод | Путь | Доступ | Тело запроса | Код |
|---|---|---|---|---|
| `GET` | `/api/v1/admin/notifications` | сеанс (Bearer) | — | [notifications.py:867](../../installer/fastapi/notifications.py#L867) |
| `POST` | `/api/v1/admin/notifications/read-all` | сеанс (Bearer) | — | [notifications.py:1069](../../installer/fastapi/notifications.py#L1069) |
| `POST` | `/api/v1/admin/notifications/{notification}/read` | сеанс (Bearer) | — | [notifications.py:1074](../../installer/fastapi/notifications.py#L1074) |
| `GET` | `/api/v1/notifications` | сеанс (Bearer) | — | [notifications.py:867](../../installer/fastapi/notifications.py#L867) |
| `PUT` | `/api/v1/notifications/policy` | сеанс (Bearer) | `Policy` | [notifications.py:1023](../../installer/fastapi/notifications.py#L1023) |
| `GET` | `/api/v1/notifications/preferences` | сеанс (Bearer) | — | [notifications.py:970](../../installer/fastapi/notifications.py#L970) |
| `PUT` | `/api/v1/notifications/preferences` | сеанс (Bearer) | `Preferences` | [notifications.py:1002](../../installer/fastapi/notifications.py#L1002) |
| `POST` | `/api/v1/notifications/push` | сеанс (Bearer) | — | [notifications.py:926](../../installer/fastapi/notifications.py#L926) |
| `POST` | `/api/v1/notifications/push/confirm` | сеанс (Bearer) | `PushConfirmation` | [notifications.py:958](../../installer/fastapi/notifications.py#L958) |
| `POST` | `/api/v1/notifications/read-all` | сеанс (Bearer) | — | [notifications.py:1069](../../installer/fastapi/notifications.py#L1069) |
| `GET` | `/api/v1/notifications/{notification}` | сеанс (Bearer) | — | [notifications.py:1090](../../installer/fastapi/notifications.py#L1090) |
| `POST` | `/api/v1/notifications/{notification}/ack` | сеанс (Bearer) | — | [notifications.py:1078](../../installer/fastapi/notifications.py#L1078) |
| `GET` | `/api/v1/notifications/{notification}/deliveries` | сеанс (Bearer) | — | [notifications.py:1131](../../installer/fastapi/notifications.py#L1131) |
| `POST` | `/api/v1/notifications/{notification}/read` | сеанс (Bearer) | — | [notifications.py:1074](../../installer/fastapi/notifications.py#L1074) |

## Агенты (вызывает агент)

| Метод | Путь | Доступ | Тело запроса | Код |
|---|---|---|---|---|
| `POST` | `/api/v1/agents/connections` | токен агента | `CheckReport` | [connection_map.py:737](../../installer/fastapi/connection_map.py#L737) |
| `POST` | `/api/v1/agents/enroll` | без токена | `EnrollmentRequest` | [infrastructure_api.py:1214](../../installer/fastapi/infrastructure_api.py#L1214) |
| `POST` | `/api/v1/agents/heartbeat` | токен агента | `AgentHeartbeat` | [infrastructure_api.py:1263](../../installer/fastapi/infrastructure_api.py#L1263) |
| `POST` | `/api/v1/agents/ports` | токен агента | `PortSnapshot` | [ports_api.py:104](../../installer/fastapi/ports_api.py#L104) |
| `POST` | `/api/v1/agents/relay/register` | одноразовый токен регистрации | `AgentRegistration` | [relay_v2_api.py:410](../../installer/fastapi/relay_v2_api.py#L410) |
| `POST` | `/api/v1/agents/relay/events` | токен агента | `EnvelopeBatch` | [relay_v2_api.py:747](../../installer/fastapi/relay_v2_api.py#L747) |
| `POST` | `/api/v1/agents/rotate-token` | токен агента | — | [infrastructure_api.py:1248](../../installer/fastapi/infrastructure_api.py#L1248) |
| `POST` | `/api/v1/agents/security-events` | токен агента | `AgentSecurityEvents` | [infrastructure_api.py:1384](../../installer/fastapi/infrastructure_api.py#L1384) |
| `POST` | `/api/v1/agents/telemetry` | токен агента | `AgentPayload` | [infrastructure_api.py:1335](../../installer/fastapi/infrastructure_api.py#L1335) |

## Agent Relay v2 (администратор)

| Метод | Путь | Права | Тело | Где |
|---|---|---|---|---|
| `GET` | `/api/v1/admin/relay/settings` | `agents.view` / `agents.configure` | — | [relay_v2_api.py:900](../../installer/fastapi/relay_v2_api.py#L900) |
| `PUT` | `/api/v1/admin/relay/settings` | `agents.view` / `agents.configure` | `RelaySettings` | [relay_v2_api.py:916](../../installer/fastapi/relay_v2_api.py#L916) |
| `GET` | `/api/v1/admin/relay/nodes` | `agents.view` / `agents.configure` | — | [relay_v2_api.py:941](../../installer/fastapi/relay_v2_api.py#L941) |
| `PUT` | `/api/v1/admin/relay/nodes/{server}` | `agents.view` / `agents.configure` | `NodeChange` | [relay_v2_api.py:949](../../installer/fastapi/relay_v2_api.py#L949) |
| `POST` | `/api/v1/admin/relay/registrations` | `agents.enroll` | `RegistrationRequest` | [relay_v2_api.py:983](../../installer/fastapi/relay_v2_api.py#L983) |
| `GET` | `/api/v1/admin/relay/links` | `agents.view` / `agents.configure` | — | [relay_v2_api.py:1043](../../installer/fastapi/relay_v2_api.py#L1043) |
| `PUT` | `/api/v1/admin/relay/links` | `agents.view` / `agents.configure` | `LinkChange` | [relay_v2_api.py:1051](../../installer/fastapi/relay_v2_api.py#L1051) |
| `DELETE` | `/api/v1/admin/relay/links/{from_server}/{to_server}` | `agents.view` / `agents.configure` | — | [relay_v2_api.py:1087](../../installer/fastapi/relay_v2_api.py#L1087) |
| `GET` | `/api/v1/admin/relay/status` | `agents.view` | — | [relay_v2_api.py:1113](../../installer/fastapi/relay_v2_api.py#L1113) |
| `GET` | `/api/v1/admin/relay/undelivered` | `agents.view` | — | [relay_v2_api.py:1130](../../installer/fastapi/relay_v2_api.py#L1130) |
| `GET` | `/api/v1/admin/relay/stats` | `agents.view` | — | [relay_v2_api.py:1152](../../installer/fastapi/relay_v2_api.py#L1152) |
| `GET` | `/api/v1/admin/relay/errors` | `security.events.view` | — | [relay_v2_api.py:1179](../../installer/fastapi/relay_v2_api.py#L1179) |
| `POST` | `/api/v1/admin/relay/nodes/{server}/revoke` | `agents.revoke` | `Revocation` | [relay_v2_api.py:1208](../../installer/fastapi/relay_v2_api.py#L1208) |

## Аутентификация и сеансы

| Метод | Путь | Доступ | Тело запроса | Код |
|---|---|---|---|---|
| `POST` | `/api/v1/auth/change-password` | сеанс (Bearer) | `PasswordChangeRequest` | [auth_api.py:970](../../installer/fastapi/auth_api.py#L970) |
| `POST` | `/api/v1/auth/confirm` | сеанс (Bearer) | `ConfirmRequest` | [sessions.py:287](../../installer/fastapi/sessions.py#L287) |
| `POST` | `/api/v1/auth/invitation/verify` | без токена | `InvitationVerifyRequest` | [auth_api.py:1611](../../installer/fastapi/auth_api.py#L1611) |
| `POST` | `/api/v1/auth/login` | без токена | `LoginRequest` | [auth_api.py:919](../../installer/fastapi/auth_api.py#L919) |
| `POST` | `/api/v1/auth/logout` | сеанс (Bearer) | — | [sessions.py:266](../../installer/fastapi/sessions.py#L266) |
| `POST` | `/api/v1/auth/refresh` | без токена | `RefreshRequest` | [sessions.py:244](../../installer/fastapi/sessions.py#L244) |
| `GET` | `/api/v1/auth/sessions` | сеанс (Bearer) | — | [sessions.py:305](../../installer/fastapi/sessions.py#L305) |
| `POST` | `/api/v1/auth/sessions/revoke-all` | сеанс (Bearer) | `RevokeAllRequest` | [sessions.py:313](../../installer/fastapi/sessions.py#L313) |
| `POST` | `/api/v1/auth/sessions/{session_id}/revoke` | сеанс (Bearer) | — | [sessions.py:333](../../installer/fastapi/sessions.py#L333) |

## Инфраструктура

| Метод | Путь | Доступ | Тело запроса | Код |
|---|---|---|---|---|
| `GET` | `/api/v1/infrastructure/catalog` | сеанс + право view | — | [infrastructure_api.py:599](../../installer/fastapi/infrastructure_api.py#L599) |
| `GET` | `/api/v1/infrastructure/data-centers` | сеанс + право view | — | [infrastructure_api.py:652](../../installer/fastapi/infrastructure_api.py#L652) |
| `POST` | `/api/v1/infrastructure/data-centers` | сеанс + право manage | `DataCenterCreateRequest` | [infrastructure_api.py:800](../../installer/fastapi/infrastructure_api.py#L800) |
| `DELETE` | `/api/v1/infrastructure/data-centers/{dc_public_id}` | see code | — | [infrastructure_api.py:1597](../../installer/fastapi/infrastructure_api.py#L1597) |
| `GET` | `/api/v1/infrastructure/data-centers/{dc_public_id}/networks` | сеанс + право view | — | [infrastructure_api.py:1529](../../installer/fastapi/infrastructure_api.py#L1529) |
| `GET` | `/api/v1/infrastructure/map` | сеанс + право view | — | [connection_map.py:676](../../installer/fastapi/connection_map.py#L676) |
| `GET` | `/api/v1/infrastructure/map/settings` | сеанс + право view | — | [connection_map.py:690](../../installer/fastapi/connection_map.py#L690) |
| `PUT` | `/api/v1/infrastructure/map/settings` | сеанс + право manage | `MapSettings` | [connection_map.py:698](../../installer/fastapi/connection_map.py#L698) |
| `GET` | `/api/v1/infrastructure/networks` | сеанс + право view | — | [infrastructure_api.py:677](../../installer/fastapi/infrastructure_api.py#L677) |
| `POST` | `/api/v1/infrastructure/networks` | сеанс + право manage | `NetworkCreateRequest` | [infrastructure_api.py:829](../../installer/fastapi/infrastructure_api.py#L829) |
| `DELETE` | `/api/v1/infrastructure/networks/{network_public_id}` | see code | — | [infrastructure_api.py:1593](../../installer/fastapi/infrastructure_api.py#L1593) |
| `GET` | `/api/v1/infrastructure/networks/{network_public_id}/server-groups` | сеанс + право view | — | [infrastructure_api.py:1496](../../installer/fastapi/infrastructure_api.py#L1496) |
| `GET` | `/api/v1/infrastructure/server-groups` | сеанс + право view | — | [infrastructure_api.py:705](../../installer/fastapi/infrastructure_api.py#L705) |
| `POST` | `/api/v1/infrastructure/server-groups` | сеанс + право manage | `ServerGroupCreateRequest` | [infrastructure_api.py:865](../../installer/fastapi/infrastructure_api.py#L865) |
| `DELETE` | `/api/v1/infrastructure/server-groups/{group_public_id}` | see code | — | [infrastructure_api.py:1589](../../installer/fastapi/infrastructure_api.py#L1589) |
| `GET` | `/api/v1/infrastructure/server-groups/{group_public_id}/servers` | сеанс + право view | — | [infrastructure_api.py:1457](../../installer/fastapi/infrastructure_api.py#L1457) |
| `GET` | `/api/v1/infrastructure/servers` | сеанс + право view | — | [infrastructure_api.py:731](../../installer/fastapi/infrastructure_api.py#L731) |
| `POST` | `/api/v1/infrastructure/servers` | сеанс + право manage | `ServerCreateRequest` | [infrastructure_api.py:906](../../installer/fastapi/infrastructure_api.py#L906) |
| `DELETE` | `/api/v1/infrastructure/servers/{server_public_id}` | see code | — | [infrastructure_api.py:1585](../../installer/fastapi/infrastructure_api.py#L1585) |
| `GET` | `/api/v1/infrastructure/servers/{server_public_id}/agent` | сеанс + право view | — | [infrastructure_api.py:1093](../../installer/fastapi/infrastructure_api.py#L1093) |
| `POST` | `/api/v1/infrastructure/servers/{server_public_id}/agent` | сеанс + право manage | `AgentControlRequest` | [infrastructure_api.py:1104](../../installer/fastapi/infrastructure_api.py#L1104) |
| `POST` | `/api/v1/infrastructure/servers/{server_public_id}/enrollment` | сеанс + право operate | — | [infrastructure_api.py:1004](../../installer/fastapi/infrastructure_api.py#L1004) |
| `GET` | `/api/v1/infrastructure/servers/{server_public_id}/ports` | сеанс + право security | — | [ports_api.py:122](../../installer/fastapi/ports_api.py#L122) |
| `GET` | `/api/v1/infrastructure/servers/{server_public_id}/telemetry` | сеанс + право view | — | [infrastructure_api.py:767](../../installer/fastapi/infrastructure_api.py#L767) |

## Ключи безопасности (FIDO2)

| Метод | Путь | Доступ | Тело запроса | Код |
|---|---|---|---|---|
| `POST` | `/api/v1/infrastructure/servers/{server}/agent/revoke` | сеанс (Bearer) | — | [security_keys_api.py:312](../../installer/fastapi/security_keys_api.py#L312) |
| `POST` | `/api/v1/infrastructure/servers/{server}/agent/revoke/begin` | сеанс (Bearer) | — | [security_keys_api.py:302](../../installer/fastapi/security_keys_api.py#L302) |
| `GET` | `/api/v1/security-keys` | сеанс (Bearer) | — | [security_keys_api.py:166](../../installer/fastapi/security_keys_api.py#L166) |
| `POST` | `/api/v1/security-keys/register/begin` | сеанс (Bearer) | `RegisterBegin` | [security_keys_api.py:201](../../installer/fastapi/security_keys_api.py#L201) |
| `POST` | `/api/v1/security-keys/register/finish` | сеанс (Bearer) | `RegisterFinish` | [security_keys_api.py:211](../../installer/fastapi/security_keys_api.py#L211) |
| `POST` | `/api/v1/security-keys/{key}/confirm/begin` | сеанс (Bearer) | — | [security_keys_api.py:238](../../installer/fastapi/security_keys_api.py#L238) |
| `POST` | `/api/v1/security-keys/{key}/confirm/finish` | сеанс (Bearer) | `Assertion` | [security_keys_api.py:246](../../installer/fastapi/security_keys_api.py#L246) |
| `POST` | `/api/v1/security-keys/{key}/revoke` | сеанс (Bearer) | `RevokeKey` | [security_keys_api.py:256](../../installer/fastapi/security_keys_api.py#L256) |

## Защищённые операции

| Метод | Путь | Доступ | Тело запроса | Код |
|---|---|---|---|---|
| `GET` | `/api/v1/operations` | сеанс (Bearer) | — | [protected_operations_api.py:181](../../installer/fastapi/protected_operations_api.py#L181) |
| `POST` | `/api/v1/operations` | сеанс (Bearer) | — | [protected_operations_api.py:117](../../installer/fastapi/protected_operations_api.py#L117) |
| `POST` | `/api/v1/operations/preview` | сеанс (Bearer) | `OperationTarget` | [protected_operations_api.py:107](../../installer/fastapi/protected_operations_api.py#L107) |
| `GET` | `/api/v1/operations/{operation}` | сеанс (Bearer) | — | [protected_operations_api.py:203](../../installer/fastapi/protected_operations_api.py#L203) |
| `POST` | `/api/v1/operations/{operation}/approve` | сеанс (Bearer) | — | [security_keys_api.py:274](../../installer/fastapi/security_keys_api.py#L274) |
| `POST` | `/api/v1/operations/{operation}/cancel` | сеанс (Bearer) | `EndRequest` | [protected_operations_api.py:217](../../installer/fastapi/protected_operations_api.py#L217) |
| `POST` | `/api/v1/operations/{operation}/challenge` | сеанс (Bearer) | — | [security_keys_api.py:266](../../installer/fastapi/security_keys_api.py#L266) |
| `POST` | `/api/v1/operations/{operation}/reject` | сеанс (Bearer) | `EndRequest` | [protected_operations_api.py:221](../../installer/fastapi/protected_operations_api.py#L221) |

## Сервер Central

| Метод | Путь | Доступ | Тело запроса | Код |
|---|---|---|---|---|
| `GET` | `/api/v1/server/certificate` | сеанс (Bearer) | — | [auth_api.py:1977](../../installer/fastapi/auth_api.py#L1977) |
| `GET` | `/api/v1/server/network` | сеанс (Bearer) | — | [auth_api.py:1935](../../installer/fastapi/auth_api.py#L1935) |
| `GET` | `/api/v1/server/statistics` | сеанс (Bearer) | — | [auth_api.py:1884](../../installer/fastapi/auth_api.py#L1884) |

## Роль Viewer

| Метод | Путь | Доступ | Тело запроса | Код |
|---|---|---|---|---|
| `GET` | `/api/v1/viewer/administrators` | сеанс, роль viewer | — | [viewer_api.py:217](../../installer/fastapi/viewer_api.py#L217) |
| `GET` | `/api/v1/viewer/servers` | сеанс, роль viewer | — | [viewer_api.py:204](../../installer/fastapi/viewer_api.py#L204) |

## Служебное

| Метод | Путь | Доступ | Тело запроса | Код |
|---|---|---|---|---|
| `GET` | `/health` | без токена | — | [auth_api.py:1998](../../installer/fastapi/auth_api.py#L1998) |

## Модели запросов

Поля и ограничения взяты из объявлений Pydantic как есть.

### `AccessUpdateRequest`

| Поле | Тип | По умолчанию / ограничения |
|---|---|---|
| `access_grants` | `list[AccessGrant]` | `Field(default_factory=list, max_length=500)` |

### `AdminInvitationCreateRequest`

| Поле | Тип | По умолчанию / ограничения |
|---|---|---|
| `first_name` | `str` | `Field(min_length=1, max_length=128)` |
| `last_name` | `str` | `Field(min_length=1, max_length=128)` |
| `username` | `str` | `Field(min_length=3, max_length=64)` |
| `email` | `str` | `Field(min_length=3, max_length=320)` |
| `role_code` | `str` | `Field(min_length=1, max_length=128)` |
| `expires_in_minutes` | `int | None` | `Field(default=15)` |
| `access_grants` | `list[AccessGrant]` | `Field(default_factory=list, max_length=500)` |

### `AgentControlRequest`

| Поле | Тип | По умолчанию / ограничения |
|---|---|---|
| `modules` | `dict[str, StrictBool]` | `Field(default_factory=dict, max_length=200)` |
| `interval_seconds` | `int | None` | `Field(default=None, ge=2, le=3600)` |
| `security_scan_interval` | `int | None` | `Field(default=None, ge=5, le=3600)` |
| `restart` | `bool` | `False` |

### `AgentHeartbeat`

| Поле | Тип | По умолчанию / ограничения |
|---|---|---|
| `agent_version` | `str` | `Field(default='1.0.0', max_length=64)` |
| `hostname` | `str | None` | `Field(default=None, max_length=255)` |
| `state` | `AgentState | None` | `None` |

### `AgentPayload`

| Поле | Тип | По умолчанию / ограничения |
|---|---|---|
| `agent_version` | `str` | `Field(default='1.0.0', max_length=64)` |
| `collected_at` | `float | None` | `None` |
| `hostname` | `str` | `Field(min_length=1, max_length=255)` |
| `operating_system` | `dict[str, Any]` | `Field(default_factory=dict)` |
| `memory` | `dict[str, Any]` | `Field(default_factory=dict)` |
| `storage` | `dict[str, Any]` | `Field(default_factory=dict)` |
| `system_info` | `dict[str, Any]` | `Field(default_factory=dict)` |

### `AgentSecurityEvents`

| Поле | Тип | По умолчанию / ограничения |
|---|---|---|
| `events` | `list[AgentSecurityEvent]` | `Field(min_length=1, max_length=100)` |

### `Assertion`

| Поле | Тип | По умолчанию / ограничения |
|---|---|---|
| `challenge_id` | `UUID` | обязательное |
| `credential_id` | `Binary` | обязательное |
| `authenticator_data` | `Binary` | обязательное |
| `client_data` | `Binary` | обязательное |
| `signature` | `Binary` | обязательное |

### `CheckReport`

| Поле | Тип | По умолчанию / ограничения |
|---|---|---|
| `results` | `list[CheckResult]` | `Field(max_length=200)` |

### `CompanyRequest`

| Поле | Тип | По умолчанию / ограничения |
|---|---|---|
| `organization_id` | `UUID | None` | `None` |

### `ConfirmRequest`

| Поле | Тип | По умолчанию / ограничения |
|---|---|---|
| `password` | `str` | `Field(min_length=1, max_length=256)` |

### `DataCenterCreateRequest`

| Поле | Тип | По умолчанию / ограничения |
|---|---|---|
| `organization_id` | `int | None` | `None` |
| `name` | `str` | `Field(min_length=1, max_length=255)` |
| `code` | `str | None` | `Field(default=None, max_length=128)` |
| `description` | `str | None` | `None` |
| `location` | `str | None` | `Field(default=None, max_length=255)` |
| `country_code` | `str | None` | `Field(default=None, min_length=2, max_length=2)` |
| `timezone` | `str` | `Field(default='UTC', max_length=64)` |

### `EndRequest`

| Поле | Тип | По умолчанию / ограничения |
|---|---|---|
| `reason` | `str` | `Field(min_length=1, max_length=1000)` |

### `EnrollmentRequest`

| Поле | Тип | По умолчанию / ограничения |
|---|---|---|
| `token` | `str` | `Field(min_length=20, max_length=512)` |
| `agent_version` | `str` | `Field(default='1.0.0', max_length=64)` |
| `hostname` | `str | None` | `Field(default=None, max_length=255)` |

### `InvitationRecreateRequest`

| Поле | Тип | По умолчанию / ограничения |
|---|---|---|
| `expires_in_minutes` | `int | None` | `Field(default=15)` |

### `InvitationVerifyRequest`

| Поле | Тип | По умолчанию / ограничения |
|---|---|---|
| `token` | `str` | `Field(min_length=10, max_length=256)` |

### `LoginRequest`

| Поле | Тип | По умолчанию / ограничения |
|---|---|---|
| `username` | `str` | `Field(min_length=1, max_length=64)` |
| `password` | `str` | `Field(min_length=1, max_length=256)` |
| `device` | `sessions.Device | None` | `None` |

### `MapSettings`

| Поле | Тип | По умолчанию / ограничения |
|---|---|---|
| `central_limit` | `int` | `Field(default=5, ge=1, le=50)` |
| `controller_limit` | `int` | `Field(default=3, ge=1, le=20)` |
| `check_interval` | `int` | `Field(default=30, ge=10, le=3600)` |
| `offline_after` | `int` | `Field(default=90, ge=60, le=3600)` |
| `failover_after` | `int` | `Field(default=180, ge=60, le=86400)` |

### `NetworkCreateRequest`

| Поле | Тип | По умолчанию / ограничения |
|---|---|---|
| `organization_id` | `int | None` | `None` |
| `data_center_id` | `int` | обязательное |
| `name` | `str` | `Field(min_length=1, max_length=255)` |
| `code` | `str | None` | `Field(default=None, max_length=128)` |
| `zone_type` | `str` | `Field(default='IT', max_length=32)` |
| `network_scope` | `str` | `Field(default='LOCAL', max_length=32)` |
| `security_level` | `str` | `Field(default='standard', max_length=32)` |
| `description` | `str | None` | `None` |

### `OperationTarget`

| Поле | Тип | По умолчанию / ограничения |
|---|---|---|
| `action` | `str` | `Field(min_length=1, max_length=64)` |
| `object_type` | `ObjectType` | обязательное |
| `object_id` | `UUID` | обязательное |

### `PasswordChangeRequest`

| Поле | Тип | По умолчанию / ограничения |
|---|---|---|
| `current_password` | `str` | `Field(min_length=1, max_length=256)` |
| `new_password` | `str` | `Field(min_length=12, max_length=256)` |
| `confirm_new_password` | `str` | `Field(min_length=12, max_length=256)` |

### `Policy`

| Поле | Тип | По умолчанию / ограничения |
|---|---|---|
| `mandatory_critical` | `bool` | `True` |
| `mandatory_categories` | `list[Category]` | `Field(default=list(CATEGORIES), max_length=20)` |
| `group_minutes` | `int` | `Field(default=10, ge=1, le=1440)` |
| `retention_days` | `int` | `Field(default=180, ge=7, le=3650)` |
| `disk_high` | `int` | `Field(default=90, ge=50, le=99)` |
| `disk_critical` | `int` | `Field(default=95, ge=51, le=100)` |
| `memory_high` | `int` | `Field(default=95, ge=50, le=100)` |
| `memory_minutes` | `int` | `Field(default=10, ge=1, le=1440)` |

### `PortSnapshot`

| Поле | Тип | По умолчанию / ограничения |
|---|---|---|
| `collected_at` | `Timestamp` | обязательное |
| `interval` | `int` | `Field(ge=1, le=86400)` |
| `count` | `Count` | обязательное |
| `totals` | `ConnectionTotals` | обязательное |
| `ports` | `list[OpenPort]` | `Field(max_length=MAX_PORTS)` |

### `Preferences`

| Поле | Тип | По умолчанию / ограничения |
|---|---|---|
| `in_app` | `bool` | `True` |
| `push` | `bool` | `True` |
| `categories` | `list[Category]` | `Field(default=list(CATEGORIES), max_length=20)` |
| `levels` | `list[Level]` | `Field(default=list(LEVELS), max_length=10)` |
| `push_levels` | `list[Level]` | `Field(default=['high', 'critical'], max_length=10)` |
| `all_servers` | `bool` | `True` |
| `servers` | `list[UUID]` | `Field(default=[], max_length=1000)` |
| `groups` | `list[UUID]` | `Field(default=[], max_length=1000)` |
| `quiet` | `bool` | `False` |
| `quiet_from` | `str` | `Field(default='22:00', pattern='^([01]\\d\|2[0-3]):[0-5]\\d$')` |
| `quiet_to` | `str` | `Field(default='07:00', pattern='^([01]\\d\|2[0-3]):[0-5]\\d$')` |
| `digest` | `Literal['off', 'daily', 'interval']` | `'off'` |
| `digest_time` | `str` | `Field(default='09:00', pattern='^([01]\\d\|2[0-3]):[0-5]\\d$')` |
| `digest_hours` | `int` | `Field(default=4, ge=1, le=24)` |
| `timezone` | `str` | `Field(default='UTC', max_length=64)` |

### `PushConfirmation`

| Поле | Тип | По умолчанию / ограничения |
|---|---|---|
| `ids` | `list[UUID]` | `Field(min_length=1, max_length=100)` |

### `RefreshRequest`

| Поле | Тип | По умолчанию / ограничения |
|---|---|---|
| `refresh_token` | `str` | `Field(min_length=20, max_length=256)` |

### `RegisterBegin`

| Поле | Тип | По умолчанию / ограничения |
|---|---|---|
| `kind` | `Literal['primary', 'backup']` | обязательное |
| `label` | `str` | `Field(default='', max_length=128)` |

### `RegisterFinish`

| Поле | Тип | По умолчанию / ограничения |
|---|---|---|
| `challenge_id` | `UUID` | обязательное |
| `client_data` | `Binary` | обязательное |
| `attestation_object` | `Binary` | обязательное |

### `RelayedPacket`

| Поле | Тип | По умолчанию / ограничения |
|---|---|---|
| `report` | `dict[str, Any]` | обязательное |
| `mac` | `str` | `Field(max_length=64)` |
| `hops` | `list[dict[str, Any]]` | `Field(min_length=1, max_length=MAX_HOPS)` |

### `RevokeAllRequest`

| Поле | Тип | По умолчанию / ограничения |
|---|---|---|
| `include_current` | `bool` | `False` |

### `RevokeKey`

| Поле | Тип | По умолчанию / ограничения |
|---|---|---|
| `reason` | `str` | `Field(min_length=1, max_length=1000)` |

### `ServerCreateRequest`

| Поле | Тип | По умолчанию / ограничения |
|---|---|---|
| `organization_id` | `int | None` | `None` |
| `data_center_id` | `int` | обязательное |
| `network_zone_id` | `int` | обязательное |
| `server_group_id` | `int` | обязательное |
| `name` | `str` | `Field(min_length=1, max_length=255)` |
| `management_url` | `str` | `Field(min_length=1, max_length=1024)` |
| `public_ip` | `str` | обязательное |
| `management_username` | `str` | `Field(min_length=1, max_length=128)` |
| `management_port` | `int` | `Field(default=22, ge=1, le=65535)` |
| `hostname` | `str | None` | `Field(default=None, max_length=255)` |
| `management_ip` | `str | None` | `None` |
| `server_type` | `str` | `Field(default='general', max_length=64)` |
| `criticality` | `str` | `Field(default='normal', max_length=32)` |
| `description` | `str | None` | `None` |

### `ServerGroupCreateRequest`

| Поле | Тип | По умолчанию / ограничения |
|---|---|---|
| `organization_id` | `int | None` | `None` |
| `data_center_id` | `int` | обязательное |
| `network_zone_id` | `int` | обязательное |
| `name` | `str` | `Field(min_length=1, max_length=255)` |
| `code` | `str | None` | `Field(default=None, max_length=128)` |
| `description` | `str | None` | `None` |

## Маршруты схемы 1.10.0 (роли и рабочие места)

Права этих маршрутов проверяет `rbac.py` по разрешениям; таблица разрешений и областей — в [roles.md](roles.md).

### Аудит

| Метод | Путь | Тело запроса | Код |
|---|---|---|---|
| `GET` | `/api/v1/audit/logs` | — | [audit_api.py:159](../../installer/fastapi/audit_api.py#L159) |
| `GET` | `/api/v1/audit/logs/export` | — | [audit_api.py:186](../../installer/fastapi/audit_api.py#L186) |
| `GET` | `/api/v1/audit/history/{object_type}/{public_id}` | — | [audit_api.py:234](../../installer/fastapi/audit_api.py#L234) |
| `GET` | `/api/v1/audit/me` | — | [audit_api.py:261](../../installer/fastapi/audit_api.py#L261) |

### Инциденты безопасности

| Метод | Путь | Тело запроса | Код |
|---|---|---|---|
| `GET` | `/api/v1/security/incidents` | — | [incidents_api.py:204](../../installer/fastapi/incidents_api.py#L204) |
| `POST` | `/api/v1/security/incidents` | `IncidentCreate` | [incidents_api.py:246](../../installer/fastapi/incidents_api.py#L246) |
| `GET` | `/api/v1/security/incidents/{incident}` | — | [incidents_api.py:274](../../installer/fastapi/incidents_api.py#L274) |
| `GET` | `/api/v1/security/incidents/{incident}/assignees` | — | [incidents_api.py:315](../../installer/fastapi/incidents_api.py#L315) |
| `PATCH` | `/api/v1/security/incidents/{incident}` | `IncidentUpdate` | [incidents_api.py:333](../../installer/fastapi/incidents_api.py#L333) |
| `POST` | `/api/v1/security/incidents/{incident}/status` | `StatusChange` | [incidents_api.py:360](../../installer/fastapi/incidents_api.py#L360) |
| `POST` | `/api/v1/security/incidents/{incident}/assign` | `Assignment` | [incidents_api.py:393](../../installer/fastapi/incidents_api.py#L393) |
| `POST` | `/api/v1/security/incidents/{incident}/comments` | `Comment` | [incidents_api.py:420](../../installer/fastapi/incidents_api.py#L420) |
| `POST` | `/api/v1/security/incidents/{incident}/events` | `EventLinks` | [incidents_api.py:432](../../installer/fastapi/incidents_api.py#L432) |

### Правка инфраструктуры

| Метод | Путь | Тело запроса | Код |
|---|---|---|---|
| `PATCH` | `/api/v1/infrastructure/data-centers/{public_id}` | `DataCenterUpdate` | [infrastructure_edit_api.py:138](../../installer/fastapi/infrastructure_edit_api.py#L138) |
| `PATCH` | `/api/v1/infrastructure/networks/{public_id}` | `NetworkUpdate` | [infrastructure_edit_api.py:142](../../installer/fastapi/infrastructure_edit_api.py#L142) |
| `PATCH` | `/api/v1/infrastructure/server-groups/{public_id}` | `GroupUpdate` | [infrastructure_edit_api.py:146](../../installer/fastapi/infrastructure_edit_api.py#L146) |
| `PATCH` | `/api/v1/infrastructure/servers/{public_id}` | `ServerUpdate` | [infrastructure_edit_api.py:150](../../installer/fastapi/infrastructure_edit_api.py#L150) |

### Обслуживание

| Метод | Путь | Тело запроса | Код |
|---|---|---|---|
| `GET` | `/api/v1/maintenance/tasks` | — | [maintenance_api.py:161](../../installer/fastapi/maintenance_api.py#L161) |
| `POST` | `/api/v1/maintenance/tasks` | `TaskCreate` | [maintenance_api.py:191](../../installer/fastapi/maintenance_api.py#L191) |
| `GET` | `/api/v1/maintenance/assignees` | — | [maintenance_api.py:232](../../installer/fastapi/maintenance_api.py#L232) |
| `GET` | `/api/v1/maintenance/tasks/{task}` | — | [maintenance_api.py:243](../../installer/fastapi/maintenance_api.py#L243) |
| `POST` | `/api/v1/maintenance/tasks/{task}/assign` | `TaskAssign` | [maintenance_api.py:272](../../installer/fastapi/maintenance_api.py#L272) |
| `POST` | `/api/v1/maintenance/tasks/{task}/start` | — | [maintenance_api.py:326](../../installer/fastapi/maintenance_api.py#L326) |
| `POST` | `/api/v1/maintenance/tasks/{task}/complete` | `TaskComplete` | [maintenance_api.py:330](../../installer/fastapi/maintenance_api.py#L330) |
| `POST` | `/api/v1/maintenance/tasks/{task}/cancel` | `Reason` | [maintenance_api.py:334](../../installer/fastapi/maintenance_api.py#L334) |
| `POST` | `/api/v1/maintenance/tasks/{task}/comments` | `Comment` | [maintenance_api.py:350](../../installer/fastapi/maintenance_api.py#L350) |

### Отчёты

| Метод | Путь | Тело запроса | Код |
|---|---|---|---|
| `GET` | `/api/v1/reports/infrastructure` | — | [reports_api.py:43](../../installer/fastapi/reports_api.py#L43) |
| `GET` | `/api/v1/reports/security` | — | [reports_api.py:110](../../installer/fastapi/reports_api.py#L110) |

### Рабочее место, роли и блокировка

| Метод | Путь | Тело запроса | Код |
|---|---|---|---|
| `GET` | `/api/v1/auth/workspace` | — | [roles_api.py:186](../../installer/fastapi/roles_api.py#L186) |
| `GET` | `/api/v1/admin/roles` | — | [roles_api.py:228](../../installer/fastapi/roles_api.py#L228) |
| `GET` | `/api/v1/admin/users` | — | [roles_api.py:259](../../installer/fastapi/roles_api.py#L259) |
| `GET` | `/api/v1/admin/administrators/{admin_public_id}/roles` | — | [roles_api.py:325](../../installer/fastapi/roles_api.py#L325) |
| `POST` | `/api/v1/admin/administrators/{admin_public_id}/roles` | `RoleAssignRequest` | [roles_api.py:369](../../installer/fastapi/roles_api.py#L369) |
| `POST` | `/api/v1/admin/role-assignments/{assignment}/revoke` | `ReasonRequest` | [roles_api.py:394](../../installer/fastapi/roles_api.py#L394) |
| `POST` | `/api/v1/admin/administrators/{admin_public_id}/block` | `ReasonRequest` | [roles_api.py:430](../../installer/fastapi/roles_api.py#L430) |
| `POST` | `/api/v1/admin/administrators/{admin_public_id}/unblock` | `ReasonRequest` | [roles_api.py:434](../../installer/fastapi/roles_api.py#L434) |

### Политики безопасности

| Метод | Путь | Тело запроса | Код |
|---|---|---|---|
| `GET` | `/api/v1/security/policies` | — | [security_policies_api.py:159](../../installer/fastapi/security_policies_api.py#L159) |
| `POST` | `/api/v1/security/policies` | `PolicyCreate` | [security_policies_api.py:169](../../installer/fastapi/security_policies_api.py#L169) |
| `GET` | `/api/v1/security/policies/{policy}` | — | [security_policies_api.py:207](../../installer/fastapi/security_policies_api.py#L207) |
| `PATCH` | `/api/v1/security/policies/{policy}` | `PolicyUpdate` | [security_policies_api.py:225](../../installer/fastapi/security_policies_api.py#L225) |
| `POST` | `/api/v1/security/policies/{policy}/archive` | `Reason` | [security_policies_api.py:256](../../installer/fastapi/security_policies_api.py#L256) |
| `GET` | `/api/v1/security/violations` | — | [security_policies_api.py:275](../../installer/fastapi/security_policies_api.py#L275) |
