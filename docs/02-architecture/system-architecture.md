# Архитектура системы

Диаграммы: [01 — общая архитектура](diagrams/01-serverguard-overview.png), [06 — Desktop, Central, БД и агент](diagrams/06-desktop-central-db-agent.png), [07 — сеть](diagrams/07-network.png).

## Компоненты и потоки

```
 Компьютер администратора                Сервер Central (Ubuntu 24.04)                 Управляемые серверы (Linux)
┌──────────────────────┐   HTTPS :8000   ┌───────────────────────────────────────┐      ┌───────────────────────────┐
│ ServerGuard Desktop  │ ──────────────▶ │ Nginx (TLS, limit_req)                │ ◀─── │ serverguard-agent (root)  │
│ Qt 6, C++17          │  pin SHA-256    │   └─▶ Uvicorn 127.0.0.1:8001          │ HTTPS│  heartbeat / telemetry /  │
│ central_config.dat   │                 │        auth_api:app (FastAPI)         │ :8000│  security-events / ports  │
│ (AES-256-GCM+DPAPI)  │                 │          └─▶ PostgreSQL               │ pin  │                           │
│                      │ ─── SSH :22 ──▶ │              serverguard_central      │      │  relay TCP 51821 ◀──▶ соседи│
│                      │ (установка,     └───────────────────────────────────────┘      └───────────────────────────┘
│                      │  обновление)  ───────────────── SSH :22 (установка агента) ─────────────▶
└──────────────────────┘
```

Три канала связи, и у каждого свой способ доверия:

| Канал | Кто → кому | Протокол | Аутентификация отправителя | Проверка получателя |
|---|---|---|---|---|
| API администратора | Desktop → Central | HTTPS, порт 8000 | Логин/пароль → access token (HMAC-SHA256) + refresh token | SHA-256 отпечаток сертификата Central (`common/certificatepinning.h`) |
| API агента | Агент → Central | HTTPS, порт 8000 | Enrollment token → agent token (Bearer) | SHA-256 отпечаток в `config.json` (`sg_agent/core/central.py`) |
| Обслуживание | Desktop → Central / сервер | SSH, порт 22 (настраивается) | Ключ Ed25519 программы или пароль/ключ пользователя | Ключ хоста SSH запоминается при первом подключении (`common/sshhostkey.cpp`) |
| Agent Relay v2 | Агент ↔ агент | TCP 51821, mTLS 1.3, кадры JSON | Сертификаты Relay CA; событие зашифровано для Central и подписано источником | Проверяет Central, звенья проверяют подпись источника |

## Принципы

1. **Central — единственный источник правды.** Desktop не хранит данных инфраструктуры между запусками, только адрес Central, отпечатки, SSH-ключ программы и настройки доступа к серверам.
2. **Агент только наблюдает.** Он не принимает команд, кроме включения модулей, интервалов и перезапуска, которые получает в ответ на свой heartbeat.
3. **Доверие к Central — только по отпечатку.** Ни клиент, ни агент не принимают сертификат, которого не знают. Новый отпечаток объявляется заранее по уже проверенному соединению (`certificate.py prepare/activate`).
4. **Права проверяются дважды** для критичных действий: кодом Central и функциями PostgreSQL (`sg_operation_*`), у роли API нет прав менять защищённые колонки напрямую.
5. **Ничего не удаляется сразу.** Объекты инфраструктуры архивируются через защищённую операцию; журнал аудита не очищается.

## Развёртывание

| Узел | ОС | Что установлено | Порты |
|---|---|---|---|
| Central | Ubuntu Server 24.04 (поддерживаются 24.04+, `SUPPORTED_UBUNTU_RELEASES`) | PostgreSQL, Python venv `/opt/serverguard/installer/fastapi/.venv`, Nginx, служба `serverguard-auth-api` | 8000/tcp (HTTPS, наружу), 8001/tcp (только 127.0.0.1), 22/tcp (SSH), 5432 (локально) |
| Управляемый сервер | Linux с systemd, Python 3.10+ (на деле 3.11+ рекомендуется) | `/usr/local/lib/serverguard_agent.py`, `/usr/local/lib/sg_agent/`, `/etc/serverguard-agent/`, `/var/lib/serverguard-agent/` | 22/tcp для установки; 51821/tcp только на узлах relay v2, принимающих транзит |
| Desktop | Windows 10/11 (основная), Linux (предварительно) | `Server.exe`, папка `installer/` рядом | исходящие 8000, 22 |
