# Agent Relay v2 — доставка событий через доверенных соседей

> Статус: **архитектура согласована** (2026-12-27), реализация по этапам (раздел 8). Этап 1 выполнен: `core/outbox.py`, `tests/test_outbox.py`. Этап 2 выполнен: `fastapi/relay_v2_api.py`, `relay_keys.py`, `relay_crypto.py`, миграция 1.11.0, `tests/test_relay_v2_api.py`, `tests/test_relay_crypto.py`. Этап 3 выполнен: `sg_agent/relay2/`, `modules/agent_relay.py`, схема очереди 2, `tests/test_agent_relay.py`. Этап 4 выполнен: [испытания в Agent Lab](../08-testing/relay-lab-trials.md), 18 из 18. Этап 6 выполнен: relay v1 удалён (раздел 11).
> Ветка: `feature/agent-relay-events`.

## 0. Принятые решения

| # | Вопрос | Решение |
|---|---|---|
| D1 | Порт | v2 — TCP **51821** (настраивается). v1 временно остаётся на 47600 и удаляется после миграции. Прослушивание только на разрешённых интерфейсах |
| D2 | Шифрование | mTLS 1.3 между агентами **и** сквозное шифрование содержимого события для Central. Источник подписывает событие своим приватным ключом. Посредник не может читать, менять, подделывать. Криптография — библиотека `cryptography`, без вызова `openssl` командами |
| D3 | Конфигурации через relay | На первом этапе — только подписанная Central конфигурация самого relay. Настройки остальных модулей — отдельная будущая задача |
| D4 | Регистрация | Через Desktop по SSH. Ключ создаётся на целевом сервере, регистрация по одноразовому токену, Central выдаёт индивидуальный сертификат Relay CA. Приватный ключ не покидает сервер |

Обязательные свойства:

- **P1.** Подтверждение посредника ≠ доставка. Это только «принято на хранение».
- **P2.** Источник удаляет событие только после квитанции Central.
- **P3.** Важные события при переполнении не удаляются; любая потеря учитывается и сообщается в Central.
- **P4.** Посредник не может подменить идентичность источника.
- **P5.** Доставка восстанавливается после перезагрузки и смены маршрута.
- **P6.** Проверены ротация сертификатов, отзыв и восстановление после компрометации агента.

## 1. Что уже есть и чего не хватает

### 1.1. Текущее состояние (relay v1)

| Что | Где | Как работает |
|---|---|---|
| Модуль `relay` | `installer/sg_agent/modules/relay.py` | Выключен по умолчанию. Слушает TCP 47600 на `::`/`0.0.0.0`, до 8 соединений, 30 запросов в минуту с одного IP |
| Протокол | `installer/sg_agent/core/relay.py` | Строка JSON ≤ 16 КиБ по **открытому TCP**. `mesh` — HMAC общим ключом установки, `mac` — HMAC ключом сервера (`relay_key`), каждое звено подписывает свою запись |
| Что переносится | — | **Только отчёт «нет связи с Central»**. Обычные события через relay не идут |
| Маршрут | `relay.pass_on` | Синхронная цепочка до 4 звеньев, без промежуточного хранения |
| Соседи | `fastapi/connection_map.py` → `relay_peers` | Вычисляет Central: контроллер, затем серверы той же сети, **только online**, до 6 |
| Приём | `fastapi/relay_api.py`, `POST /api/v1/agents/relay` | Проверяет `mac` источника и подписи звеньев |
| Очередь | `installer/sg_agent/core/events.py` | `events.json`, ≤ 5000, при переполнении **молча** удаляются старые |
| Идемпотентность | `fastapi/infrastructure_api.py` | `security_events.public_id` уникален + `purged_event_ids` |

### 1.2. Расхождения с задачей

| # | Требование | Сейчас | В v2 |
|---|---|---|---|
| G1 | Все типы событий | Только отчёт о потере связи | Любое событие очереди, без изменения |
| G2 | TLS 1.3, взаимная аутентификация | Открытый TCP, общий `mesh_key` | mTLS 1.3, свой ключ Ed25519 и сертификат у каждого агента |
| G3 | Компрометация одного агента не открывает остальных | Знающий `mesh_key` «свой» для всех | Идентичность = сертификат, только назначенные соседи, отзыв |
| G4 | Только доверенные адреса | Все интерфейсы (риск R6) | Привязка к `listen_addresses`, ACL `allowed_networks` |
| G5 | Хранение у посредника | Нет | Транзитная очередь на диске |
| G6 | Несколько переходов | Посредник обязан быть online → фактически 1 переход | Назначенные связи + объявленное «расстояние до Central» |
| G7 | Без незаметной потери | Молчаливое удаление (риск R7) | Вытеснение только рутинных + учёт потерь + событие `agent_queue_overflow` |
| G8 | Удаление только после доставки | Для relay не применимо | Квитанция Central, подписанная Central |
| G9 | Реестр и управление | Два поля в настройках карты связей | Agent Peer Registry и админ-API |
| G10 | Порт 51821 | 47600 | 51821 (D1) |
| G11 | Посредник не читает событие | Отчёт открыт (риск R5) | Содержимое зашифровано для Central (D2) |

README и `security-architecture.md` говорят «входящих подключений к агенту нет» — с relay это уже неверно. Новая формулировка: «входящие подключения принимает только агент, которому Central разрешил транзит, только от назначенных соседей по mTLS и только на разрешённых интерфейсах».

## 2. Общая схема

```text
                    ServerGuard Central (VPS)
       ┌──────────────────────────────────────────────────┐
       │ HTTPS API (как сейчас, пин сертификата)          │
       │ Relay CA ─ подписывает сертификаты агентов       │
       │ Relay Signer ─ подписывает конфигурацию/квитанции│
       │ Event Key (X25519) ─ расшифровывает события      │
       │ Peer Registry · проверка · дедупликация · seq    │
       └──────────────▲───────────────────────────────────┘
                      │ HTTPS + токен агента A
                      │ POST /api/v1/agents/relay/events
              ┌───────┴────────┐
              │    Agent A     │  accept_transit, distance = 0
              └──▲──────────▲──┘
       mTLS 1.3  │          │  mTLS 1.3, TCP 51821
     ┌───────────┴──┐   ┌───┴──────────┐
     │   Agent B    │   │   Agent D    │  distance = 1
     └──▲───────────┘   └───▲──────────┘
        │ mTLS              │ mTLS
   ┌────┴─────────┐   ┌─────┴────────┐
   │   Agent C    │   │   Agent F    │  distance = 2, direct_allowed = нет
   └──────────────┘   └──────────────┘
```

Принципы:

1. **Источник шифрует и подписывает, посредник только несёт.** Посредник видит лишь заголовок (ID события, источник, номер, время) — ровно столько, сколько нужно для маршрутизации и защиты от петель.
2. **Посредник доставляет своим токеном и только в специальный endpoint.** Нет HTTP-прокси, нет TCP-туннеля: агент A сам вызывает `POST /api/v1/agents/relay/events`, передавая конверты как данные.
3. **Обратно — только квитанции и подписанная конфигурация relay** (D3). В протоколе нет типов сообщений для команд, файлов или произвольных данных.
4. **Прямой путь первый**, если разрешён политикой (`direct_allowed`).
5. **Один путь на порцию**, не рассылка всем.

## 3. Агент

Модульная схема сохраняется: `serverguard_agent.py` → `core/cli.py` → `core/runner.py`, модули находятся автоматически. Relay v2 — модуль `modules/agent_relay.py` (переключатель `agent_relay`), сама работа — в пакете `sg_agent/relay2/`, который не входит в `modules/`. Очередь нужна всем модулям, поэтому она в `core/`.

```text
installer/sg_agent/
    core/
        events.py            интерфейс EventQueue.add/send без изменений, хранение → outbox.py   [этап 1]
        outbox.py            очередь на SQLite: свои события, транзит, квитанции, учёт потерь    [этап 1, транзит — этап 3]
        relay.py             v1, удаляется на этапе 6
        relay_crypto.py      ключи, CSR, конверт: шифрование для Central, подписи (cryptography)            [этап 2]
                             лежит в core/, а не в modules/agent_relay/: discover() импортирует каждый файл модулей,
                             и агент без cryptography писал бы ошибку загрузки; та же копия — fastapi/relay_crypto.py
    modules/
        relay.py             v1, удаляется на этапе 6
        agent_relay.py       переключатель; ничего не делает и не импортирует cryptography,      [этап 3]
                             пока сервер не зарегистрирован и Central не включил relay
    relay2/                                                                                    [этап 3]
        identity.py          ключ сервера, сертификат, relay-init / relay-install, продление
        config.py            подписанная конфигурация и список доверия, последняя доверенная на диске
        protocol.py          кадры, типы сообщений, лимиты, mTLS-контексты (TLS 1.3)
        node.py              слушатель, проверка соседа и конверта, отправка соседям и в Central,
                             выбор соседа (приоритет → distance, split horizon), квитанции, PING
```

Отличия от первого наброска: файлы `peer_manager`, `relay_server`, `relay_client`, `event_router` объединены в `node.py`, а «уже видел» — таблица `seen` очереди. Не сделано на этапе 3 (позже, по решению): поиск кандидатов multicast (3.9, выключен по умолчанию и не нужен для работы); ограничение 2 МиБ/мин на соседа (есть 600 событий/мин и размер кадра); учёт задержки и доли успешных при выборе соседа (есть приоритет и distance).

**Зависимости.** Агент с выключенным relay остаётся только на стандартной библиотеке: `cryptography` импортируется лишь в `sg_agent/relay2/` (его загружает `modules/agent_relay.py` после регистрации) и в командах `relay-*`. Ошибка импорта отключает модуль с понятной ошибкой в состоянии агента, остальные модули работают. Минимальная версия — `cryptography>=3.4` (есть в пакетах Ubuntu 22.04 `python3-cryptography`). Desktop при регистрации ставит `python3-cryptography` через apt. Изолированному серверу пакет нужен из локального зеркала или скопированным `.deb`: иначе Desktop останавливает регистрацию с понятным сообщением. Доставка колеса (wheel) из Desktop не сделана — открытая задача.

### 3.1. Очередь событий — `core/outbox.py` (этап 1)

Файл `/var/lib/serverguard-agent/outbox.sqlite3`, права `0600`, каталог `0700`, владелец root. SQLite в режиме WAL, `synchronous=FULL`: событие сохранено только после `COMMIT`.

| Таблица | Этап | Содержимое |
|---|---|---|
| `own` | 1 | Свои события: `seq`, `event_id`, JSON события, размер, `routine`, `state` (`pending` / `in_custody` / удалено после квитанции), `next_attempt`, через кого отправлено |
| `meta` | 1 | Версия схемы, счётчик `seq`, учёт потерь |
| `transit` | 3 | Чужие конверты байт-в-байт, источник, от кого, `next_attempt`, попытки, путь |
| `receipts` | 3 | Квитанции Central для агентов ниже по маршруту |
| `seen` | 3 | `event_id` транзитных событий за 24 ч |

Правила:

- **Удаление своего события** — только по квитанции Central: успешный ответ на прямую отправку (как сейчас) или подписанная квитанция через соседа (P2). `CUSTODY` от соседа переводит событие в `in_custody` (P1) и откладывает повтор на `receipt_timeout` (30 мин); без квитанции событие снова `pending` и идёт другим путём. Дубликат безопасен — Central отбросит известный `event_id`.
- **Транзитное событие** удаляется, когда Central ответил `stored` / `duplicate` / `rejected`, когда его взял следующий сосед (`CUSTODY`), когда сосед отклонил его как неподлинное или когда посредник увидел квитанцию на этот `event_id`. Источник при этом всё ещё хранит своё событие до квитанции — потерь нет.
- **`duplicate`** посредник отвечает, только пока держит событие у себя. Уже переданное дальше событие, присланное источником повторно (квитанции не было), принимается снова, а конверт того же события с более поздним `sealed_at` заменяет хранимый: источник запечатал его заново новым ключом после компрометации. Иначе такое событие застряло бы навсегда.
- **Лимиты своих:** 50 000 событий / 64 МиБ — мягкий предел; 256 МиБ — жёсткий. Транзит (этап 3): 20 000 / 32 МиБ, не больше 25 % на один источник; сверх — `BUSY`, потерь нет.
- **Переполнение своей очереди (P3):**
  1. Выше мягкого предела вытесняются **рутинные** события, старые первыми. Рутинные — те, что Central хранит как временные (`sg_event_is_routine` в схеме БД): `ssh_login_success`, `port_closed`, `ssh_login_failed` с числом попыток < 10, `port_opened` с `exposure = local`.
  2. Если вытеснять нечего — новое **рутинное** событие не записывается.
  3. Важное событие (всё прочее, включая неизвестные типы) записывается всегда, пока не достигнут жёсткий предел или место на диске.
  4. Каждая потеря учитывается в `meta` (тип, число, первое/последнее время) и пишется в журнал агента уровня ERROR. При следующей отправке учёт превращается в событие `agent_queue_overflow` — оно не подчиняется пределам. Молчаливых потерь нет.
- **Номер `seq`** выдаётся каждому своему событию по возрастанию, переживает перезапуск. Используется с этапа 3 (обнаружение пропусков в Central). На этапе 1 в Central не отправляется — формат запроса прежний.
- **Переход:** при первом запуске `events.json` переносится в `own` в той же транзакции, что и создание схемы, затем переименовывается в `events.json.migrated`. Повреждённый `events.json` сохраняется как `events.json.damaged`.
- **Повреждённая база:** файл переименовывается в `outbox.sqlite3.damaged-<время>`, создаётся новая, в журнал — ERROR. Агент продолжает работу.

### 3.2. Ключи и сертификаты

| Ключ | Где | Тип | Назначение |
|---|---|---|---|
| Identity агента | `/etc/serverguard-agent/relay/identity.key`, `0600` | Ed25519 | Ключ TLS-сертификата, подпись конвертов и записей звеньев, подпись запроса продления |
| Relay CA | Central, `/etc/serverguard/relay/ca.key`, `0600` | Ed25519 | Подписывает сертификаты агентов и Relay Signer. Используется только при выдаче |
| Relay Signer | Central, `/etc/serverguard/relay/signer.key` | Ed25519, сертификат от CA | Подписывает конфигурации relay и квитанции |
| Event Key | Central, `/etc/serverguard/relay/event-<kid>.key` | X25519 | Расшифровка событий. Открытая часть — в конфигурации relay |

Сертификат агента: Subject CN = public_id агента, SAN `URI:urn:serverguard:agent:<agent>` и `URI:urn:serverguard:server:<server>`, EKU `clientAuth`+`serverAuth`, срок **30 дней**. Ключи Central создаёт root через `relay_keys.py --init` (вызывается из `setup_https.py` при установке и обновлении): API работает с `ProtectSystem=strict` и в `/etc` не пишет. Файлы `root:serverguard 0640`, каталог `0750`, путь можно задать `SERVERGUARD_RELAY_KEY_DIR` в `database.env`. Новый Event Key — `relay_keys.py --rotate-event-key`.

### 3.3. Регистрация (D4)

```text
Desktop                     Целевой сервер (SSH)              Central
   │ POST /admin/relay/registrations (сервер) ──────────────────▶│ одноразовый токен (хеш в БД, 1 ч, один раз)
   │◀──────────────────────────────────────────── token ─────────│
   │ установка агента ─────────▶│
   │ serverguard_agent.py relay-init ─▶ создаёт identity.key (не покидает сервер), CSR
   │◀────────────── CSR (PEM) ──│
   │ POST /agents/relay/register {token, csr} ──────────────────▶│ проверяет токен и подпись CSR,
   │                            │                                │ выдаёт сертификат, CA, Signer,
   │◀────────────── сертификат + CA + Signer + конфигурация ─────│ начальную подписанную конфигурацию
   │ relay-install (файлы) ────▶│ проверяет: сертификат ↔ ключ, цепочка ↔ CA, подпись конфигурации
```

- Токен привязан к серверу, хранится как SHA-256, истекает через час, сгорает при первом использовании (и при ошибке проверки CSR).
- Агент с прямым доступом может вызвать `/agents/relay/register` сам с тем же токеном.
- Доверие к CA агент получает через Desktop, который сам проверяет Central по пину сертификата.
- Агенту без прямого доступа (`relay_only`) токен агента (`agent_token`) не нужен: он никогда не говорит с Central напрямую.

### 3.4. Конверт события (D2, P4)

```json
{
  "header": {
    "v": 2, "event_id": "6f0c…",
    "origin": {"agent": "<public_id агента>", "server": "<public_id сервера>"},
    "seq": 4182, "sealed_at": 1798364400, "kid": "ek-3", "max_hops": 4
  },
  "cert": "<DER сертификата источника, base64>",
  "enc": {"epk": "<X25519 эфемерный, base64>", "nonce": "<12 байт>", "ct": "<AES-256-GCM>"},
  "sig": "<Ed25519 источника>",
  "hops": [
    {"agent": "<B>", "received_at": 1798364460, "sig": "<Ed25519 агента B>"}
  ]
}
```

- **Шифрование:** `K = HKDF-SHA256(X25519(epk_priv, EventKey_pub[kid]), info = "serverguard-relay-v2/event" ‖ event_id)`; `ct = AES-256-GCM(K, nonce, canonical(event), aad = canonical(header))`. `event` — ровно запись очереди (тип, категория, hostname, время, details). Эфемерный ключ на каждое событие.
- **Подпись:** `sig = Ed25519(identity, "SG-RELAY-EVENT-v2\0" ‖ canonical(header) ‖ epk ‖ nonce ‖ ct)`. Подписан шифротекст — подпись проверяется без расшифровки.
- **Звено:** `sig = Ed25519(identity_звена, "SG-RELAY-HOP-v2\0" ‖ canonical({agent, received_at, prev}))`, `prev` — подпись источника или предыдущего звена.
- **Посредник проверяет** подпись источника по `cert` (цепочка до Relay CA, не отозван) и отбрасывает подделку на первом же звене. Прочитать `event` он не может: нет закрытого Event Key.
- **Подмена идентичности (P4)** невозможна: источник в `header.origin` должен совпасть с SAN сертификата, которым подписан конверт; Central дополнительно сверяет сертификат со своим реестром.
- Поля ТЗ: Event ID, ID агента и сервера — `header`; тип и время возникновения — внутри `event` (видит только Central); время передачи — `sealed_at` и `received_at`; промежуточные агенты — `hops`; оставшиеся переходы — `max_hops − len(hops)`, считаются по факту; подпись — `sig`.
- **Каноническая форма** — JSON с `sort_keys`, без пробелов, ASCII. Посредник хранит и передаёт конверт как байты.
- **Повтор:** `event_id` уникален в Central; `sealed_at` старше `max_event_age` (7 дней, настраивается) отклоняется.
- **Потеря у посредника:** Central хранит последний `seq` и пропуски источника; пропуск, не закрытый за `gap_timeout` (1 ч), даёт событие `relay_events_missing` с номерами (один раз на пропуск). Время открытия пропуска хранится в `agent_relay_nodes.state.gaps_opened`. **Этап 3:** агент должен передавать `seq` и в событиях прямого пути (`/api/v1/agents/security-events`), иначе события, ушедшие напрямую, Central примет за пропуски.

### 3.5. Квитанции

`{"kind": "receipt", "agent": "<источник>", "event_ids": [...], "issued_at": …, "sig": Ed25519(Relay Signer)}`.

- Central возвращает квитанции носителю в ответ на `/relay/events`.
- Квитанция идёт обратно по пути конверта: каждый узел хранит квитанции для агентов, которые были раньше него в `hops`, и отдаёт их в сеансе с соседом (`RECEIPTS`). Простаивающий агент раз в 60 с открывает сеанс `PING`, так что квитанции доходят и без новых событий.
- Источник проверяет подпись Signer (сертификат Signer — в конфигурации, цепочка до CA) и только тогда удаляет события (P2). Посредники по квитанции удаляют транзитные копии.

### 3.6. Соединение — `relay_security.py`

- `ssl.PROTOCOL_TLS_SERVER/CLIENT`, `minimum_version = TLSv1_3`, `CERT_REQUIRED` с обеих сторон, доверие только Relay CA. Ключ Ed25519 в TLS 1.3 поддерживается OpenSSL ≥ 1.1.1.
- После рукопожатия: ID из SAN — разрешённый сосед **в нужную сторону**; серийный номер не отозван; адрес клиента в `allowed_networks`.
- Привязка слушателя к `listen_addresses` (по умолчанию — адрес управления сервера из реестра), не к `0.0.0.0` (D1).
- Лимиты: 16 соединений всего, 2 от одного агента; кадр ≤ 256 КиБ; порция ≤ 100 конвертов; 600 событий/мин и 2 МиБ/мин на соседа; рукопожатие ≤ 5 с; бездействие > 30 с — разрыв.
- Неизвестный агент — обрыв на TLS, запись в журнал не чаще раза в минуту на адрес.

### 3.7. Протокол — `relay_protocol.py`

Кадр: 4 байта длины (big-endian) + JSON UTF-8. Неизвестный тип, неверный JSON, превышение размера → разрыв и запись в журнал.

| Тип | Направление | Содержимое |
|---|---|---|
| `HELLO` | обе | версия протокола, версия списка доверия, `distance`, `via`; клиент — версии известных ему конфигураций (`configs`), сервер — более новые подписанные конфигурации для клиента и узлов за ним (`config_documents`) и список доверия, если у клиента он старее |
| `EVENTS` | клиент → сервер | до 100 конвертов |
| `CUSTODY` | сервер → клиент | по каждому `event_id`: `stored` / `duplicate` / `loop` / `busy` / `rejected:<причина>` |
| `RECEIPTS` | обе | квитанции Central |
| `CONFIG` | обе | более новая подписанная конфигурация relay |
| `PING` / `PONG` | обе | доступность, `distance` |

Продление сертификата и состояние relay передаются как обычные конверты со служебным типом события (`relay_cert_renew`, `relay_status`): зашифрованы и подписаны, посредник не отличает их от событий. Других типов нет — это и есть гарантия «не туннель и не удалённое управление».

### 3.8. Маршрутизация — `event_router.py`, `peer_manager.py`

`distance`: `0` — Central доступен напрямую; иначе минимальная `distance` соседа + 1; `∞` — пути нет. Передаётся в `HELLO`/`PONG`.

1. Если `direct_allowed` и прямой канал работает — отправка в Central как сейчас. После 3 неудач подряд — соседи; проба прямого пути каждые 60 с.
2. Выбор соседа: `distance < ∞`, `distance < max_hops − len(hops)`, не в `hops` и не источник, **split horizon** (не тот, чей `via` = я), не в отказе. Порядок: приоритет администратора → `distance` → доля успешных за 15 мин → задержка.
3. Порция — **одному** соседу; `busy`/обрыв — следующему. Все отказали — пауза 5 с → 10 мин, экспоненциально, ±20 % случайно.
4. Сосед — недоступен после 3 неудач подряд, проверка `PING` с нарастающим интервалом.

Защита от петель:

| Механизм | Где |
|---|---|
| Уникальный `event_id` | заголовок |
| `max_hops` (4, не больше 8) | звено отвечает `loop`; Central проверяет длину `hops` |
| Пройденные агенты | звено не принимает событие, где оно уже есть, и не отдаёт тем, кто в цепочке |
| Таблица `seen` | откуда пришло событие — по ней квитанции идут обратно; повтор, пока событие у посредника, — `duplicate` |
| Split horizon по `via` | выбор соседа |
| Идемпотентность Central | `ON CONFLICT (public_id) DO NOTHING` + `purged_event_ids` |

### 3.9. Обнаружение соседей — `peer_discovery.py`

- **Основной способ — статический:** соседи, адреса, порты, приоритеты из подписанной конфигурации. Широковещание по умолчанию не используется.
- **Поиск кандидатов (опционально, выключен):** UDP multicast-объявление `{agent, port, fingerprint}` в своей подсети. Найденный агент **не становится соседом**: он уходит в Central как кандидат (`relay_status`), связь одобряет администратор.
- Результаты проверки соседей (TCP + TLS + `PING`) агент сообщает в Central — это «состояние связей».

### 3.10. Конфигурация relay — `relay_config.py` (D3)

```json
{
  "version": 37, "issued_at": 1798364000, "valid_until": 1799573600,
  "agent": "<я>", "enabled": true, "port": 51821, "listen_addresses": ["10.20.0.5"],
  "accept_transit": true, "forward_transit": true, "direct_allowed": true, "max_hops": 4,
  "peers": [{"agent": "<A>", "address": "10.20.0.2", "port": 51821, "priority": 10, "send": true, "receive": false}],
  "allowed_networks": ["10.20.0.0/24"],
  "revoked_serials": ["…"], "revoked_agents": ["…"],
  "event_keys": [{"kid": "ek-3", "x25519": "<base64>"}],
  "signer_cert": "<DER base64>",
  "sig": "<Ed25519 Relay Signer>"
}
```

- Только настройки relay. Переключатели и интервалы других модулей через relay **не передаются**.
- Приходит в ответе heartbeat — поле `relay2: {config, trust, downstream, ca}`; поле `relay` остаётся у v1 до этапа 6, чтобы не сломать агентов v1 — или по `CONFIG` от соседа. Конфигурация **для другого агента** соседу бесполезна (поле `agent`), поэтому по `CONFIG` передаётся только общая часть — список отзыва и Event Keys — отдельным подписанным документом `relay_trust` той же схемы версий.
- **Узел без связи с Central получает свою конфигурацию от соседей.** В `downstream` Central кладёт подписанные конфигурации узлов, которые стоят ниже по связям (кто может отдать события этому узлу, и так далее до `max_hops`, не больше 40). Узел хранит их (`/etc/serverguard-agent/relay/downstream.json`) и в ответе `HELLO` отдаёт соседу более новые конфигурации для него самого и для узлов за ним. Кто «за ним», узел видит по самим подписанным конфигурациям (у кого в `peers` есть `send` к этому соседу). Сосед говорит, какие версии у него уже есть (`configs` в `HELLO`). Изменить такую конфигурацию по пути нельзя: подпись Relay Signer, поле `agent` — чужую для себя узел не примет. Так же обновляется и `valid_until`: изолированный посредник не перестаёт принимать транзит через 14 дней.
- Хранится на диске; меньшая версия или неверная подпись отбрасываются. После `valid_until` (14 дней) агент продолжает **отправлять** свои события, но перестаёт **принимать транзит**.

## 4. Central

### 4.1. Миграция `migration_1.11.0_agent_relay.sql` (этап 2)

```sql
CREATE TABLE agent_relay_nodes (
    agent_id          BIGINT PRIMARY KEY REFERENCES server_agents(id) ON DELETE CASCADE,
    enabled           BOOLEAN NOT NULL DEFAULT FALSE,
    accept_transit    BOOLEAN NOT NULL DEFAULT FALSE,
    forward_transit   BOOLEAN NOT NULL DEFAULT FALSE,
    direct_allowed    BOOLEAN NOT NULL DEFAULT TRUE,
    relay_only        BOOLEAN NOT NULL DEFAULT FALSE,
    port              INTEGER NOT NULL DEFAULT 51821 CHECK (port BETWEEN 1024 AND 65535),
    listen_addresses  INET[] NOT NULL DEFAULT '{}',
    allowed_networks  CIDR[] NOT NULL DEFAULT '{}',
    max_hops          SMALLINT NOT NULL DEFAULT 4 CHECK (max_hops BETWEEN 1 AND 8),
    distance          SMALLINT,
    last_relay_seen_at TIMESTAMPTZ,
    status            TEXT NOT NULL DEFAULT 'off'
                      CHECK (status IN ('off','pending','ok','degraded','isolated','revoked')),
    config_version    BIGINT NOT NULL DEFAULT 0,
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE agent_relay_links (                -- направленно: from может отдавать to
    from_agent  BIGINT NOT NULL REFERENCES server_agents(id) ON DELETE CASCADE,
    to_agent    BIGINT NOT NULL REFERENCES server_agents(id) ON DELETE CASCADE,
    priority    SMALLINT NOT NULL DEFAULT 100,
    enabled     BOOLEAN NOT NULL DEFAULT TRUE,
    origin      TEXT NOT NULL DEFAULT 'admin' CHECK (origin IN ('admin','rule','discovered')),
    approved    BOOLEAN NOT NULL DEFAULT TRUE,  -- discovered: FALSE до одобрения
    state       TEXT, last_ok_at TIMESTAMPTZ, last_error TEXT, last_checked_at TIMESTAMPTZ,
    PRIMARY KEY (from_agent, to_agent), CHECK (from_agent <> to_agent)
);

CREATE TABLE agent_relay_registrations (        -- одноразовые токены (D4)
    id          BIGSERIAL PRIMARY KEY,
    server_id   BIGINT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    token_sha256 TEXT NOT NULL UNIQUE,
    created_by  BIGINT,                         -- администратор
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at  TIMESTAMPTZ NOT NULL,
    used_at     TIMESTAMPTZ
);

CREATE TABLE agent_relay_certificates (
    serial      TEXT PRIMARY KEY,
    agent_id    BIGINT NOT NULL REFERENCES server_agents(id) ON DELETE CASCADE,
    public_key  BYTEA NOT NULL,                 -- Ed25519, 32 байта
    fingerprint TEXT NOT NULL UNIQUE,
    not_before  TIMESTAMPTZ NOT NULL, not_after TIMESTAMPTZ NOT NULL,
    replaces    TEXT REFERENCES agent_relay_certificates(serial),
    revoked_at  TIMESTAMPTZ, revoked_reason TEXT,
    compromised_since TIMESTAMPTZ               -- конверты, подписанные позже, отклоняются
);

CREATE TABLE relay_central_keys (               -- открытые части; закрытые — файлы на Central
    kid         TEXT PRIMARY KEY,
    kind        TEXT NOT NULL CHECK (kind IN ('ca','signer','event')),
    public_key  BYTEA NOT NULL,
    certificate BYTEA,                          -- для ca и signer
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    retire_after TIMESTAMPTZ                    -- event: расшифровывать до этого времени
);

CREATE TABLE agent_relay_sequences (
    agent_id BIGINT PRIMARY KEY REFERENCES server_agents(id) ON DELETE CASCADE,
    max_seq  BIGINT NOT NULL DEFAULT 0,
    gaps     INT8MULTIRANGE NOT NULL DEFAULT '{}',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE agent_relay_stats (
    agent_id BIGINT NOT NULL REFERENCES server_agents(id) ON DELETE CASCADE,
    hour     TIMESTAMPTZ NOT NULL,
    carried INTEGER NOT NULL DEFAULT 0, originated INTEGER NOT NULL DEFAULT 0,
    duplicates INTEGER NOT NULL DEFAULT 0, rejected INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (agent_id, hour)
);

ALTER TABLE security_events
    ADD COLUMN delivery_path JSONB,   -- [{agent, received_at}], NULL = напрямую
    ADD COLUMN origin_seq BIGINT,
    ADD COLUMN signer_serial TEXT;
```

`INT8MULTIRANGE` требует PostgreSQL 14+ — установщик Central уже требует 14+ (`04_postgresql_database.py`, `check_postgresql_version`). Состояние relay из `relay_status` хранится в `agent_relay_nodes.state`.

### 4.2. API

Агентские:

| Метод | Путь | Аутентификация | Что |
|---|---|---|---|
| POST | `/api/v1/agents/relay/register` | одноразовый токен | `{token, csr}` → сертификат, CA, Signer, начальная конфигурация (D4) |
| POST | `/api/v1/agents/relay/events` | токен носителя | До 100 конвертов. Ответ по каждому: `stored` / `duplicate` / `rejected:<причина>`, плюс квитанции |
| — | ответ heartbeat, поле `relay` | токен агента | Подписанная конфигурация (3.10) |

Продление сертификата и состояние relay приходят **конвертами** через `/relay/events` (типы `relay_cert_renew`, `relay_status`) — отдельных endpoint'ов нет, один путь и для прямых, и для изолированных агентов. Новый сертификат возвращается источнику в квитанции на конверт `relay_cert_renew`.

Проверка в `/relay/events` для каждого конверта:

1. Носитель — активный агент с `forward_transit` или сам источник; одна организация с источником.
2. Сертификат источника: из реестра (`fingerprint`), не истёк на `sealed_at`, SAN = `header.origin`; если отозван и `sealed_at ≥ compromised_since` — `rejected:revoked`.
3. `sig` источника верна. Расшифровка Event Key `kid`; ошибка AEAD — `rejected:tampered`.
4. Звенья: каждая связь `hops[i] → hops[i+1]` (и источник → `hops[0]`) разрешена в `agent_relay_links`; подписи звеньев верны их действующими сертификатами; последнее звено = носитель; без повторов; длина ≤ `max_hops`.
5. `sealed_at` в окне `max_event_age`; тип не из `CENTRAL_EVENT_PREFIXES` (префикс `agent.`, как сейчас).
6. Запись той же функцией `_event_row`, что и прямые события, плюс `delivery_path`, `origin_seq`, `signer_serial`; обновление `agent_relay_sequences` и `agent_relay_stats`.
7. Любой `rejected` → событие `relay_tamper_detected` (high) с носителем и цепочкой.

Администраторские (RBAC через `rbac.py`: просмотр — view, изменения — manage, отзыв и выдача регистрации — защищённая операция `protected_operations`):

| Метод | Путь | Что |
|---|---|---|
| GET/PUT | `/api/v1/admin/relay/settings` | Включение в организации, порт по умолчанию, `max_hops`, сроки, ротация Event Key |
| GET | `/api/v1/admin/relay/nodes` | Реестр: агент, сервер, адреса, порт, флаги, статус, `distance`, сертификат, последнее время |
| PUT | `/api/v1/admin/relay/nodes/{agent}` | Включить/выключить, transit, `direct_allowed`, адреса, сети |
| POST | `/api/v1/admin/relay/registrations` | Одноразовый токен для сервера (D4) |
| GET/PUT/DELETE | `/api/v1/admin/relay/links` | Соседи и приоритеты; одобрение найденных |
| GET | `/api/v1/admin/relay/status` | Граф связей с состоянием |
| GET | `/api/v1/admin/relay/undelivered` | Очереди агентов (из `relay_state`) и пропуски `seq` |
| GET | `/api/v1/admin/relay/stats` | Перенесённые события по агентам/часам |
| GET | `/api/v1/admin/relay/errors` | Ошибки маршрутизации, отклонённые конверты, отказы соединений |
| POST | `/api/v1/admin/relay/nodes/{agent}/revoke` | Отзыв сертификата: причина, `compromised_since` |

`/api/v1/agents/relay` (v1) не меняется до этапа 6. Ограничения: тело ≤ 1 МиБ, ≤ 100 конвертов, частота от носителя — через `request_guard.py`. `cryptography` уже в `PYTHON_PACKAGES` Central (`requirements-dev.txt`: 51.0.1).

### 4.3. Карта связей

`relay_peers` в `connection_map.py` становится правилом-подсказкой (`origin='rule'`, `approved=FALSE`): Central предлагает связи, администратор подтверждает. Условие `other.online` убирается.

### 4.4. Desktop (этап 5)

Сделано (этап 5):

- Раздел **«Резервная доставка»** (`super_admin/relay/relayview.*`), виден с правом `agents.view` (раздел `relay` в `roles_api.py`). Вкладки: «Серверы» (флаги, путь до Central, сертификат, очередь; изменить, общие настройки — `agents.configure`; регистрация по SSH — `agents.enroll`; отзыв с причиной и временем компрометации — `agents.revoke`), «Соседи» (связи, приоритеты, одобрение найденных), «Состояние» (очереди и пропуски номеров, счётчики за сутки, отклонённые конверты и недоступные соседи).
- **Регистрация по SSH** (`InstallAgent::registerRelay`, `MainWindow::registerRelayOverSsh`) по 3.3: проверка агента, установка `python3-cryptography` через apt при отсутствии, `relay-init` на сервере, одноразовый токен и запрос — в Central, ответ через SFTP — в `relay-install`, перезапуск агента. Флажок «новый ключ» — после компрометации.
- **Журнал событий** (`eventsview.cpp`): способ получения «От сервера, через соседей» и путь «сервер → соседи → Central»; Central отдаёт `delivery: "neighbours"` и `delivery_path`.
- Русский перевод всех новых строк (`translations/serverguard_ru.ts`).

Не сделано: граф relay на карте связей (`connectionmapview.cpp`) — связи видны таблицей; доставка колеса `cryptography` на сервер без зеркала пакетов. Окно на живом Central вручную не проверялось — только сборка и тесты API.

## 5. Ротация, отзыв, компрометация (P6)

**Ротация сертификата.** На 20-й день из 30 агент создаёт **новый** ключ Ed25519 и CSR, отправляет конверт `relay_cert_renew` (подписан старым ключом). Central выдаёт сертификат с `replaces = <старый>`; ответ приходит квитанцией. Старый сертификат действует до своего срока; Central и соседи принимают оба. Новый ключ используется после проверки цепочки. Если до истечения сертификат не обновлён — регистрация заново через Desktop.

**Ротация Event Key.** Новый `kid` публикуется в конфигурации; старый расшифровывает до `retire_after` = ротация + `max_event_age` + 1 день.

**Отзыв.** `POST /api/v1/admin/relay/nodes/{server}/revoke` (право `agents.revoke`, запись в аудит): сертификат(ы) получают `revoked_at` и `compromised_since` (по умолчанию — время отзыва, администратор может указать раньше), узел — статус `revoked`, в журнал — `relay_certificate_revoked`. Отзыв только отнимает доверие, поэтому защищённая операция не нужна; отзыв **всего агента** остаётся защищённой операцией `security_keys_api.py`, и его сертификаты с этого момента тоже не принимаются. Версия `relay_trust` растёт; прямые агенты получают её с heartbeat, остальные — `CONFIG` от соседей.

**Что после отзыва не принимается — всё.** Время в конверте (`sealed_at`, `received_at`) пишет тот, у кого ключ: украденным ключом можно «запечатать» событие задним числом. Поэтому Central отклоняет **любой** конверт, подписанный отозванным сертификатом — как источника, так и звена, — какое бы время в нём ни стояло. `compromised_since` служит разбору прошлого: ответ на отзыв сообщает `suspicious_events` — сколько уже принятых событий подписано этим ключом после этого момента (`security_events.signer_serial`). Чужие события, шедшие через отозванное звено, не теряются: источник держит их до квитанции и отправит другим путём.

**Восстановление после компрометации.**

1. Отзыв (выше). События других серверов, лежавшие в транзите у скомпрометированного узла, **не потеряны**: источники удаляют их только по квитанции Central и через `receipt_timeout` отправят другим путём.
2. Сервер очищается/переустанавливается администратором.
3. Новая регистрация через Desktop: новый токен, новый ключ, новый сертификат. Транзитная очередь удаляется. Свои неотправленные события, подписанные старым ключом, Central не примет: подлинность их времени не доказать. Агент запечатывает их заново новым ключом с пометкой `resealed` в заголовке, Central записывает событие `relay_events_resealed` с их номерами, администратор решает, доверять ли им; пропуски номеров покажет `relay_events_missing`.

## 6. Журнал relay

Отдельного файла нет: агент пишет только в journald (`core/logs.py`, принцип не меняется). Журнал relay — логгер `sg_agent.relay2`, выборка `journalctl -u serverguard-agent | grep sg_agent.relay2`: подключения (кто, адрес, результат TLS), порции (число, кому), отказы, переполнения, смена маршрута, применение конфигурации. Без содержимого событий (агент-посредник его и не знает). В Central — `audit_logger` для действий администраторов, `relay_tamper_detected` / `relay_events_missing` / `agent_queue_overflow` в журнале событий.

## 7. Модель угроз

| Угроза | Защита | Остаточный риск |
|---|---|---|
| Посторонний в сети подключается к 51821 | mTLS, Relay CA, разрешённые соседи, ACL адресов, привязка к интерфейсу | Нагрузка на рукопожатие — лимиты |
| Посредник A меняет событие | Подпись Ed25519 + AEAD → `rejected:tampered` у следующего звена или Central | — |
| A подделывает события от имени B/C | Нет закрытого ключа B/C; SAN ↔ `origin` | — |
| A читает события | Содержимое зашифровано для Central | A видит ID, источник, номер, время, объём |
| A повторяет старые | `event_id` уникален, окно `sealed_at` | — |
| A выбрасывает или задерживает | Квитанции, `receipt_timeout` → другой путь; пропуски `seq` → `relay_events_missing` | Если A — единственный путь, события ждут у источника (не теряются) |
| A атакует C через relay | Связь A→C должна быть разрешена; в протоколе нет команд | Ошибка в разборе — минимальный протокол, лимиты, fuzz-тесты |
| A управляет C | Нет типов управления; конфигурация подписана Signer, не A (D3) | — |
| Утечка ключа агента | Отзыв: Central больше не принимает ничего с этим ключом, даже «датированное» раньше; срок 30 дней | Соседи узнают об отзыве, когда до них дойдёт `relay_trust`; Central отклоняет сразу |
| Утечка Event Key | Ротация `kid` | Прочтение уже перехваченных событий этого `kid` |
| Компрометация Central | Вне модели relay | — |
| Шторм пересылок | Один путь на порцию, split horizon, `seen`, `max_hops`, пауза с разбросом | — |

## 8. План внедрения

Агенты с выключенным relay на каждом этапе работают как раньше.

| Этап | Что | Совместимость | Проверка перед следующим |
|---|---|---|---|
| 1 ✅ | `core/outbox.py` (SQLite): таблицы `own`, `meta`; `seq`; перенос `events.json`; правила переполнения и учёт потерь | `EventQueue.add/send` и формат запроса прежние; Central не меняется | Новые тесты очереди + все тесты агента и v1 |
| 2 ✅ | Central: миграция 1.11.0, ключи Central, `/relay/register`, `/relay/events`, подписанная конфигурация в heartbeat, `seq`, админ-API, `agent_queue_overflow`/`relay_*` в `SECURITY_EVENT_TYPES` | Только новые таблицы и endpoint'ы; v1 работает | Тесты API с подделанными/повторными/отозванными конвертами |
| 3 ✅ | Агент: `modules/agent_relay.py`, `sg_agent/relay2/`, таблицы `transit`/`receipts`/`seen`, команды `relay-init`/`relay-install`, выключен по умолчанию | Без `cryptography` модуль не грузится, остальные работают | Тесты протокола, маршрутизации, петель, ротации |
| 4 ✅ | Испытания в Agent Lab (раздел 9), [отчёт](../08-testing/relay-lab-trials.md) | — | Все сценарии раздела 9 |
| 5 ✅ | Desktop: раздел relay, регистрация по 3.3, установка `cryptography` офлайн, путь доставки в журнале | — | Ручная проверка + тесты Desktop |
| 6 ✅ | Перевод с v1, удаление `modules/relay.py`, `core/relay.py`, `/api/v1/agents/relay`, `relay_mesh_key`, порта 47600 | После того как ни один агент не сообщает включённый `relay` v1 | Тесты без v1 |

Документация обновляется на каждом этапе: этот файл, `agent-architecture.md`, `security-architecture.md`, `communication.md`, `03-central/api-reference.md`, `database.md`, `migrations.md`, `04-agent/modules-guide.md`, `09-audit/risks.md` (R7 — этап 1; R5, R6 — этап 3).

## 9. Испытания

Автотесты (`installer/tests/`): агенты в одном процессе на `127.0.0.x`, Central — тестовый стенд `tests/central.py`.

| # | Сценарий | Проверка | Этап |
|---|---|---|---|
| 1 | B → Central напрямую | запись, `delivery_path IS NULL` | 1 (очередь), 2 |
| 2–4 | B без Central → A → Central | `delivery_path = [A]`, квитанция у B, событие удалено у B только после неё | 3 |
| 5–8 | A выключен; B хранит; A вернулся | `pending` переживает перезапуск B, затем доставлено | 1 (перезапуск), 3 |
| 9 | Дубликаты | один `event_id` через два пути и напрямую → одна запись | 2, 3 |
| 10 | Петля | B↔D без Central: `max_hops`, `seen`, split horizon, число передач ограничено | 3 |
| 11 | Перезагрузка | обрыв между `CUSTODY` и `COMMIT`, смена маршрута после перезапуска — без потерь и размножения | 1, 3 |
| 12 | Неизвестный агент | чужой CA / отозван / не назначен → обрыв, запись в журнал | 3 |
| 13 | Скомпрометированный посредник | меняет `ct`/`header`, подписывает от чужого имени, выбрасывает, повторяет → `rejected`, `relay_tamper_detected`, `relay_events_missing`, доставка другим путём | 2, 3 |
| — | Изолированный C, связь только с B | `direct_allowed=false`: C → B → A → Central | 3, 4 |
| — | Переполнение | рутинные вытесняются, важные остаются, `agent_queue_overflow` с числами | 1 |
| — | Ротация | новый ключ и сертификат через relay, старые конверты принимаются | 2, 3 |
| — | Отзыв и восстановление | отозванный отклоняется соседями и Central; события из его транзита доходят другим путём; повторная регистрация | 2, 3 |
| — | Протокол | неизвестный тип, огромный кадр, мусор, медленный клиент → разрыв, лимиты держатся | 3 |

Стенд Agent Lab (`serverguard-lab`, Incus): Central, A (интернет), B, C, D — без интернета; Incus ACL: C ↔ B только, B/D ↔ A. Сценарии повторяются на реальных сетях и перезагрузках контейнеров.

## 10. Сверка разделов

Проверено, что части документа не противоречат друг другу:

| Проверка | Результат |
|---|---|
| Каждая таблица 4.1 используется API или агентом | `nodes`/`links` — админ-API и конфигурация; `registrations` — `/relay/register`; `certificates` — проверка конвертов, отзыв, ротация; `central_keys` — конфигурация, расшифровка; `sequences` — `/relay/events`, `undelivered`; `stats` — `/relay/stats`; новые столбцы `security_events` — журнал |
| Каждый endpoint 4.2 в каком-то этапе 8 | Агентские и админские — этап 2; использование агентом — этап 3; Desktop — этап 5; удаление v1 — этап 6 |
| Отдельные endpoint'ы продления и состояния | Не нужны: идут конвертами (3.7, 4.2); прежняя версия документа их называла — убрано |
| Подпись и шифрование без `openssl` командами (D2) | Агент и Central — `cryptography`; конфигурация — Ed25519 Signer, не `openssl dgst` (была в прежней версии — исправлено) |
| HMAC-ключ `relay_key` v1 | В v2 не используется; удаляется на этапе 6 вместе с `relay_mesh_key` |
| Отзыв и время в конверте (проверка этапа 2) | Прежнее правило «принимать подписанное до `compromised_since`» небезопасно — время пишет владелец ключа. Исправлено в разделе 5: после отзыва не принимается ничего |
| Поле heartbeat | `relay2`, не вместо `relay`: агенты v1 читают `relay` до этапа 6 |
| `seq` прямого пути | Сделано на этапе 3: агент передаёт `seq` в `/api/v1/agents/security-events`, Central учитывает его так же, как пришедший через relay |
| Служебные события relay | `relay_status` и `relay_cert_renew` никогда не идут в `/security-events`: только конвертом, при прямой связи — сам агент носителем |
| Конфигурация изолированного узла (испытания этапа 4) | Решено: подписанные конфигурации узлов идут через соседей (`downstream`, `config_documents` в `HELLO`), раздел 3.10 |
| Повторная доставка после компрометации (проверка этапа 3) | Старый конверт у соседа блокировал новый (`duplicate`) — исправлено заменой по `sealed_at` |
| Через relay — только конфигурация relay (D3) | 3.7 и 3.10: типов для других настроек нет |
| P1/P2 | 3.1 (`in_custody` ≠ удаление), 3.5 (удаление по квитанции Signer) |
| P3 | 3.1 (вытеснение только рутинных, учёт, `agent_queue_overflow`) — этап 1 |
| P4 | 3.4 (SAN ↔ `origin`, подпись источника), 4.2 п. 2–3 |
| P5 | 3.1 (WAL, `synchronous=FULL`, `next_attempt`), 3.8, тесты 5–8, 11 |
| P6 | Раздел 5, тесты «Ротация», «Отзыв и восстановление» |
| Порт | 51821 в 3.10 и 4.1; 47600 только у v1 (D1) |
| Версия PostgreSQL для `INT8MULTIRANGE` | 14+, установщик уже требует |
| Журнал relay | Только journald (принцип `core/logs.py`); в прежней версии раздела 6 был файл — исправлено |
| Типы событий агента ↔ рутинные | Агент порождает `ssh_login_success`, `ssh_login_failed` (`attempts`), `port_opened` (`exposure`), `port_closed` — именно их Central считает info/low и рутинными; всё прочее важное |
| Учёт рутинных событий | Агент (3.1) повторяет `sg_event_is_routine` и правила важности `_event_row`; тест этапа 1 проверяет совпадение списков |

## 11. Этап 6: relay v1 удалён

| Что | Как |
|---|---|
| Код v1 | Удалены `sg_agent/modules/relay.py`, `sg_agent/core/relay.py`, `fastapi/relay_api.py`, маршрут `/api/v1/agents/relay`, настройки `relay_enabled`/`relay_port` карты связей и их поля в Desktop, тесты `test_relay.py`, `test_relay_api.py` |
| Перевод агентов | Агент, у которого включён модуль `relay` v1, получает в ответе heartbeat `relay: {"enabled": false}`: модуль v1 закрывает порт 47600 и забывает ключи. Такие серверы перечислены в разделе «Резервная доставка» (`v1_servers`): их нужно обновить и зарегистрировать по SSH |
| Ключи v1 | Миграция 1.12.0 удаляет `relay_mesh_key`, `relay_key` серверов и настройки порта 47600 |
| Что делал v1 и теперь делает v2 | Причина потери Central (`sg_agent/core/diagnose.py`) идёт в `relay_status`; Central создаёт `central_unreachable` (не чаще раза в 30 минут на причину), пишет путь для карты связей и строку в `outage-reports/` (`outage_reports.py`). После возврата связи агент отправляет `central_outage_log` с попытками |
| Проверка | `test_relay_v2_api.py`: причина через соседей, выключение v1, список серверов v1, миграция; `test_agent_relay.py`: потеря Central и журнал простоя сквозь настоящих агентов |

