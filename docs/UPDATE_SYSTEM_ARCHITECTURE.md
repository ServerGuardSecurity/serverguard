# ServerGuard: архитектура системы обновлений

Дата: 19.12.2026. Этап проектирования. Код, база данных и рабочие серверы не менялись.

Выводы о существующем коде сделаны чтением `D:\Server`, репозиториев GitHub и старых проектов на этом компьютере. Рабочие Central и сервер обновлений изнутри не проверялись. SQL в разделе 17 написан по образцу миграции 1.7.0, но **не выполнялся**.

Пометки в тексте:

- **[есть]**: уже работает в проекте, берём как есть или расширяем;
- **[новое]**: нужно создать;
- **[Д1]…[Д12]**: допущение, список в разделе 22.

## Содержание

1. [Архитектурная схема](#1-архитектурная-схема)
2. [Компоненты](#2-компоненты)
3. [GitHub, Controller и Update API](#3-github-controller-и-update-api)
4. [Переход на собственный сайт](#4-переход-на-собственный-сайт)
5. [Каталоги и файлы](#5-каталоги-и-файлы)
6. [Манифесты](#6-манифесты)
7. [Подписание и проверка](#7-подписание-и-проверка)
8. [Публикация релиза](#8-публикация-релиза)
9. [Обновление Desktop](#9-обновление-desktop)
10. [Обновление Central](#10-обновление-central)
11. [Обновление Agent и модулей](#11-обновление-agent-и-модулей)
12. [Раздел Updates в Desktop](#12-раздел-updates-в-desktop)
13. [Права доступа](#13-права-доступа)
14. [Резервные копии и откат](#14-резервные-копии-и-откат)
15. [Модель безопасности](#15-модель-безопасности)
16. [Отказы и восстановление](#16-отказы-и-восстановление)
17. [База данных](#17-база-данных)
18. [API](#18-api)
19. [План реализации](#19-план-реализации)
20. [Файлы проекта](#20-файлы-проекта)
21. [Найденные ограничения](#21-найденные-ограничения)
22. [Допущения](#22-допущения)
23. [Решения и риски](#23-решения-и-риски)
24. [Изученные файлы](#24-изученные-файлы)

---

## 1. Архитектурная схема

```mermaid
flowchart TB
  subgraph REL[Выпуск релиза]
    BLD[Компьютер сборки<br/>ключ beta-release]
    SGN[Компьютер подписи, офлайн<br/>ключи root и stable]
  end

  subgraph SRC[Источник: SourceProvider]
    GH[GitHubProvider<br/>сейчас]
    WEB[WebsiteProvider<br/>позже]
  end

  subgraph CTL[Хост Controller, не публичный]
    UC[Python Update Controller<br/>ключ online]
  end

  subgraph PUB[updates.serverguard.site]
    API[Update API<br/>статические файлы + чтение]
  end

  subgraph WIN[Компьютер администратора]
    LA[Launcher]
    UP[Updater]
    DT[Desktop: Server.exe]
  end

  subgraph CEN[Сервер Central]
    FE[update-fetch<br/>без прав root, с сетью]
    CA[(Кеш пакетов)]
    CAPI[Central API<br/>без прав root]
    DB[(PostgreSQL)]
    CU[central-updater<br/>root, без сети]
  end

  subgraph SRV[Управляемые серверы]
    AG[Agent]
    AU[agent-updater]
  end

  BLD --> SRC
  SGN --> SRC
  SRC --> UC
  UC -- черновик Stable --> SGN
  SGN -- подписанные метаданные --> UC
  UC --> API
  API --> UP
  API --> FE
  FE --> CA
  CA --> CAPI
  CA --> CU
  DB --> CU
  CAPI <--> DB
  DT -- управление --> CAPI
  DT -- проверка, запуск --> UP
  LA --> DT
  AG -- heartbeat, отчёты, пакеты --> CAPI
  AG -- задание --> AU
```

Четыре правила, из которых следует всё остальное:

1. **Доверие держится на подписях.** GitHub, сайт, сервер обновлений, Central как раздатчик файлов и сеть считаются недоверенными.
2. **Каждый, кто устанавливает, проверяет сам.** Результат чужой проверки не принимается.
3. **Central решает, когда и где обновлять, но не решает, что считать подлинным.** Взломанный Central не может установить агентам чужой код.
4. **Клиент не знает слова «GitHub».** Он знает адрес Update API и открытый корневой ключ.

---

## 2. Компоненты

| Компонент | Где работает | Права | Назначение | Состояние |
|---|---|---|---|---|
| `build_release.py` | Компьютер сборки | Пользователь | Собирает воспроизводимый архив и `release.json` | [новое] |
| `sg-sign` | Компьютер подписи | Пользователь, без сети | Подписывает релиз и метаданные Stable | [новое] |
| Update Controller | Отдельный хост | Своя учётная запись | Находит, проверяет и публикует релизы | [новое] |
| Update API | `updates.serverguard.site` | Своя учётная запись | Раздаёт метаданные и пакеты | Развитие `app.py` |
| `ServerGuardLauncher.exe` | Windows | Пользователь | Запускает нужную версию, завершает замену Updater | [новое] |
| `ServerGuardUpdater.exe` | Windows | Проверка: пользователь. Установка: UAC | Установка с нуля, обновление, откат | [новое] |
| `serverguard-update-fetch` | Central | `serverguard-updates` | Скачивает и проверяет метаданные и пакеты | [новое] |
| `serverguard-central-updater` | Central | root, без сети | Обновляет Central | [новое] |
| Central API | Central | `serverguard` **[есть]** | Планы, задания, права, раздача агентам | Расширение |
| Agent | Управляемый сервер | root **[есть]** | Получает задание, скачивает, отчитывается | Расширение |
| `serverguard-agent-updater` | Управляемый сервер | root | Устанавливает, проверяет, откатывает | [новое] |

Почему загрузка и установка разделены на Central: код, который разбирает ответы из интернета, не получает root, а код с root не получает сеть.

### Что используется из существующего

| Механизм | Где | Применение |
|---|---|---|
| Защищённые операции | `protected_operations*.py`, миграция 1.7.0 | Подтверждение обновления Central и массового обновления Agent |
| Повторный ввод пароля, `Idempotency-Key` | `request_guard.py`, `operation_policy.py` | Обновление одного Agent, пауза, настройки |
| Области доступа | `infrastructure_api.py`, `build_access` | Кто какие серверы видит |
| Настройки через heartbeat с подтверждением | `exchange_agent_state` | Образец доставки задания |
| Фоновый исполнитель | `OperationWorker` | Продвижение волн и сроки |
| Миграция с `--check` | `migrate.py` | Проверка перед обновлением Central |
| Журнал и события | `sg_audit`, `record_event` | История обновлений |
| Закрепление сертификата | `certificatepinning.h`, `core/central.py` | Канал до Central |
| `ApiClient` | `common/apiclient.*` | Вся сеть страницы Updates |

---

## 3. GitHub, Controller и Update API

### 3.1 Взаимодействие

```mermaid
sequenceDiagram
  participant B as Сборка
  participant G as Источник (GitHub)
  participant C as Controller
  participant S as Компьютер подписи
  participant U as Update API
  participant K as Клиенты

  B->>G: пакет, release.json, подпись
  C->>G: есть новые релизы? (каждые 5 минут)
  G-->>C: список и файлы
  C->>C: проверка подписи, SHA-256, архива, совместимости
  alt Beta
    C->>C: подпись метаданных ключом online
  else Stable
    C->>S: черновик метаданных
    S->>S: независимая проверка и подпись ключом stable
    S-->>C: подписанные метаданные
  end
  C->>U: сначала пакет, последним timestamp.json
  K->>U: метаданные, манифест, пакет
  K->>K: собственная проверка
```

### 3.2 SourceProvider

Живёт **только в Controller**. Возвращает байты и описание, решений о доверии не принимает.

```python
@dataclass(frozen=True)
class SourceAsset:
    name: str            # "desktop-app-1.3.0-windows-x86_64.zip"
    size: int
    locator: str         # понятен только самому провайдеру

@dataclass(frozen=True)
class SourceRelease:
    provider: str        # "github"
    source_id: str       # неизменный идентификатор у источника
    tag: str             # "desktop-v1.3.0"
    assets: tuple[SourceAsset, ...]

class SourceProvider(Protocol):
    name: str
    def list_releases(self) -> list[SourceRelease]: ...
    def download(self, asset: SourceAsset, target: BinaryIO) -> None: ...
```

| Провайдер | Как работает |
|---|---|
| `GitHubProvider` | REST API закрытого репозитория. Токен только на чтение одного репозитория. `ETag` экономит лимит запросов. Черновики пропускаются |
| `WebsiteProvider` | Читает `releases/index.json` на будущем сайте. Формат в разделе 4 |
| `LocalDirectoryProvider` | Читает папку. Нужен для тестов и для выпуска без интернета |

Новый источник добавляется одним классом и строкой в `providers.create`. Если источников несколько, одинаковый `release_id` с другим содержимым считается ошибкой, релиз получает состояние `REJECTED`.

### 3.3 Update Controller

```
updates/controller/sg_controller/
  __main__.py      команды: run, check, status, draft, import-signed, publish, revoke
  providers/       base.py, github.py, website.py, local.py
  controller.py    проверка, манифесты, команды
  repository.py    роли TUF, версии, сроки (python-tuf)
  publisher.py     выкладка на Update API
  store.py         SQLite: релизы, состояния, журнал
```

Состояния релиза:

```
DISCOVERED → VERIFIED (Beta) ─────────────→ PUBLISHED → REVOKED
     │      → AWAITING_SIGNATURE (Stable) ─→ PUBLISHED → REVOKED
     └─→ REJECTED (с причиной), DUPLICATE (тот же релиз из другого источника)
```

Обрыв связи состояния не меняет, загрузка повторяется. Из `REJECTED` релиз не возвращается: исправление выходит новой версией.

Настройки: [controller.toml](../updates/controller/controller.toml). Автоматическую публикацию Stable программа включить не даёт.

Журнал Controller хранится в SQLite в таблицах `releases`, `revocations`, `events`. Записи `events` связаны хешем предыдущей записи, копия уходит на Update API как `audit/publications.jsonl`.

### 3.4 Update API

Основной путь клиентов: статические файлы через nginx. Он продолжает работать, даже если Python-служба остановлена.

| Метод | Путь | Назначение |
|---|---|---|
| GET | `/tuf/metadata/{файл}` | Метаданные TUF |
| GET | `/tuf/targets/{путь}/{sha256}.{имя}` | Манифесты и пакеты |
| GET | `/desktop/stable.json` и ещё пять | Текущий манифест для людей и сценариев |
| GET | `/api/v1/health` | Состояние и срок `timestamp` |
| GET | `/api/v1/products/{product}/{channel}` | Краткая сводка для сайта |
| GET | `/download/{id}`, `/` | Прежние адреса **[есть]** |

Изменяющих методов в новом API **нет**. Controller выкладывает файлы по SSH с ключом, для которого разрешена одна команда `sg-receive`. Она:

1. принимает файлы в отдельную папку;
2. отказывает, если файл с таким именем уже есть и отличается;
3. проверяет, что версия каждой роли не уменьшилась;
4. переносит пакеты и метаданные, `timestamp.json` переносит последним.

Прежние `/upload` и `/delete` остаются до Этапа 8 и работают со своей папкой. В новое дерево они писать не могут.

---

## 4. Переход на собственный сайт

Меняется только конфигурация Controller. Desktop, Central и Agent не перевыпускаются.

| Шаг | Действие | Проверка |
|---|---|---|
| 1 | Сайт отдаёт `releases/index.json` и файлы | `sg-controller check --source website` |
| 2 | Включены оба источника | Одинаковые `release_id` и хеши |
| 3 | Новые релизы публикуются на обоих | Два релиза подряд без расхождений |
| 4 | `github.enabled = false` | Новый релиз прошёл с сайта |

```json
{
  "schema": 1,
  "releases": [
    {
      "source_id": "desktop-1.3.0",
      "product": "desktop",
      "tag": "desktop-v1.3.0",
      "created_at": "2027-02-01T10:00:00Z",
      "prerelease": false,
      "assets": [
        {"name": "release.json", "size": 2410, "url": "desktop/1.3.0/release.json"},
        {"name": "desktop-1.3.0-windows-x86_64.zip", "size": 30100000, "url": "desktop/1.3.0/desktop-1.3.0-windows-x86_64.zip"}
      ]
    }
  ]
}
```

Этот файл не подписан намеренно: он только подсказывает, где искать. Подлинность даёт `release.json`.

**Смена адреса Update API.** Адреса лежат в подписанном `trust/endpoints.json`. Клиент принимает список с большим `serial`, старый адрес должен работать ещё 12 месяцев. Порядок поиска: локальная настройка → последний подписанный список → адрес, встроенный в программу.

---

## 5. Каталоги и файлы

### 5.1 Update API

```
/srv/serverguard-updates/
  tuf/metadata/
    1.root.json  2.root.json …
    timestamp.json
    17.snapshot.json
    3.targets.json
    5.desktop-stable.json   9.desktop-beta.json
    4.central-stable.json   …
  tuf/targets/
    trust/<sha256>.release-keys.json
    trust/<sha256>.endpoints.json
    desktop/<sha256>.stable.json
    packages/desktop/stable/1.3.0/<sha256>.desktop-1.3.0-windows-x86_64.zip
  desktop/stable.json → последний манифест
  audit/publications.jsonl
```

### 5.2 Desktop

```
C:\Program Files\ServerGuard Central\
  ServerGuardLauncher.exe
  current.json                 {"version":"1.3.0","previous":"1.2.9","updater":"1.0.0"}
  updater\1.0.0\ServerGuardUpdater.exe
  versions\1.3.0\bin\Server.exe
  versions\1.3.0\plugins\…
  versions\1.2.9\…             прежняя версия для отката

C:\ProgramData\ServerGuard Central\Updates\     запись только у администраторов Windows
  trust\                       проверенные метаданные, минимальные версии
  staging\                     распаковка до установки
  journal.json  logs\

%LOCALAPPDATA%\ServerGuard\Central\updates\     кеш проверки без прав администратора
%APPDATA%\ServerGuard\Central\                  central_config.dat, ssh_hosts.dat [есть], не трогаем
```

Папка `C:\Program Files\ServerGuard` занята программой старой линейки, поэтому имя другое. Структура `bin` и `plugins` совпадает с той, что уже создаёт `cmake --install`.

### 5.3 Central

```
/opt/serverguard/
  releases/1.8.0/{app,sql,modules,wheels,venv,package.json}
  releases/1.7.0/…
  current → releases/1.8.0
  previous → releases/1.7.0
  installer/fastapi → ../current/app       прежний путь продолжает работать

/opt/serverguard-updater/{versions/<v>/, current, previous}
/var/lib/serverguard-updates/    кеш: владелец serverguard-updates, API читает
/var/lib/serverguard-updater/    состояние root: доверие, журнал установки
/var/backups/serverguard/        копии [есть]
/etc/serverguard/                database.env, ssl [есть], пакет не меняет
```

Ссылка `installer/fastapi` нужна, потому что этот путь записан в `administratorwindow.cpp`, `registrationwindow.cpp`, README и `certificate.py`. Внутри `app` есть ссылка `.venv → ../venv`.

### 5.4 Agent

```
/usr/local/lib/serverguard-agent/
  sets/<set_id>/{serverguard_agent.py, sg_agent/, installed.json}
  current → sets/<set_id>
  previous → sets/<set_id>
  updater/{versions/<v>/, current, previous}
/usr/local/lib/serverguard_agent.py → serverguard-agent/current/serverguard_agent.py
/etc/serverguard-agent/          config.json, modules.json [есть]
/var/lib/serverguard-agent/      состояние модулей [есть]
/var/lib/serverguard-agent-updater/{trust/, jobs/, journal.json}
/run/serverguard-agent/health.json
```

---

## 6. Манифесты

### 6.1 Общие правила

- JSON в UTF-8, даты в UTC, размеры в байтах, SHA-256 строчными буквами.
- Дробных чисел, повторяющихся ключей и управляющих символов нет. Такой файл отвергается.
- Версия: `1.3.0` или `1.4.0-beta.2`. Beta меньше одноимённой Stable.
- Диапазон версий: `>=1.0.0,<2.0.0`, других операторов нет.
- `schema` новее известной означает отказ. Незнакомое поле внутри подписанного `release` тоже означает отказ, кроме полей внутри `info`.
- Команд, сценариев, путей установки и имён служб в манифесте нет.

### 6.2 Строение

Манифест содержит записи релизов. Каждый релиз подписан **при сборке** и дальше не меняется никем, включая Controller.

```
манифест (цель TUF, подписана ролью <product>-<channel>)
└── releases[]
    ├── release        ← подписан ключом релиза
    │   └── artifacts[]  ← SHA-256 и размер пакета
    ├── signature
    └── published_at   ← добавляет Controller
```

Подпись релиза покрывает SHA-256 и размер, то есть сам пакет. Срок действия и версия манифеста задаются ролью TUF, `manifest_version` обязана совпасть с версией роли.

### 6.3 Поля `release`

| Поле | Обязательно | Смысл |
|---|---|---|
| `release_id` | да | `<product>-<component>-<version>`, уникален навсегда |
| `product` | да | `desktop`, `central`, `agent` |
| `component` | да | См. 6.4–6.6 |
| `version`, `channel`, `released_at` | да | |
| `source_commit` | да | Коммит, из которого собрано |
| `mandatory` | да | Обновление обязательно. Подтверждений не отменяет |
| `severity` | да | `normal` или `security` |
| `requires` | да | Минимальные версии, см. ниже |
| `dependencies` | да | Список `{component, range}`, может быть пустым |
| `artifacts` | да | Один пакет на каждую платформу |
| `info.changelog` | да | Список строк по языкам, без управляющих символов |
| `migration` | Central | Класс и версии схемы |
| `module` | модуль Agent | Имя, путь, интерфейс ядра |

`artifacts[]`: `os`, `os_versions` (список, для Windows `os_min`), `arch`, `url`, `size`, `sha256`, `unpacked_size`, `file_count`.

`url` **относительный**. Клиент присоединяет его к адресу Update API, поэтому смена сайта не требует новых подписей.

### 6.4 Desktop: `desktop/stable.json`

Компоненты: `app`, `updater`, `launcher`.

```json
{
  "schema": 1,
  "product": "desktop",
  "channel": "stable",
  "manifest_version": 5,
  "releases": [
    {
      "published_at": "2027-02-01T12:00:00Z",
      "release": {
        "release_id": "desktop-app-1.3.0",
        "product": "desktop",
        "component": "app",
        "version": "1.3.0",
        "channel": "stable",
        "released_at": "2027-02-01T10:00:00Z",
        "source_commit": "<40 hex>",
        "mandatory": false,
        "severity": "normal",
        "requires": {"updater": "1.0.0", "central": "1.7.0"},
        "dependencies": [],
        "artifacts": [
          {
            "os": "windows",
            "os_min": "10.0.19045",
            "arch": "x86_64",
            "url": "packages/desktop/stable/1.3.0/desktop-1.3.0-windows-x86_64.zip",
            "size": 30100000,
            "sha256": "<64 hex>",
            "unpacked_size": 78000000,
            "file_count": 60
          }
        ],
        "info": {"changelog": {"ru": ["Добавлен раздел Updates."]}}
      },
      "signature": {"keyid": "<64 hex>", "alg": "ed25519", "sig": "<base64>"}
    }
  ],
  "revoked": []
}
```

### 6.5 Central: `central/stable.json`

Компоненты: `api`, `updater`.

```json
{
  "schema": 1,
  "product": "central",
  "channel": "stable",
  "manifest_version": 4,
  "releases": [
    {
      "published_at": "2027-03-01T12:00:00Z",
      "release": {
        "release_id": "central-api-1.9.0",
        "product": "central",
        "component": "api",
        "version": "1.9.0",
        "channel": "stable",
        "released_at": "2027-03-01T10:00:00Z",
        "source_commit": "<40 hex>",
        "mandatory": false,
        "severity": "security",
        "requires": {"updater": "1.0.0", "central": "1.8.0", "desktop": "1.2.0", "agent": "1.4.0"},
        "dependencies": [],
        "migration": {
          "schema_from": ["1.8.0"],
          "schema_to": "1.9.0",
          "class": "compatible",
          "expected_minutes": 2
        },
        "artifacts": [
          {
            "os": "ubuntu",
            "os_versions": ["24.04"],
            "arch": "x86_64",
            "python": "3.12",
            "url": "packages/central/stable/1.9.0/central-1.9.0-ubuntu24.04-x86_64.zip",
            "size": 24000000,
            "sha256": "<64 hex>",
            "unpacked_size": 70000000,
            "file_count": 900
          }
        ],
        "info": {"changelog": {"ru": ["Исправления безопасности."]}}
      },
      "signature": {"keyid": "<64 hex>", "alg": "ed25519", "sig": "<base64>"}
    }
  ],
  "revoked": [
    {"release_id": "central-api-1.8.1", "reason": "Ошибка в волнах", "revoked_at": "2027-02-20T08:00:00Z"}
  ]
}
```

`migration.class`:

| Класс | Смысл | При ошибке новой версии |
|---|---|---|
| `none` | Схема не меняется | Возврат кода |
| `compatible` | Прежний код работает с новой схемой | Возврат кода, база остаётся новой |
| `reversible` | В пакете есть проверенный SQL отката | Откат базы, затем кода |
| `irreversible` | Данные меняются безвозвратно | Только отдельная процедура, раздел 10.6 |

Отдельный пакет на версию Ubuntu нужен потому, что внутри лежат двоичные пакеты Python.

### 6.6 Agent: `agent/stable.json`

Компоненты: `core`, `updater`, `module:<имя>`.

```json
{
  "schema": 1,
  "product": "agent",
  "channel": "stable",
  "manifest_version": 7,
  "releases": [
    {
      "published_at": "2027-02-10T12:00:00Z",
      "release": {
        "release_id": "agent-core-1.5.0",
        "product": "agent",
        "component": "core",
        "version": "1.5.0",
        "channel": "stable",
        "released_at": "2027-02-10T10:00:00Z",
        "source_commit": "<40 hex>",
        "mandatory": false,
        "severity": "normal",
        "requires": {"updater": "1.0.0", "central": "1.8.0", "python": "3.10", "openssl": "3.0"},
        "dependencies": [],
        "provides": {
          "module_api": 1,
          "modules": {
            "connections": "1.0.0",
            "security.ssh_keys": "1.0.0",
            "security.ssh_logins": "1.0.0",
            "security.users": "1.0.0",
            "telemetry": "1.0.0"
          }
        },
        "artifacts": [
          {
            "os": "linux",
            "os_versions": ["any"],
            "arch": "any",
            "url": "packages/agent/stable/1.5.0/agent-core-1.5.0.zip",
            "size": 21000,
            "sha256": "<64 hex>",
            "unpacked_size": 60000,
            "file_count": 20
          }
        ],
        "info": {"changelog": {"ru": ["Обновление из Central."]}}
      },
      "signature": {"keyid": "<64 hex>", "alg": "ed25519", "sig": "<base64>"}
    },
    {
      "published_at": "2027-02-20T12:00:00Z",
      "release": {
        "release_id": "agent-module.security.ssh_logins-1.1.0",
        "product": "agent",
        "component": "module:security.ssh_logins",
        "version": "1.1.0",
        "channel": "stable",
        "released_at": "2027-02-20T10:00:00Z",
        "source_commit": "<40 hex>",
        "mandatory": false,
        "severity": "normal",
        "requires": {"updater": "1.0.0", "central": "1.8.0", "python": "3.10", "openssl": "3.0"},
        "dependencies": [
          {"component": "core", "range": ">=1.5.0,<2.0.0"},
          {"component": "module:security.users", "range": ">=1.0.0,<2.0.0"}
        ],
        "module": {
          "name": "security.ssh_logins",
          "module_api": 1,
          "state_reversible": true
        },
        "artifacts": [
          {
            "os": "linux",
            "os_versions": ["any"],
            "arch": "any",
            "url": "packages/agent/stable/1.1.0/module-security.ssh_logins-1.1.0.zip",
            "size": 2600,
            "sha256": "<64 hex>",
            "unpacked_size": 5200,
            "file_count": 2
          }
        ],
        "info": {"changelog": {"ru": ["Точнее определяется источник входа."]}}
      },
      "signature": {"keyid": "<64 hex>", "alg": "ed25519", "sig": "<base64>"}
    }
  ],
  "revoked": []
}
```

Зависимость `ssh_logins` от `users` здесь показана для примера. В нынешнем коде модули друг от друга не зависят.

### 6.7 Содержимое пакета

Все пакеты в формате ZIP: его читают и C++, и стандартная библиотека Python, а ссылки и специальные файлы в нём легко запретить. В корне лежит `package.json`:

```json
{
  "schema": 1,
  "release_id": "agent-core-1.5.0",
  "files": [
    {"path": "sg_agent/__init__.py", "size": 94, "sha256": "<64 hex>"}
  ]
}
```

Список должен точно совпасть с содержимым архива. По нему же позже находят изменённые вручную файлы.

Правила архива, одинаковые у всех:

1. Путь относительный, через `/`. Запрещены `..`, `\`, `:`, нулевой байт, начальный `/`.
2. Для Windows запрещены имена устройств (`CON`, `NUL`, …), точка и пробел в конце, совпадения без учёта регистра.
3. Только обычные файлы. Ссылки, устройства и шифрование запрещены.
4. Число файлов и объём не больше заявленных. Объём считается **во время** распаковки.
5. После распаковки каждый файл сверяется с `package.json`.
6. Права файлов назначает установщик, из архива они не берутся.

---

## 7. Подписание и проверка

### 7.1 Почему TUF

| Угроза | Только подпись файла | TUF |
|---|---|---|
| Подмена пакета | да | да |
| Старый, но верно подписанный манифест | нет | да: версии и сроки |
| Заморозка: клиенту не показывают обновления | нет | да: срок `timestamp` |
| Смесь метаданных разных выпусков | нет | да: `snapshot` |
| Замена украденного ключа без выпуска программ | нет | да: `root` |

Controller и Central используют `python-tuf`. На 19.12.2026 последняя версия 7.0.1, ей нужен Python 3.11+. Central ставится на Ubuntu 24.04 и новее, там Python 3.12+.

Desktop Updater (C++) и Agent (Python 3.10+ без сторонних пакетов) получают собственный **ограниченный** клиент: только Ed25519, только `consistent_snapshot`, один уровень делегирования. Оба обязаны проходить `tuf-conformance` в пределах этого профиля и общий набор испорченных метаданных.

### 7.2 Ключи

| Ключ | Порог | Где хранится | Что подписывает | При краже |
|---|---|---|---|---|
| `root` ×3 | 2 из 3 | Три отдельных носителя, офлайн | `root`, `targets` (делегирование, `trust/*`) | Одного ключа мало |
| `stable` | 1 | Компьютер подписи, офлайн | Релизы Stable и роли `*-stable` | Замена через `root` |
| `beta-release` | 1 | Компьютер сборки | Релизы Beta | Затронута только Beta |
| `online` | 1 | Хост Controller | `*-beta`, `snapshot`, `timestamp` | Подменить код нельзя: нет подписи релиза |

На сервере обновлений закрытых ключей нет. Ключи создаются заново: ключи модулей старой линейки не переносятся.

Начальный вариант хранения `stable`: файл PKCS#8 с паролем на носителе, который подключается только к компьютеру без сети. Аппаратный ключ желателен, но поддержку Ed25519 у конкретной модели нужно проверить до покупки **[Д5]**.

### 7.3 Роли и пути

```
root ─┬─ timestamp            срок 3 дня, обновляется каждые 6 часов
      ├─ snapshot             14 дней
      └─ targets              365 дней
          │ trust/release-keys.json, trust/endpoints.json
          ├─ desktop-stable   180 дней   desktop/stable.json, packages/desktop/stable/*/*
          ├─ desktop-beta      30 дней   desktop/beta.json,   packages/desktop/beta/*/*
          ├─ central-stable, central-beta
          └─ agent-stable,   agent-beta
```

Срок `root`: 365 дней. Все делегирования `terminating`. Шесть ролей независимы: выпуск Desktop не требует трогать Agent.

Роль Stable нужно переподписывать раз в 180 дней даже без выпусков. Controller предупреждает за 30 дней.

`trust/release-keys.json`:

```json
{
  "schema": 1,
  "keys": {"<keyid>": {"alg": "ed25519", "public": "<base64, 32 байта>"}},
  "channels": {"stable": ["<keyid>"], "beta": ["<keyid>"]}
}
```

`trust/endpoints.json`:

```json
{"schema": 1, "serial": 1, "api_base_urls": ["https://updates.serverguard.site/"]}
```

### 7.4 Подпись релиза

Подписываются байты:

```
"ServerGuard-Release-v1\n" + canonical_json(release)
```

`canonical_json`: ключи отсортированы, пробелов нет, целые числа, в строках экранируются только `"` и `\`. Это же правило использует TUF. Начальная строка не даёт выдать подпись метаданных за подпись релиза.

Agent проверяет Ed25519 командой `openssl`, которая есть в системе:

```
openssl pkeyutl -verify -pubin -inkey key.pem -rawin -in data -sigfile sig
```

Команда вызывается списком аргументов, без shell. Я проверил её на OpenSSL 3.5.7: верная подпись принята, изменённые данные отклонены. Нужен OpenSSL 3.0+. На серверах с Python 3.10+ из поддерживаемых дистрибутивов он обычно есть, но установщик обязан проверить.

### 7.5 Порядок проверки у любого клиента

| № | Проверка | Ошибка |
|---|---|---|
| 1 | Цепочка `root` от встроенного, по одной версии | `root_invalid` |
| 2 | `timestamp`: подпись, срок, версия не меньше сохранённой | `metadata_expired`, `metadata_rollback` |
| 3 | `snapshot`, `targets`, роль канала: подпись, хеш, версия | `metadata_invalid` |
| 4 | Манифест: SHA-256, `schema`, `product`, `channel`, `manifest_version` | `manifest_invalid` |
| 5 | Подпись релиза ключом из `release-keys` для **этого** канала | `release_signature_invalid` |
| 6 | Релиз не отозван | `release_revoked` |
| 7 | Платформа, `requires`, `dependencies` | `incompatible` |
| 8 | Версия выше установленной и не ниже сохранённого минимума | `downgrade` |
| 9 | Пакет: предел размера, размер, SHA-256 | `package_invalid` |
| 10 | Архив: раздел 6.7 | `archive_unsafe` |

Состояние доверия сохраняется после шага 3, минимум версии после успешной установки.

**Время.** TUF требует верных часов. Если время раньше даты сборки Updater или отличается от времени Central больше чем на 10 минут, выдаётся `clock_wrong`, а не «подделка».

**Просроченные метаданные** останавливают только новые установки. Desktop, Central и Agent продолжают работать.

### 7.6 Замена ключа

1. `root` (два ключа из трёх) подписывает новую версию `targets` и `trust/release-keys.json` с новым ключом.
2. Релизы, подписанные украденным ключом, попадают в `revoked`. Действующий релиз подписывается заново как новая версия.
3. Клиенты узнают об этом при обычной проверке.

Потеряны два ключа `root`: доверие восстанавливается только ручной установкой программ с новым `root`. Поэтому носители хранятся в разных местах.

---

## 8. Публикация релиза

### 8.1 Версии и теги

Единый источник: файл [versions.toml](../versions.toml) в корне репозитория. Для каждого компонента в нём записаны версия, важность, требования, платформы и описание изменений:

```toml
[agent.core]
version = "1.5.0"
severity = "normal"
mandatory = false
requires = { updater = "1.0.0", central = "1.8.0", python = "3.10", openssl = "3.0" }
platforms = [{ os = "linux", os_versions = ["any"], arch = "any" }]
changelog = ["Обновление из Central."]
```

Сборка прерывается, если он расходится с `project(Server VERSION …)`, `sg_agent.VERSION`, последней записью `schema_versions` или `EXPECTED_SCHEMA_VERSION`.

Теги: `desktop-v1.3.0`, `central-v1.8.0`, `agent-v1.5.0`, `agent-module-security.ssh_logins-v1.1.0`.

### 8.2 Шаги

| № | Кто | Действие |
|---|---|---|
| 1 | Разработчик | Тесты, отправленный коммит, тег |
| 2 | Сборка | `build_release.py --product desktop`. Исходники берутся из коммита с тегом, рабочая папка не влияет |
| 3 | Сборка | Архив, `package.json`, `release.json` |
| 4 | Подпись | Beta: ключ `beta-release`. Stable: `sg-sign release` на компьютере подписи |
| 5 | Разработчик | Загрузка в источник. Сейчас это GitHub Release |
| 6 | Controller | Проверка, раздел 8.3 |
| 7 | Controller | Beta публикуется. Stable: `sg-controller draft` готовит черновик |
| 8 | Подпись | `sg-sign approve draft`: повторная проверка, сравнение со своей историей, показ изменений, подпись |
| 9 | Controller | `import-signed`, публикация, контрольная загрузка глазами клиента |

**Одобрение Stable и есть подпись на шаге 8.** Взломанный Controller не может одобрить релиз сам.

Stable выпускается только после Beta. Архивы побайтно не совпадут: номер версии записан внутри программы. Поэтому `sg-sign` сравнивает исходный код двух коммитов (`source_commit` последней Beta и Stable) и показывает все отличия, кроме номеров версий. Любое другое отличие требует отдельного согласия подписывающего.

### 8.3 Проверки Controller

1. Репозиторий и тег разрешены, тег соответствует `release_id`.
2. Есть `release.json`, подпись и все файлы из `artifacts`, лишних файлов нет.
3. Подпись сделана ключом нужного канала.
4. Размер и SHA-256.
5. Архив безопасен, `package.json` совпадает.
6. Версия выше опубликованной в этом канале, `release_id` раньше не использовался.
7. Зависимости разрешимы среди опубликованных релизов.
8. Central: `schema_from` включает схему предыдущей Stable. Класс `reversible` требует файл отката.
9. Desktop: в пакете нет `.cpp`, `.h`, `.ui`, `.pdb`, папок `.git`, `CMakeFiles`. Папка `installer` разрешена только до Этапа 6 (`bundled_installer`).

### 8.4 Отзыв

`sg-controller revoke <release_id> --reason …` добавляет запись в `revoked`. Для Stable нужна подпись `stable`. Файл остаётся на сервере, клиенты его больше не устанавливают. Установленная отозванная версия показывается в Updates с предупреждением, автоматически ничего не откатывается.

---

## 9. Обновление Desktop

### 9.1 Программы

| Программа | Технология | Почему |
|---|---|---|
| `ServerGuardUpdater.exe` | C++17, без Qt, статические OpenSSL и библиотеки | Не зависит от DLL, которые заменяет |
| `ServerGuardLauncher.exe` | То же, минимальный код | Меняется очень редко |
| `ServerGuardSetup.exe` | Та же программа, что Updater, режим установки | Один код проверки |

Общая библиотека `updates/desktop/core`: TUF, Ed25519 (OpenSSL), HTTP (WinHTTP), ZIP (`miniz`), JSON (`nlohmann/json`), журнал. Из `D:\Update\Update\main.cpp` можно взять приёмы WinHTTP. Остальной код оттуда не используется.

### 9.2 Два процесса

Проверка и загрузка идут без прав администратора. Для установки та же программа запускается через UAC:

- **Координатор** (обычные права): окно, загрузка, закрытие и запуск `Server.exe`.
- **Установщик** (`--apply`, повышенные права): копирует пакет в защищённую папку, **проверяет всё заново уже там**, распаковывает, переключает версию.

Повторная проверка не даёт подменить файл между загрузкой и установкой. Связь через именованный канал с доступом только для этого пользователя. Установщик принимает три команды: `commit`, `rollback`, `status`. Запускать `Server.exe` от администратора нельзя, поэтому это делает координатор.

Постоянной службы с правами SYSTEM в первой версии нет: она расширила бы поверхность атаки **[Д7]**.

### 9.3 Порядок обновления

```mermaid
sequenceDiagram
  participant D as Desktop
  participant K as Координатор
  participant I as Установщик (UAC)
  participant L as Launcher

  K->>K: метаданные, манифест, совместимость
  K-->>D: доступна 1.3.0
  D->>K: установить
  K->>K: загрузка с продолжением, SHA-256
  K->>I: запуск через UAC
  I->>I: полная проверка, распаковка в staging
  I->>I: перенос в versions\1.3.0
  K->>D: просьба закрыться
  D-->>K: закрыт, либо занят
  K->>I: переключить
  I->>I: атомарная замена current.json
  K->>L: запуск с проверочным кодом
  L->>D: versions\1.3.0\bin\Server.exe
  alt сигнал за 60 секунд
    D-->>K: готов
    K->>I: commit
  else нет сигнала
    K->>I: rollback
    K->>L: запуск 1.2.9
  end
```

Подробности:

1. **Закрытие.** Desktop отвечает «занят», пока у окна стоит свойство `busy` **[есть]**: идёт установка по SSH. Принудительное завершение разрешает только пользователь и только если Desktop не отвечает.
2. **Другие сеансы Windows.** Если программа открыта у другого пользователя, переключение откладывается.
3. **Атомарность.** Новая версия лежит рядом. Переключение: запись `current.json.new`, сброс на диск, `MoveFileExW` с заменой.
4. **Готовность.** `Server.exe --update-check <код>` сообщает о готовности через 10 секунд работы цикла событий, когда показано стартовое окно. Проверяются запуск и библиотеки, но не вход в Central.
5. **После commit** остаются текущая и прежняя версии, остальные удаляются.

### 9.4 Установка с нуля

`ServerGuardSetup.exe` скачивается с сайта. В нём `root`, адрес Update API и код проверки, но нет самой программы. Он устанавливает Updater, Launcher и Desktop, создаёт ярлыки и запись для удаления. Все библиотеки Qt, MinGW, OpenSSL и libssh входят в пакет Desktop **[есть]**.

Для компьютера без интернета: `ServerGuardSetup.exe --offline <папка>`. Папка содержит копию метаданных и пакетов, проверка та же.

Удаление не трогает `%APPDATA%\ServerGuard\Central`, если пользователь не попросил.

### 9.5 Обновление Updater и Launcher

- **Updater** ставится в `updater\<версия>`. Перед переключением новая программа выполняет `--selftest`: читает доверие и проверяет текущие метаданные. Launcher при сбое нового Updater возвращает прежний.
- **Launcher** заменяется Updater, когда не запущен. Он завершается сразу после старта `Server.exe`. Прежний файл сохраняется как `.old`.
- Если `requires.updater` выше установленного, сначала обновляется Updater.

### 9.6 Политика организации

После входа Desktop получает от Central `GET /api/v1/updates/desktop-policy`: канал, закреплённую версию, минимальную версию, версию Central. Политика сохраняется и действует до следующего входа.

- Закреплена версия 1.3.0: более новые показываются, но не ставятся.
- Версия ниже минимальной: настойчивое предупреждение. Вход не блокируется, чтобы не оставить компанию без доступа.
- Версия Central неизвестна, а релиз её требует: предлагается сначала войти.

Политика служит порядку, а не защите: администратор Windows может её обойти. Central остаётся защищён собственными проверками.

### 9.7 Исходники

Сейчас комплект Desktop содержит `installer/`: 541 КБ кода Central и код Agent. Целевое состояние: **в пакете Desktop этой папки нет**.

Первая установка Central и Agent по SSH меняется так: Desktop передаёт на сервер один файл `sg_bootstrap.py` (проверка, загрузка, распаковка) из своих ресурсов. Сервер сам скачивает и проверяет подписанный пакет. Если у сервера нет интернета, Desktop скачивает пакет во временную папку, проверяет, передаёт и удаляет.

Это Этап 6. До него `installer/` остаётся, иначе установка Central и Agent сломается.

---

## 10. Обновление Central

### 10.1 Службы

| Служба | Запуск | Права |
|---|---|---|
| `serverguard-update-fetch.timer` | Раз в час и по запросу | `serverguard-updates`, запись только в кеш |
| `serverguard-central-updater.timer` | Каждые 30 секунд | root, `PrivateNetwork=true` |
| `serverguard-central-updater-recover` | При загрузке системы | root, завершает прерванную установку |

«По запросу» работает так: API создаёт пустой файл `/run/serverguard-api/check-updates`, за которым следит systemd (`.path`). Сейчас API может писать только в `/var/log/serverguard`, поэтому в его службу добавляется `RuntimeDirectory=serverguard-api`. Команд и параметров в файле нет.

После проверки `update-fetch` записывает в кеш `catalog.json`. API читает его и заполняет `update_releases`, сам он подписи не разбирает.

Сам API обновить себя не может: он работает без root, с `NoNewPrivileges` и `ProtectSystem=strict` **[есть]**. Это ограничение сохраняется.

Updater подключается к PostgreSQL как `postgres` через локальный сокет, тем же способом, что `migrate.py`. `PrivateNetwork` сокету Unix не мешает. Проверку здоровья по `127.0.0.1:8001` выполняет отдельная вспомогательная служба без изоляции сети, потому что в изолированной сети свой `localhost`.

### 10.2 Подтверждение

1. Super Administrator создаёт план обновления Central.
2. Desktop показывает готовность, описание и класс миграции.
3. Запрашивается защищённая операция `update.central`: причина, пароль, ожидание 5 минут.
4. После ожидания `OperationWorker` выполняет операцию: план становится активным. **Сама установка здесь не происходит.**
5. `central-updater` видит активный план и начинает работу.

Аварийная остановка `protected_settings.execution_enabled = FALSE` **[есть]** действует и на обновления: её проверяет функция выдачи задания.

### 10.3 Готовность к обслуживанию

| Проверка | Порог |
|---|---|
| Место на диске | Пакет ×3 + размер базы ×1,5 + 1 ГБ |
| `/health` и службы PostgreSQL, nginx | Работают |
| Схема базы | Входит в `schema_from` |
| `migrate.py --check` из нового пакета | `CHECK PASSED` |
| Другие обновления | Нет активных планов Agent |
| Защищённые операции | Нет срока исполнения в ближайшие 15 минут |
| Замена сертификата | Не начата или завершена |
| Время | Расхождение не больше 10 минут |
| Изменённые вручную файлы | Показываются списком, требуют согласия |

`--check` блокирует таблицы на время проверки **[есть]**, поэтому он запускается один раз прямо перед остановкой, а не при каждом открытии страницы.

### 10.4 Шаги

Каждый шаг записывается в `journal.json` **до** начала и после завершения.

| № | Шаг | API работает | При ошибке |
|---|---|---|---|
| 1 | `CLAIMED`: взять план | да | План `FAILED` |
| 2 | `VERIFIED`: полная проверка из кеша | да | Удалить временное |
| 3 | `UNPACKED`: `releases/<v>` | да | То же |
| 4 | `VENV_READY`: окружение из `wheels` | да | То же |
| 5 | `CHECKED`: импорт API, `migrate.py --check` | да, с паузой | То же |
| 6 | `STOPPED`: остановить API | **нет** | Запустить прежний |
| 7 | `BACKED_UP`: `pg_dump`, копия `/etc/serverguard` | нет | Запустить прежний |
| 8 | `MIGRATED`: одна транзакция | нет | Транзакция отменена, запустить прежний |
| 9 | `SWITCHED`: ссылка `current` | нет | Раздел 10.5 |
| 10 | `STARTED`: служба, nginx при необходимости | да | Раздел 10.5 |
| 11 | `HEALTHY`: проверки | да | Раздел 10.5 |
| 12 | `DONE`: отчёт, удаление лишних версий | да | Только предупреждение |

Окружение Python ставится без сети:

```
pip install --no-index --find-links wheels --require-hashes -r requirements.lock
```

Сейчас `setup_https.py` загружает пакеты из PyPI с закреплёнными версиями, но без хешей. `requirements.lock` строится из его списка `PYTHON_PACKAGES`.

Проверки `HEALTHY`, до 90 секунд:

- `/health` отвечает `success`, локальный ответ содержит ожидаемые версии кода и схемы;
- HTTPS через nginx отвечает, отпечаток сертификата не изменился;
- `GET /infrastructure/catalog` без токена даёт 401, а не 500;
- `POST /agents/heartbeat` с неверным токеном даёт 401;
- в журнале службы нет перезапусков.

### 10.5 Автоматический откат

| Класс миграции | Действие |
|---|---|
| `none`, `compatible` | Остановить, вернуть `current`, запустить, проверить |
| `reversible` | Остановить, копия базы, SQL отката, вернуть `current`, запустить |
| `irreversible` | Автоматического отката нет, состояние `RECOVERY_REQUIRED` |

Если прежняя версия тоже не запускается, Updater прекращает попытки, оставляет `RECOVERY_REQUIRED` и пишет точные команды в журнал.

### 10.6 Необратимые миграции

Отличия от обычного порядка:

1. Нужен файл согласия, созданный root: `central_updater.py allow-irreversible <release_id>`. Подтверждения в Desktop мало.
2. Копия базы проверяется пробным восстановлением в отдельную временную базу.
3. Копия должна быть перенесена на другую машину, администратор подтверждает это в команде.
4. При ошибке после шага 8 API остаётся остановленным. Варианты: исправленная версия или восстановление.

Восстановление:

```bash
sudo /opt/serverguard-updater/current/central_updater.py restore --list
sudo /opt/serverguard-updater/current/central_updater.py restore --backup <файл>
```

Команда сохраняет текущую базу, восстанавливает копию, возвращает код и проверяет работу. Данные, записанные после копии, теряются. Программа показывает время копии и требует ввести имя базы.

Миграция 1.7.0 по этой классификации `reversible` с потерей: при откате удаляются зарегистрированные ключи безопасности.

### 10.7 Обновление самого central-updater

Компонент `central/updater` устанавливается в `/opt/serverguard-updater/versions/<v>`. Новая версия проходит `--selftest`, затем меняется `current`. Короткий сценарий запуска возвращает `previous` после трёх неудачных стартов подряд. Обновление Updater и API в одном плане не совмещается.

---

## 11. Обновление Agent и модулей

### 11.1 Что есть сейчас

- Модули находит `discover()` обходом папки `sg_agent/modules` **[есть]**.
- У модулей нет версий: одна `VERSION = "1.4.0"` на весь агент.
- Central получает список модулей, их состояние и ошибки **[есть]**.
- Обновление: установка заново по SSH, `cp -R` поверх старых файлов.

Независимые версии модулей с этой архитектурой совместимы, нужны два добавления в ядро: `MODULE_API = 1` и `VERSION` в каждом модуле.

### 11.2 Набор

Отдельное обновление модуля не меняет файлы на месте. Updater собирает новый **набор** (ядро и все модули) и переключает ссылку.

`installed.json`:

```json
{
  "schema": 1,
  "core": {"release_id": "agent-core-1.5.0", "version": "1.5.0", "module_api": 1},
  "modules": {
    "connections": {"version": "1.0.0", "source": "core"},
    "security.ssh_keys": {"version": "1.0.0", "source": "core"},
    "security.ssh_logins": {"version": "1.1.0", "source": "agent-module.security.ssh_logins-1.1.0"},
    "security.users": {"version": "1.0.0", "source": "core"},
    "telemetry": {"version": "1.0.0", "source": "core"}
  }
}
```

`set_id`: первые 16 знаков SHA-256 от канонической записи этого файла. Отсюда следует:

- откат модуля и откат всего агента выполняются одинаково;
- удалённый модуль не остаётся на диске;
- Central сравнивает `set_id` и видит, какие серверы отличаются.

Правила сборки набора:

1. Обновление ядра берёт модули из пакета ядра. Отдельно обновлённый модуль сохраняется, если он новее и совместим.
2. Пакет модуля может содержать только `sg_agent/modules/<путь модуля>.py` или одноимённую папку. Файл группы `__init__.py` принадлежит ядру.
3. Проверяются `module_api` и все зависимости готового набора, а не только нового модуля.
4. Перед переключением набор загружается отдельным процессом: `discover()` обязан найти все модули без ошибок.

Переключатели в `modules.json` и состояние модулей **[есть]** не меняются. Если новая версия меняет формат состояния необратимо, стоит `state_reversible: false`: перед установкой файл состояния копируется и при откате возвращается.

### 11.3 Порядок

```mermaid
sequenceDiagram
  participant C as Central
  participant A as Agent
  participant U as agent-updater

  A->>C: heartbeat (версии, set_id)
  C-->>A: update: job_id, release_ids
  A->>C: состояние DOWNLOADING
  C-->>A: continue: true
  A->>C: метаданные и пакеты через Central
  A->>A: предварительная проверка
  A->>U: файл задания
  U->>U: полная проверка, сборка набора
  U->>U: переключение и перезапуск Agent
  alt health.json за 120 секунд
    U->>U: сохранить минимум версии
    A->>C: SUCCEEDED
  else нет
    U->>U: вернуть previous, перезапустить
    A->>C: ROLLED_BACK и причина
  end
```

Задание в ответе heartbeat:

```json
{
  "success": true,
  "update": {
    "job_id": "5f0c4a0e-3f0b-4c53-9a55-0d1c7b8e2a11",
    "kind": "install",
    "channel": "stable",
    "release_ids": ["agent-core-1.5.0"],
    "deadline": 1802000000
  }
}
```

`kind`: `install` или `rollback`. Откат возможен только на сохранённый `previous`. Других полей агент не читает. Адресов, хешей, команд и параметров в задании нет: всё это агент берёт из подписанных метаданных.

Разделение обязанностей: Agent скачивает и отчитывается, `agent-updater` устанавливает. Agent кладёт `jobs/pending.json`, systemd запускает службу через `.path`. Updater сразу переименовывает файл, чтобы задание не запустилось дважды.

### 11.4 Загрузка через Central

Агент берёт метаданные и пакеты у своего Central: `GET /api/v1/agents/updates/…`.

- У агента уже есть проверенный канал до Central, новых разрешений в сети не нужно.
- Серверы без интернета обновляются так же.
- Пакет ядра занимает десятки килобайт, нагрузки почти нет.

Central остаётся недоверенным раздатчиком: подписи агент проверяет сам. Прямая загрузка с Update API включается полем `update_base_url` в `config.json`.

### 11.5 Здоровье

Новая версия пишет `/run/serverguard-agent/health.json` после **первого успешного heartbeat**:

```json
{"set_id": "3f9a1c0b77de4512", "version": "1.5.0", "pid": 4120, "heartbeat_at": 1801000000, "missing_modules": []}
```

Успех: верный `set_id`, свежий heartbeat, нет пропавших модулей, служба не перезапускалась. Задание не начинается, если прежний агент сам не имел связи последние 2 минуты. Иначе сбой сети выглядел бы как плохое обновление.

Если Central пропал во время проверки, агент вернётся к прежней версии. Это безопасно, задание можно повторить.

### 11.6 Поэтапное развёртывание

Волны по умолчанию: 1 сервер → 10 % → 50 % → 100 %, пауза между волнами 10 минут.

Порядок в Central каждые 5 секунд (`sg_update_tick`):

```
для каждого активного плана:
  просроченные задания → FAILED (timeout), очередь старше срока плана → EXPIRED
  если ошибок в волне > предела → PAUSED, уведомление
  если все доступные серверы волны завершены и пауза прошла → следующая волна
  если заданий не осталось → COMPLETED
```

- **Предел ошибок:** в первой волне 0, дальше 5 %, но не меньше 1.
- **Серверы не на связи** не останавливают волну. Их задания ждут до срока плана, по умолчанию 7 дней.
- **Контроллеры карты соединений.** Задание не выдаётся серверу, пока обновляется его родитель или подчинённый (`metadata.connection.parent` **[есть]**). Так контроллер и его резерв не уходят одновременно.
- **Одновременно** не больше 20 заданий, чтобы не упереться в ограничение nginx.
- **Порядок в первой волне:** сначала серверы с `criticality` ниже, выбор можно изменить вручную.

### 11.7 Состояния задания

```
PLANNED → QUEUED (план активен, очередь волны дошла)

QUEUED → OFFERED → DOWNLOADING → VERIFYING → INSTALLING → CHECKING → SUCCEEDED
   │        │           └──────────┴─────────────┴──→ FAILED      └→ ROLLED_BACK
   └────────┴──→ CANCELLED          QUEUED → EXPIRED, SKIPPED (уже установлено)
```

Отменить можно `PLANNED`, `QUEUED` и `OFFERED`. Если агент успел начать, он получает `continue: false` на первом отчёте и ничего не делает.

### 11.8 Переход с 1.4.0

Agent 1.4.0 обновлять себя не умеет. Нужна **одна** установка по SSH кнопкой «Загрузить и запустить новый агент». Она создаёт новую структуру, сохраняет `config.json`, `modules.json` и состояние, удаляет старую папку `/usr/local/lib/sg_agent`. До этого Central показывает такой сервер как «нужна установка по SSH» и заданий ему не создаёт.

---

## 12. Раздел Updates в Desktop

### 12.1 Место в программе

Кнопка `updatesButton` и страница `updatesPage` в `mainwindow.ui`, строка в `connectNavigation()`. Вид строится по образцу `OperationsView`: собственный `ApiClient`, таймер работает только на видимой странице, решения о доступе принимает Central.

```
super_admin/updates/
  updatesview.{h,cpp}        страница с вкладками
  updateplandialog.{h,cpp}   создание плана
  updatetexts.h              состояния и ошибки по-русски
common/updates/
  desktopupdater.{h,cpp}     связь с ServerGuardUpdater.exe
  updatebanner.{h,cpp}       полоса «доступна новая версия», также для Viewer
```

### 12.2 Экран

```
┌ Updates ───────────────────────────────────────────────────────────────┐
│ [Обзор] [Серверы] [Развёртывания] [История] [Настройки]                │
├────────────────────────────────────────────────────────────────────────┤
│ Этот компьютер   Desktop 1.3.0 → 1.3.1   Stable       [Обновить]       │
│ Central          1.8.0 → 1.9.0   ⚠ безопасность       [Подготовить…]   │
│                  Схема базы: совместимая · перерыв около 2 минут       │
│ Agent            1.5.0: 38 серверов · 1.4.0: 4 · неизвестно: 1         │
│                  Доступна 1.5.1                       [Развернуть…]    │
├────────────────────────────────────────────────────────────────────────┤
│ Что нового в Central 1.9.0                                             │
│ …текст из info.changelog, только как обычный текст…                    │
│ Последняя проверка: 12:40 · подписи верны · метаданные до 22.02        │
└────────────────────────────────────────────────────────────────────────┘
```

| Вкладка | Содержимое |
|---|---|
| Обзор | Текущие и новые версии, описание, совместимость |
| Серверы | Сервер, сеть, группа, версия агента и модулей, последнее обновление, причина несовместимости |
| Развёртывания | План, волна, прогресс, ошибки. Кнопки «Пауза», «Продолжить», «Отменить ожидающие» |
| История | Планы и события с фильтрами, выгрузка CSV |
| Настройки | Каналы Central и Agent, политика Desktop |

Создание плана Agent: выбор релиза → серверы, группа, сеть или дата-центр → волны → итог с несовместимыми серверами → подтверждение. Для группы открывается существующий `ProtectedOperationDialog`.

### 12.3 Состояния

| Ситуация | Что видно |
|---|---|
| Central перезапускается после обновления | «Central обновляется», повтор запроса, вход сохраняется |
| Central старше 1.8.0 | Работает только строка «Этот компьютер» |
| Метаданные просрочены | Предупреждение, кнопки установки отключены |
| Нет прав | Кнопок действий нет, только просмотр |
| Нет Updater | «Установите программу через ServerGuardSetup» |

Desktop запускает `ServerGuardUpdater.exe --check --json` и разбирает ответ. Криптографии в `Server.exe` нет.

Кнопка `downloadsApiButton` запускает старое развёртывание из папки `installer/app`, которой в проекте нет, поэтому она всегда заканчивается ошибкой. На Этапе 7 её стоит убрать.

---

## 13. Права доступа

| Действие | Super Administrator | Infrastructure / OT Admin | Operator, Support, Security, Auditor | Viewer |
|---|---|---|---|---|
| Обновить Desktop на своём компьютере | да | да | да | да |
| Видеть доступные релизы | да | да | да | нет |
| Видеть версии и состояние серверов | все | своя область | своя область | нет |
| Видеть планы и историю | все | задания своей области | задания своей области | нет |
| Обновить один Agent | да | нет | нет | нет |
| Обновить группу, сеть, несколько Agent | да | нет | нет | нет |
| Обновить Central | да | нет | нет | нет |
| Пауза, отмена, каналы, политика | да | нет | нет | нет |

Обновление своего Desktop не требует прав ServerGuard, но требует прав администратора Windows.

Существующие права `operate` и `manage` развёртывания **не дают**. Отдельное право для обычного администратора в первой версии не вводится: защищённые операции сейчас доступны только Super Administrator, и так решено в 1.7.0.

Политики:

| Действие | Уровень | Пароль | Ожидание | Где проверяется |
|---|---|---|---|---|
| `update.configure` | MEDIUM | да | нет | `operation_policy.ROUTES` |
| `update.control` (пауза, отмена) | MEDIUM | да | нет | То же |
| `update.agent` (один сервер) | MEDIUM | да | нет | Функция базы |
| `update.agents` | HIGH | да | 5 минут | Защищённая операция |
| `update.central` | HIGH | да | 5 минут | Защищённая операция |

- Больше 10 одиночных обновлений за сутки одним человеком требуют `update.agents`. Тот же приём уже защищает от дробления удалений.
- **Пауза без пароля невозможна**, но при аварии root может остановить всё через `execution_enabled`.
- CRITICAL не используется: второй человек и 24 часа задержали бы исправления безопасности, а при одном Super Administrator обновления стали бы невозможны.
- Когда включится `keys_required`, HIGH потребует ключ без изменения кода.

Проверка идёт дважды, как в 1.7.0: в коде Central и в функциях PostgreSQL.

---

## 14. Резервные копии и откат

| Что | Когда | Где | Сколько хранится |
|---|---|---|---|
| Desktop: прежняя версия | Всегда | `versions\` | 1 версия |
| Central: код и окружение | Всегда | `/opt/serverguard/releases` | 2 версии |
| Central: база | Перед каждой миграцией | `/var/backups/serverguard` | 5 последних и все моложе 30 дней |
| Central: `/etc/serverguard` | Перед обновлением | Там же, права 0600 | Вместе с базой |
| Agent: прежний набор | Всегда | `sets/` | 1 набор |
| Agent: состояние модулей | При `state_reversible: false` | `jobs/<id>/state` | До следующего обновления |

Копия `/etc/serverguard` содержит секреты и закрытый ключ TLS, поэтому читать её может только root.

Локальная копия не спасает от потери диска. Перенос копий на другую машину остаётся задачей администратора.

| Откат | Кто запускает | Ограничения |
|---|---|---|
| Автоматический | Updater при неудачной проверке | Только на `previous` |
| Desktop вручную | Пользователь, «Вернуть прежнюю версию» | Не на отозванную и не ниже `desktop_minimum_version` |
| Agent вручную | Super Administrator, план `rollback` | Тот же порядок подтверждения |
| Central вручную | root на сервере, `central_updater.py rollback` | Зависит от класса миграции |

Откат не нарушает защиту от downgrade: он возможен только на версию, которая уже была проверена и установлена на этой машине и не отозвана.

---

## 15. Модель безопасности

### 15.1 Что остаётся при взломе

| Взломано | Что может злоумышленник | Чего не может |
|---|---|---|
| GitHub | Загрузить или удалить релиз | Подписать его |
| Сервер обновлений | Не отдавать файлы, отдавать старые до 3 дней | Установить чужой или старый код |
| Хост Controller | То же и остановить Beta | Создать релиз |
| Компьютер сборки | Выпустить вредоносную Beta. Подсунуть код в Stable, если подписывающий не заметит | Сам подписать Stable |
| Ключ `stable` | Подготовить Stable | Опубликовать без `online`, менять `root` |
| Ключи `stable` и `online` | Выпустить вредоносную Stable | Помешать отзыву через `root` |
| API Central | Запустить обновление на **подлинную** новую версию, задержать его | Установить агентам чужой код |
| root на Central | Всё на этом Central | Подделать пакет для агентов |
| Один Agent | Прислать ложный отчёт о себе | Повлиять на другие серверы |

### 15.2 Угрозы и меры

| № | Угроза | Мера |
|---|---|---|
| T1 | Подмена пакета или манифеста | Подписи ролей и релиза, SHA-256 |
| T2 | Старый манифест | Версии и сроки TUF |
| T3 | Установка старой уязвимой версии | Минимум версии на машине, `revoked` |
| T4 | Пакет Agent выдан за Desktop, Beta за Stable | `product`, `component`, `channel` внутри подписи, отдельные ключи |
| T5 | Выход из папки, ссылки, ZIP-бомба | Раздел 6.7 |
| T6 | Подмена между проверкой и установкой | Повторная проверка в папке, недоступной пользователю |
| T7 | Подмена Update API или DNS | Доверие не зависит от адреса |
| T8 | Команда в манифесте или задании | Таких полей нет, неизвестные отвергаются |
| T9 | Старый Desktop ставит старый Agent поверх нового | Сравнение версий в `installagent.cpp` и `install.sh` |
| T10 | Кража сеанса Super Administrator | Пароль, ожидание, уведомления, возможность отмены |
| T11 | Изменение описания между подтверждением и установкой | Хеш снимка включает релиз и список серверов |
| T12 | Вредоносный текст в описании | Только `PlainText`, без HTML и ссылок |
| T13 | Подмена зависимостей Python | Пакеты внутри релиза, `--require-hashes` |
| T14 | Подмена DLL рядом с Updater | Статическая сборка, `SetDefaultDllDirectories`, запуск из защищённой папки |
| T15 | Переполнение диска или памяти ответом | Предел размера до загрузки |
| T16 | Отключение обновлений молча | Предупреждение о просроченных метаданных и отставших версиях |

### 15.3 Права служб

| Служба | Ограничения systemd |
|---|---|
| `update-fetch` | `NoNewPrivileges`, `ProtectSystem=strict`, `ReadWritePaths` только кеш, без доступа к `/etc/serverguard` |
| `central-updater` | `PrivateNetwork`, `ProtectHome`, `PrivateTmp`, запись в `/opt/serverguard`, `/var/lib`, `/var/backups`, `/etc/systemd/system` |
| `agent-updater` | `PrivateNetwork`, `ProtectHome`, запись в папки агента |

### 15.4 Что система не решает

- root на управляемом сервере может изменить агент.
- Ошибка разработчика в подписанном релизе пройдёт все проверки. От неё защищают Beta, волны и откат.
- `Server.exe` не имеет подписи Windows. Подписи ServerGuard проверяют целостность, но предупреждение SmartScreen уберёт только сертификат Authenticode **[Д8]**.

---

## 16. Отказы и восстановление

| № | Сбой | Что происходит | Что делать |
|---|---|---|---|
| 1 | GitHub недоступен | Новых релизов нет, клиенты работают | Ждать, либо `LocalDirectoryProvider` |
| 2 | Controller остановлен до 3 дней | Незаметно | Запустить |
| 3 | Controller остановлен дольше | `metadata_expired`, установки остановлены | Запустить, `timestamp` обновится сам |
| 4 | Сервер обновлений недоступен | Central и агенты ставят то, что уже в кеше, пока метаданные не просрочены | Восстановить, данные есть у Controller |
| 5 | Обрыв загрузки | Продолжение с места обрыва, затем полная проверка SHA-256 | — |
| 6 | Обрыв публикации | Клиенты видят прежнюю версию: `timestamp` не заменён | Повторить `publish` |
| 7 | Питание пропало при установке Desktop | До переключения: прежняя версия. После: Launcher видит незавершённый журнал и завершает проверку | — |
| 8 | Новый Desktop падает | Откат через 60 секунд | Отзыв релиза |
| 9 | Пользователь отказал в UAC | Пакет остаётся в кеше, версия прежняя | Повторить |
| 10 | Питание пропало на Central до шага 6 | Прежняя версия работает, временное удалено | Повторить |
| 11 | То же на шагах 6–8 | `recover` запускает прежнюю версию. Миграция либо целиком есть, либо её нет: проверяется `schema_versions` | — |
| 12 | То же на шагах 9–11 | `recover` повторяет запуск и проверку, при ошибке откат | — |
| 13 | Миграция не прошла | Транзакция отменена, прежний код запущен | Отчёт разработчику |
| 14 | Мало места | Отказ на проверке готовности | Освободить место |
| 15 | Обновлённый Agent не выходит на связь | Откат через 120 секунд | Развёртывание встало на паузу |
| 16 | Central недоступен во время проверки Agent | Откат, отчёт сохраняется и отправляется позже | Повторить план |
| 17 | Сервер перезагрузился во время обновления Agent | `agent-updater` при загрузке завершает или откатывает | — |
| 18 | Agent не может запуститься и после отката | Сервер показан как потерянный **[есть]** | Установка по SSH |
| 19 | Неверные часы | `clock_wrong` с обоими значениями времени | Исправить время |
| 20 | Украден ключ `stable` | — | Раздел 7.6, отзыв, уведомление |
| 21 | Опубликован плохой релиз | Развёртывания встают на паузу по ошибкам | Отзыв, новая версия с большим номером |

---

## 17. База данных

Миграция **1.8.0** проектируется как `compatible`: таблицы добавляются, существующие столбцы не меняются, поэтому код Central 1.7.0 должен работать с новой схемой. Это проверяется на Этапе 7 прежним набором тестов.

База **не является** источником доверия. Каталог релизов в ней нужен для показа, перед установкой всё проверяется по подписям.

### 17.1 Таблицы

```sql
CREATE TABLE update_settings (
    only_row BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (only_row),
    central_channel VARCHAR(16) NOT NULL DEFAULT 'stable' CHECK (central_channel IN ('stable', 'beta')),
    agent_channel VARCHAR(16) NOT NULL DEFAULT 'stable' CHECK (agent_channel IN ('stable', 'beta')),
    desktop_channel VARCHAR(16) NOT NULL DEFAULT 'stable' CHECK (desktop_channel IN ('stable', 'beta')),
    desktop_pinned_version VARCHAR(64),
    desktop_minimum_version VARCHAR(64),
    updated_by BIGINT REFERENCES users(id) ON DELETE RESTRICT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
INSERT INTO update_settings DEFAULT VALUES;

-- Copy of verified manifests for display. Nothing is installed on its word.
CREATE TABLE update_releases (
    id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    release_id VARCHAR(160) NOT NULL UNIQUE,
    product VARCHAR(16) NOT NULL CHECK (product IN ('desktop', 'central', 'agent')),
    component VARCHAR(128) NOT NULL,
    version VARCHAR(64) NOT NULL,
    channel VARCHAR(16) NOT NULL CHECK (channel IN ('stable', 'beta')),
    release JSONB NOT NULL,
    release_sha256 CHAR(64) NOT NULL,
    published_at TIMESTAMPTZ NOT NULL,
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ,
    revoke_reason TEXT
);
CREATE INDEX idx_update_releases_product ON update_releases(product, channel, component);

CREATE TABLE update_plans (
    id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    public_id UUID NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    organization_id BIGINT NOT NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    product VARCHAR(16) NOT NULL CHECK (product IN ('central', 'agent')),
    kind VARCHAR(16) NOT NULL DEFAULT 'install' CHECK (kind IN ('install', 'rollback')),
    name VARCHAR(255) NOT NULL,
    channel VARCHAR(16) NOT NULL CHECK (channel IN ('stable', 'beta')),
    target JSONB NOT NULL,
    waves JSONB NOT NULL,
    soak_seconds INTEGER NOT NULL DEFAULT 600 CHECK (soak_seconds BETWEEN 0 AND 604800),
    failure_percent INTEGER NOT NULL DEFAULT 5 CHECK (failure_percent BETWEEN 0 AND 50),
    current_wave INTEGER NOT NULL DEFAULT 0,
    wave_finished_at TIMESTAMPTZ,
    status VARCHAR(16) NOT NULL DEFAULT 'DRAFT',
    status_reason TEXT,
    created_by BIGINT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    started_at TIMESTAMPTZ,
    deadline TIMESTAMPTZ NOT NULL,
    finished_at TIMESTAMPTZ,
    operation_id BIGINT REFERENCES protected_operations(id) ON DELETE RESTRICT,
    CONSTRAINT update_plans_status CHECK (status IN
        ('DRAFT', 'ACTIVE', 'PAUSED', 'COMPLETED', 'CANCELLED', 'FAILED', 'RECOVERY_REQUIRED'))
);
-- One Central update at a time.
CREATE UNIQUE INDEX idx_update_plans_central ON update_plans(product)
    WHERE product = 'central' AND status IN ('ACTIVE', 'PAUSED', 'RECOVERY_REQUIRED');

CREATE TABLE update_plan_releases (
    plan_id BIGINT NOT NULL REFERENCES update_plans(id) ON DELETE RESTRICT,
    release_id BIGINT NOT NULL REFERENCES update_releases(id) ON DELETE RESTRICT,
    PRIMARY KEY (plan_id, release_id)
);

CREATE TABLE update_jobs (
    id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    public_id UUID NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    plan_id BIGINT NOT NULL REFERENCES update_plans(id) ON DELETE RESTRICT,
    server_id BIGINT REFERENCES servers(id) ON DELETE RESTRICT,  -- NULL: Central itself
    wave INTEGER NOT NULL DEFAULT 0,
    status VARCHAR(16) NOT NULL DEFAULT 'PLANNED',
    from_versions JSONB NOT NULL DEFAULT '{}'::jsonb,
    to_versions JSONB NOT NULL DEFAULT '{}'::jsonb,
    progress SMALLINT NOT NULL DEFAULT 0 CHECK (progress BETWEEN 0 AND 100),
    error_code VARCHAR(64),
    error_text VARCHAR(1000),
    offered_at TIMESTAMPTZ,
    started_at TIMESTAMPTZ,
    finished_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT update_jobs_status CHECK (status IN
        ('PLANNED', 'QUEUED', 'OFFERED', 'DOWNLOADING', 'VERIFYING', 'INSTALLING', 'CHECKING',
         'SUCCEEDED', 'FAILED', 'ROLLED_BACK', 'CANCELLED', 'SKIPPED', 'EXPIRED'))
);
CREATE UNIQUE INDEX idx_update_jobs_server ON update_jobs(server_id)
    WHERE status IN ('QUEUED', 'OFFERED', 'DOWNLOADING', 'VERIFYING', 'INSTALLING', 'CHECKING');
CREATE INDEX idx_update_jobs_plan ON update_jobs(plan_id, wave, status);

CREATE TABLE update_job_events (
    id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    job_id BIGINT NOT NULL REFERENCES update_jobs(id) ON DELETE RESTRICT,
    status VARCHAR(16) NOT NULL,
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_update_job_events_job ON update_job_events(job_id, id);
CREATE TRIGGER update_job_events_final BEFORE UPDATE OR DELETE ON update_job_events
    FOR EACH ROW EXECUTE FUNCTION sg_audit_is_final();
CREATE TRIGGER update_job_events_no_truncate BEFORE TRUNCATE ON update_job_events
    FOR EACH STATEMENT EXECUTE FUNCTION sg_audit_is_final();

INSERT INTO operation_policies
    (action, level, description, needs_password, needs_key, needs_second, wait_seconds, approval_seconds, implemented)
VALUES
    ('update.configure', 'MEDIUM', 'Change update channels and the desktop policy', TRUE, FALSE, FALSE, 0, 0, TRUE),
    ('update.control', 'MEDIUM', 'Pause, continue or cancel a rollout', TRUE, FALSE, FALSE, 0, 0, TRUE),
    ('update.agent', 'MEDIUM', 'Update the agent of one server', TRUE, FALSE, FALSE, 0, 0, TRUE),
    ('update.agents', 'HIGH', 'Update the agents of several servers', TRUE, TRUE, FALSE, 300, 3600, TRUE),
    ('update.central', 'HIGH', 'Update ServerGuard Central', TRUE, TRUE, FALSE, 300, 3600, TRUE);
```

Версии модулей и `set_id` хранятся в `server_agents.metadata.state` **[есть]**, отдельная таблица не нужна.

### 17.2 Связь с защищёнными операциями

Операция 1.7.0 привязана к объекту (`object_type`, `object_id`) и не принимает параметров. Поэтому план сначала создаётся как `DRAFT`, а объектом операции становится сам план: `object_type = 'update_plan'`.

Нужно заменить четыре функции через `CREATE OR REPLACE`, владелец и права при этом сохраняются:

| Функция | Добавление |
|---|---|
| `sg_operation_scope` | Строка вида `update_plan`, в `facts`: `release_id`, `release_sha256`, вид, волны. Для каждого задания строка вида `server` |
| `sg_operation_preview` | Действия `update.agents` и `update.central`. Преграды: отозванный релиз, другой активный план |
| `sg_operation_execute` | Ветка `update.*` → `sg_update_plan_activate(op)` |
| `sg_operation_create` | Текст отказа `blocked` сейчас говорит только о VPN, нужен общий |

Изменение релиза или списка серверов меняет хеш снимка, и подтверждённая операция завершится `object_changed`. В `facts` не должно быть состояния сервера или времени: они меняются сами и сорвали бы операцию.

Счётчик `object_count` в `sg_operation_preview` уже считает строки вида `server`, поэтому для Agent он равен числу серверов, а `has_children` заставляет явно подтвердить весь список. Для плана Central таких строк нет, и счётчик нужно задать равным 1.

**Занятый сервер.** Индекс `idx_update_jobs_server` не допускает двух открытых заданий на сервер. `sg_operation_execute` любую ошибку, кроме отказа `SG001`, считает временной и повторяет до конца срока. Поэтому `sg_update_plan_activate` и `sg_update_tick` обязаны сами найти занятые серверы: их задания остаются `PLANNED` до освобождения, а нарушения индекса не возникает.

В Python: `ObjectType` в `protected_operations_api.py` и `central_allows` в `protected_operations.py` получают `update_plan`.

### 17.3 Новые функции

Все `SECURITY DEFINER` с закреплённым `search_path`, отказы через `sg_refuse`, журнал через `sg_audit` с действиями `update.*`.

| Функция | Вызывает | Что делает |
|---|---|---|
| `sg_update_configure(session, settings)` | API | Проверяет Super Administrator и свежий пароль, меняет `update_settings` |
| `sg_update_plan_create(session, plan)` | API | Создаёт `DRAFT`, задания `PLANNED`, раскладывает по волнам |
| `sg_update_plan_start_single(session, plan)` | API | Ровно один сервер, гасит пароль, считает лимит 10 за сутки |
| `sg_update_plan_activate(op)` | `sg_operation_execute` | `DRAFT` → `ACTIVE`, первая волна → `QUEUED` |
| `sg_update_plan_control(session, plan, action, reason)` | API | `pause`, `resume`, `cancel` |
| `sg_update_tick()` | Фоновый поток API | Сроки, волны, предел ошибок |
| `sg_update_offer(agent)` | heartbeat | Выдаёт не больше одного задания, учитывает дерево контроллеров и `execution_enabled` |
| `sg_update_report(agent, job, report)` | API | Проверяет принадлежность и переход, возвращает `continue` |
| `sg_update_claim_central()` | Только `postgres` | Выдаёт план Central |
| `sg_update_report_central(plan, report)` | Только `postgres` | Принимает состояние от `central-updater` |

### 17.4 Права

```sql
-- Owners first: the loop of migration 1.7.0 covered only the tables of that time.
ALTER TABLE update_job_events OWNER TO serverguard_audit;
-- update_settings, update_releases, update_plans, update_plan_releases, update_jobs: serverguard_owner
REVOKE ALL ON update_settings, update_releases, update_plans, update_plan_releases, update_jobs,
    update_job_events FROM PUBLIC, serverguard_app;
GRANT SELECT ON update_settings, update_releases, update_plans, update_plan_releases, update_jobs,
    update_job_events TO serverguard_app;
GRANT INSERT, UPDATE (revoked_at, revoke_reason) ON update_releases TO serverguard_app;
```

Записывает `update_job_events` отдельная функция с владельцем `serverguard_audit`, как `sg_audit_operation`. API может добавить релиз в каталог, но не может создать или запустить план в обход функций.

### 17.5 Сопутствующие изменения

- `schema.sql` содержит полную схему, включая 1.7.0. Миграция 1.8.0 добавляется в конец.
- `04_postgresql_database.py`: `EXPECTED_SCHEMA_VERSION` и `REQUIRED_TABLES`.
- `migrate.py`: строка в `MIGRATIONS`, проверка новых функций в `self_check`. `ROLLBACK` сейчас одна пара, нужна таблица по версиям.
- `rollback_1.8.0.sql` выгружает планы в файл, затем удаляет таблицы и возвращает прежние функции.

---

## 18. API

Все ответы в принятом виде: `success`, `message`, `code`. Запросы на изменение требуют `Idempotency-Key`, его уже ставит `ApiClient`.

### 18.1 Central: для Desktop

| Метод | Путь | Кто | Назначение |
|---|---|---|---|
| GET | `/api/v1/updates/overview` | view, кроме Viewer | Текущие и доступные версии, свежесть метаданных |
| GET | `/api/v1/updates/releases?product=&channel=` | То же | Каталог |
| GET | `/api/v1/updates/releases/{release_id}` | То же | Описание и совместимость |
| GET | `/api/v1/updates/servers` | То же, своя область | Версии агентов и модулей |
| GET | `/api/v1/updates/plans`, `/plans/{id}` | То же, своя область | Планы и задания |
| GET | `/api/v1/updates/history` | То же, своя область | История |
| GET | `/api/v1/updates/desktop-policy` | Любой вошедший | Политика Desktop |
| POST | `/api/v1/updates/check` | Super Administrator | Проверить сейчас |
| PUT | `/api/v1/updates/settings` | Super Administrator, пароль | Каналы и политика |
| POST | `/api/v1/updates/plans` | Super Administrator | Создать `DRAFT` |
| DELETE | `/api/v1/updates/plans/{id}` | Super Administrator | Отменить `DRAFT`, строка остаётся |
| POST | `/api/v1/updates/plans/{id}/start` | Super Administrator, пароль | Один сервер |
| POST | `/api/v1/updates/plans/{id}/pause`, `/resume`, `/cancel` | Super Administrator, пароль | Управление |
| GET | `/api/v1/updates/central/preflight` | Super Administrator | Готовность |
| POST | `/api/v1/operations` **[есть]** | Super Administrator | `update.agents`, `update.central` |

Создание плана:

```json
{
  "product": "agent",
  "kind": "install",
  "release_ids": ["agent-core-1.5.0"],
  "target": {"type": "network_zone", "ids": ["0b7a5a52-6a0e-4f0f-8f2d-0f9b2c1f7a10"]},
  "waves": [{"count": 1}, {"percent": 10}, {"percent": 50}, {"percent": 100}],
  "soak_seconds": 600,
  "failure_percent": 5
}
```

Ответ:

```json
{
  "success": true,
  "plan": {
    "id": "c5b4f0d2-5a55-4a0e-9a8e-7d8e7c1b2f33",
    "status": "DRAFT",
    "servers": 42,
    "skipped": [{"server": "db-old", "reason": "agent_too_old"}],
    "confirmation": {"type": "operation", "action": "update.agents", "wait_seconds": 300}
  }
}
```

`target.type`: `servers`, `server_group`, `network_zone`, `data_center`. Список серверов закрепляется при создании.

### 18.2 Central: для Agent

Вход по токену агента, как у `/api/v1/agents/*` **[есть]**.

| Метод | Путь | Назначение |
|---|---|---|
| POST | `/api/v1/agents/heartbeat` **[есть]** | В запрос добавляется `state.update`, в ответ `update` |
| POST | `/api/v1/agents/update-status` | Отчёт о задании |
| GET | `/api/v1/agents/updates/metadata/{name}` | Метаданные TUF из кеша |
| GET | `/api/v1/agents/updates/targets/{path}` | Манифест или пакет агента |

`state.update` в heartbeat:

```json
{
  "updater_version": "1.0.0",
  "set_id": "3f9a1c0b77de4512",
  "previous_set_id": "a17c20ee5d1b9f04",
  "python": "3.12.3",
  "openssl": "3.0.13",
  "modules": {"telemetry": "1.0.0", "security.ssh_logins": "1.1.0"}
}
```

Отчёт:

```json
{
  "job_id": "5f0c4a0e-3f0b-4c53-9a55-0d1c7b8e2a11",
  "status": "ROLLED_BACK",
  "progress": 100,
  "error_code": "health_timeout",
  "error_text": "No heartbeat within 120 seconds",
  "set_id": "a17c20ee5d1b9f04"
}
```

Ответ: `{"success": true, "continue": true}`. Повтор того же отчёта безвреден. Для `targets` разрешены только `trust/`, `agent/` и `packages/agent/`, путь сверяется со списком из метаданных, а не с файловой системой.

### 18.3 Изменения существующих ответов

| API | Изменение | Совместимость |
|---|---|---|
| `/health` | Поля `version` и `schema_version` только при прямом обращении без `X-Real-IP`, то есть не через nginx | Старые клиенты читают `success` |
| `GET …/servers/{id}/agent` | `modules[].version`, `update` | Новые поля |
| heartbeat | `update` только агентам, приславшим `state.update` | Agent 1.4.0 ничего не получает |

### 18.4 Коды ошибок

`metadata_expired`, `metadata_rollback`, `metadata_invalid`, `manifest_invalid`, `release_signature_invalid`, `release_revoked`, `incompatible`, `downgrade`, `package_invalid`, `archive_unsafe`, `clock_wrong`, `disk_full`, `busy`, `health_timeout`, `dependency_missing`, `migration_failed`, `recovery_required`, `timeout`.

---

## 19. План реализации

Каждый этап завершён, только когда его проверки **действительно выполнены** и результат записан.

### Этап 2. Основа доверия

**Выполнено 19.12.2026**, см. [updates/README.md](../updates/README.md). Подписывать `trust/*` ключами `root` начнёт Этап 3.

| Работа | Файлы |
|---|---|
| Версии, воспроизводимая сборка | `versions.toml`, `updates/build/` |
| Каноническая запись, схемы, проверка | `updates/common/sg_trust/` |
| Создание ключей и подпись | `updates/signing/` |

**Готово, если:** две сборки одного тега побайтно равны; отклонены изменённый байт, чужой ключ, чужой канал, повторяющийся ключ JSON, все опасные архивы из набора.

До начала: отправить на GitHub локальные коммиты и сохранить незакоммиченные изменения (раздел 21).

### Этап 3. Controller

**Выполнено 19.12.2026**, см. [updates/controller/README.md](../updates/controller/README.md). С настоящим GitHub и по SSH ещё не проверялось: нет релизов, токена и сервера.

**Готово, если:** поддельный Release в тестовом репозитории получил `REJECTED`; Stable без офлайн-подписи не публикуется; обрыв на любом шаге публикации не виден клиентам; замена `GitHubProvider` на `LocalDirectoryProvider` даёт те же манифесты.

### Этап 4. Update API

На тестовом имени или локально. **Готово, если:** HTTPS работает; перезапись пакета отклонена; официальный клиент `python-tuf` проходит полный путь; прежние адреса отвечают.

### Этап 5. Windows

**Готово, если:** чистая Windows устанавливается без Qt; обрыв на каждом из шагов не ломает программу; падающая версия откатывается; Updater обновляет себя; занятый Desktop не закрывается; `tuf-conformance` пройден в заявленном профиле.

### Этап 6. Agent

Порядок: структура наборов → Updater → Agent 1.5.0 → модули → `sg_bootstrap.py`.

**Готово, если:** на тестовых Ubuntu 24.04 и 26.04 работают переход с 1.4.0, обновление ядра, модуля, откат, перезагрузка посреди установки; `test_agent.py` и `test_agent_tls.py` проходят.

### Этап 7. Central

7а. Структура `releases`, `central-updater`, `update-fetch`. 7б. Миграция 1.8.0 и API. 7в. Страница Updates.

**Готово, если:** 1.8.0 → тестовая 1.8.1 проходит на копии базы; для каждого шага раздела 10.4 проверен обрыв; откат проверен для всех классов; таблица прав проверена запросами от каждой роли; прежний набор тестов 1.7.0 проходит.

### Этап 8. Общие испытания и ввод

1. Стенд: Central, 10 агентов, 2 Desktop. Все строки раздела 16.
2. Beta на своих серверах не меньше двух недель.
3. Рабочий Central: 1.8.0 ставится вручную прежним способом (`migrate.py --check`, `migrate.py`, `setup_https.py`), с копией базы.
4. Desktop: `ServerGuardSetup` у каждого администратора один раз.
5. Agent 1.5.0 по SSH, начиная с одного сервера.
6. После двух удачных выпусков закрываются `/upload` и `/delete`.

Порядок версий прежний: **Central → Desktop → агенты**.

### Зависимости

```mermaid
flowchart LR
  E2[2 Доверие] --> E3[3 Controller] --> E4[4 Update API]
  E4 --> E5[5 Windows]
  E4 --> E6[6 Agent]
  E4 --> E7a[7а Central Updater]
  E7a --> E7b[7б API и база]
  E6 --> E7b
  E7b --> E7c[7в Updates]
  E5 --> E7c
  E7c --> E8[8 Испытания]
```

Этапы 5, 6 и 7а можно вести параллельно.

---

## 20. Файлы проекта

### 20.1 Изменить

| Файл | Изменение | Этап |
|---|---|---|
| `CMakeLists.txt` | Новые исходники, ресурс версии Windows; позже убрать `installer/` из установки | 5, 6, 7 |
| `README.md` | Установка, обновление, выпуск | 5–8 |
| `.gitignore` | Ключи, `dist/`, состояние Controller | 2 |
| `main.cpp` | `--update-check`, сигнал готовности, просьба закрыться | 5 |
| `common/installerpath.h` | Только для разработки после перехода на `sg_bootstrap.py` | 6 |
| `super_admin/window/mainwindow.ui` | `updatesButton`, `updatesPage` | 7 |
| `super_admin/window/mainwindow.{h,cpp}` | Страница Updates, полоса обновления; убрать `downloadApi` | 7 |
| `viewer/viewerwindow.{h,cpp}` | Полоса обновления Desktop | 7 |
| `super_admin/assets/installagent.{h,cpp}` | Проверка версии до установки, новая структура, позже `sg_bootstrap.py` | 6 |
| `super_admin/assets/agentcontrolpanel.{h,cpp}` | Версии модулей, состояние обновления | 7 |
| `super_admin/operations/operationtexts.h` | Тексты `update.*` | 7 |
| `super_admin/operations/protectedoperationdialog.cpp` | Показ плана обновления | 7 |
| `auth/registration/registrationwindow.cpp` | Установка подписанного пакета, отказ при более новой версии на сервере | 6 |
| `auth/registration/administratorwindow.cpp` | Проверить пути к `server.py` и `.venv` через ссылки | 7 |
| `installer/fastapi/auth_api.py` | Подключить маршруты, расширить `/health` | 7 |
| `installer/fastapi/infrastructure_api.py` | `AgentState.update`, версия модуля, `update` в heartbeat | 7 |
| `installer/fastapi/operation_policy.py` | Маршруты `update.*` | 7 |
| `installer/fastapi/protected_operations.py` | `central_allows` для `update_plan` | 7 |
| `installer/fastapi/protected_operations_api.py` | `ObjectType` | 7 |
| `installer/fastapi/notifications.py` | События `update_*` в `EVENT_CATEGORIES` | 7 |
| `installer/fastapi/migrate.py` | 1.8.0, откат по версиям, вызов из пакета | 7 |
| `installer/fastapi/setup_https.py` | Структура `releases`, пакеты без сети, отказ от понижения версии | 7 |
| `installer/fastapi/install-serverguard.sh` | Пометить устаревшим | 7 |
| `installer/modules/postgresql/schema.sql` | Схема 1.8.0 | 7 |
| `installer/modules/postgresql/04_postgresql_database.py` | Версия и список таблиц | 7 |
| `installer/modules/user_setup.py` | Пользователь `serverguard-updates` | 7 |
| `installer/sg_agent/__init__.py` | `VERSION`, `MODULE_API` | 6 |
| `installer/sg_agent/core/module.py` | Версия модуля | 6 |
| `installer/sg_agent/core/runner.py` | Задание, `state.update`, `health.json` | 6 |
| `installer/sg_agent/core/central.py` | Загрузка файлов, отчёты | 6 |
| `installer/sg_agent/core/cli.py` | Команда `version` с модулями | 6 |
| `installer/sg_agent/modules/**/*.py` | `VERSION` в каждом модуле | 6 |
| `installer/tests/test_agent.py`, `test_protected_operations.py`, `central.py`, `desktop_central.py` | Новые случаи | 6, 7 |
| `tests/operations_test.cpp` | Страница Updates | 7 |

### 20.2 Создать

| Файл или папка | Назначение | Этап |
|---|---|---|
| `versions.toml` | Единый источник версий | 2 |
| `updates/common/sg_trust/{canonical,schema,release,archive,versions}.py` | Общая проверка | 2 |
| `updates/common/testdata/` | Верные и испорченные примеры для всех языков | 2 |
| `updates/build/build_release.py`, `layout_{desktop,central,agent}.py` | Сборка | 2 |
| `updates/signing/sg_sign.py`, `KEY_CEREMONY.md` | Ключи и подпись | 2 |
| `updates/controller/` | Раздел 3.3 | 3 |
| `updates/server/app.py`, `sg_receive.py`, `nginx.conf`, служба systemd | Update API. Исходник `app.py` переносится из `Downloads` в репозиторий | 4 |
| `updates/desktop/{core,updater,launcher}/`, `CMakeLists.txt` | Программы Windows | 5 |
| `installer/agent_updater/{updater,trust,sets}.py`, службы `.service` и `.path` | Agent Updater | 6 |
| `installer/bootstrap/sg_bootstrap.py` | Первая установка по SSH | 6 |
| `installer/central_updater/{central_updater,fetch,journal,health}.py`, службы | Central Updater | 7 |
| `installer/fastapi/updates_api.py`, `update_worker.py`, `update_catalog.py` | API, волны, каталог | 7 |
| `installer/fastapi/migration_1.8.0_updates.sql`, `rollback_1.8.0.sql` | База | 7 |
| `installer/fastapi/requirements.lock` | Пакеты с хешами | 7 |
| `super_admin/updates/`, `common/updates/` | Раздел 12.1 | 7 |
| `installer/tests/test_updates_api.py`, `test_agent_updater.py`, `test_central_updater.py` | Тесты | 6, 7 |
| `docs/UPDATE_RUNBOOK.md` | Выпуск, отзыв, восстановление, замена ключей | 8 |

### 20.3 Не трогать

`common/secureconfig.*`, `common/certificatepinning.h`, `common/authsession.*`, `sessions.py`, `security_keys*.py`, `certificate.py`, `installer/modules/wireguard/`, все прежние миграции.

---

## 21. Найденные ограничения

| № | Ограничение | Влияние |
|---|---|---|
| 1 | `updates.serverguard.site` отвечает заглушкой nginx, порт 443 закрыт | Update API нужно вводить с нуля |
| 2 | Коммиты `00be97e` и `06c8ade` не найдены на GitHub, 14 файлов изменены без коммита | Сборку 1.2.1 нельзя повторить, код 1.7.0 есть только на одном диске |
| 3 | В `ServerGuardSecurity/serverguard` нет релизов и тегов | Источник нужно наполнить |
| 4 | Бесплатный план GitHub не даёт защиту веток закрытого репозитория, двухфакторный вход в организации не обязателен | GitHub нельзя считать доверенным |
| 5 | API Central не может и не должен менять свои файлы | Нужна отдельная служба |
| 6 | Защищённая операция не принимает параметры | План становится объектом операции |
| 7 | Уровень HIGH требует ожидания не меньше 5 минут, это проверяет таблица | Срочное обновление Central тоже ждёт 5 минут |
| 8 | Модули Agent не имеют версий | Добавить до отдельных обновлений |
| 9 | Установка Agent копирует файлы поверх старых | Удалённые модули продолжают загружаться |
| 10 | `installagent.cpp` не сравнивает версии | Старый Desktop может понизить Agent |
| 11 | `migrate.py` знает только один откат, 1.7.0 → 1.6.0 | Расширить |
| 12 | Два способа установки API: `serverguard-auth-api` и `serverguard-api` | `central-updater` поддерживает первый, второй распознаёт и отказывает |
| 13 | Desktop передаёт свою версию в сеанс (`client_version`), но пользователю её не показывает | Показать в Updates |
| 14 | `Server.exe` без подписи Windows и сведений о версии | Предупреждения SmartScreen |
| 15 | `D:\Update\Update\main.cpp` берёт архив и хеш по HTTP с одного адреса | Не выпускать |
| 16 | Путь vcpkg `D:/Server/vcpkg` записан в `CMakeLists.txt` | Мешает сборке на другой машине |

---

## 22. Допущения

| № | Допущение | Если неверно |
|---|---|---|
| Д1 | Старый `app.py` на сервере не работает или не содержит нужных файлов | Сохранить его данные до Этапа 4 |
| Д2 | Controller получит отдельный постоянно включённый хост | Без него `timestamp` истечёт через 3 дня |
| Д3 | Ключом `stable` распоряжается один человек | Порог 2 ставится через `root` |
| Д4 | `.py` внутри подписанных серверных пакетов допустимы. Запрет на исходники относится к компьютерам пользователей | Иначе нужна компиляция Central и Agent |
| Д5 | Подходящий аппаратный ключ с Ed25519 ещё не выбран | Начать с зашифрованного файла |
| Д6 | Серверы Central: Ubuntu 24.04 или 26.04, x86_64 | Нужны дополнительные пакеты |
| Д7 | У администраторов ServerGuard есть права администратора Windows | Иначе нужна служба или развёртывание через политику домена |
| Д8 | Сертификата Authenticode нет | Подпись добавляется в сборку без изменения проекта |
| Д9 | У каждой компании один Central | Для нескольких `desktop-policy` хранится отдельно для каждого |
| Д10 | Минимальная Windows 10 22H2 | Изменить `os_min` |
| Д11 | Линейка `ServerGuard.exe` 1.1.x живёт отдельно и сюда не переводится | Нужен отдельный проект перехода |
| Д12 | Рабочий Central установлен через `setup_https.py` | См. ограничение 12 |

---

## 23. Решения и риски

### Принятые решения

| Решение | Отвергнутый вариант | Причина |
|---|---|---|
| TUF и отдельная подпись релиза | Одна подпись файла | Replay, заморозка, замена ключей |
| Stable одобряется офлайн-подписью | Кнопка в Controller | Взломанный сервер нажал бы её сам |
| SourceProvider только в Controller | Выбор источника у клиентов | Клиенты не зависят от GitHub |
| Версии рядом и переключение ссылки | Замена файлов на месте | Атомарность и быстрый откат |
| Набор ядра и модулей | Замена одного файла модуля | Один механизм отката |
| Agent скачивает через Central | Прямой доступ в интернет | Закрытые сети, проверенный канал |
| Загрузка и установка в разных службах | Одна служба root | Меньше кода с root |
| План как объект защищённой операции | Новая система подтверждений | Не дублировать 1.7.0 |
| HIGH для Central и групп | CRITICAL | Не задерживать исправления |
| UAC при установке | Служба SYSTEM | Меньше поверхность атаки |
| ZIP для всех | tar.gz для Linux | Один набор правил, нет ссылок |
| Пакеты Python внутри релиза | PyPI при обновлении | Повторяемость |

### Отличия от отчёта Этапа 1

- Ссылка на пакет стала относительной.
- Подпись ставится на релиз целиком, а не на каждый пакет отдельно. SHA-256 пакета входит в подписанные данные.
- Право `update.deploy` не вводится: развёртывание доступно только Super Administrator.
- Agent по умолчанию скачивает через Central.
- Добавлено: Desktop уже сообщает Central свою версию при входе.

### Главные риски

| Риск | Вероятность | Ущерб | Снижение |
|---|---|---|---|
| Ошибка в собственном клиенте TUF (C++ и Agent) | Средняя | Высокий | Узкий профиль, общие примеры, conformance, внешняя проверка |
| Потеря ключей `root` | Низкая | Высокий | Три носителя в разных местах |
| Истёк срок метаданных из-за остановки Controller | Средняя | Низкий | Предупреждения, программы продолжают работать |
| Ошибка при переводе Central на `releases` | Средняя | Высокий | Стенд, копия базы, ссылка на прежний путь |
| Ошибка в массовом обновлении Agent | Низкая | Высокий | Волны, пауза, откат без участия Central |
| Подписан вредоносный или ошибочный релиз | Низкая | Высокий | Beta, сравнение при подписи, отзыв |
| Один человек держит все роли | Высокая | Средний | Порог 2 для `root`, позже второй подписывающий |

---

## 24. Изученные файлы

**Desktop:** `CMakeLists.txt`, `main.cpp`, `README.md`, `common/apiclient.{h,cpp}`, `common/installerpath.h`, `super_admin/window/mainwindow.cpp`, `super_admin/assets/installagent.cpp`, `super_admin/assets/agentcontrolpanel.cpp`, `super_admin/operations/operationsview.h`, `super_admin/operations/protectedoperationdialog.h`.

**Desktop, частично (поиском):** `mainwindow.ui`, `auth/registration/*.cpp`, `common/authsession.cpp`, `common/sshhostkey.cpp`, `tests/operations_test.cpp`.

**Central:** `migrate.py`, `setup_https.py`, `server.py`, `install-serverguard.sh`, `certificate.py`, `operation_policy.py`, `protected_operations.py`, `protected_operations_api.py`, `request_guard.py`.

**Central, частично:** `auth_api.py`, `infrastructure_api.py`, `notifications.py`, `connection_map.py`, `sessions.py`, `migration_1.7.0_protected_operations.sql`, `rollback_1.7.0.sql`, `schema.sql`, `03_postgresql_security.py`, `04_postgresql_database.py`, `updates_setup.py`, `user_setup.py`.

**Agent:** `serverguard_agent.py`, `sg_agent/__init__.py`, `core/{central,runner,module,cli,switches,storage}.py`.

**Документы:** `docs/PROTECTED_OPERATIONS_PLAN.md` (начало), `docs/SECURITY_AUDIT.md` (поиском).

**Вне репозитория:** `serverguard_updates/app.py`, `README_RU.md` и служба; `D:\Update\Update\main.cpp`; `ServerGuardUpdater.cpp` (частично); `ServerGuardSetup`: `config.py`, `updater.py`, `installer.py`, `utils.py`; `ServerGuardMSI\Product.wxs`; архивы `build\*.zip`.

**GitHub:** списки файлов и релизов `Lukas6623/{ServerGuard, ServerProject, ServerGuardCode, serverguard-web, linux, official-site, ServerGuardTelegram}`, `ServerGuardSecurity/serverguard`; содержимое `updates/manifest.json`, манифесты и подписи четырёх модулей, `Updater.h`, `downloads/linux/releases.json`.

**Внешние источники:** спецификация TUF, `python-tuf`, `tuf-conformance`.
