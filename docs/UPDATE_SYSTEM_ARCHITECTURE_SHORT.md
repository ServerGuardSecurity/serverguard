# ServerGuard: система обновлений (сжато)
Проект, код не написан, SQL не выполнялся. [есть]=уже работает.
Стек: Desktop Qt/C++ (Windows, Server.exe 1.2.1); Central FastAPI+PostgreSQL+nginx (Ubuntu 24.04/26.04, схема 1.7.0); Agent Python 3.10+ stdlib (Linux, root, 1.4.0).
## Принципы
1. Доверие только подписям; GitHub, сайт, Update API, Central-раздатчик и сеть недоверенные.
2. Каждый установщик сам проверяет всё заново.
3. Central решает когда/где обновлять, но не что подлинно.
4. Клиенты не знают про GitHub: только адрес Update API и встроенный root-ключ.
5. В манифестах и заданиях нет команд, скриптов, путей, имён служб.
## Схема
Сборка(ключ beta-release)+офлайн-ПК подписи(root,stable) → SourceProvider(GitHub сейчас, сайт позже) → Controller(отдельный непубличный хост, ключ online) → Update API(updates.serverguard.site, статика nginx) → Desktop Updater и Central update-fetch → кеш Central → central-updater и агенты (через Central API) → agent-updater.
## Компоненты
- build_release.py: воспроизводимый ZIP+release.json. sg-sign: офлайн-подпись.
- Controller (Python, systemd, SQLite, TOML): DISCOVERED→FETCHED→VERIFIED→AWAITING_SIGNATURE(только Stable)→SIGNED→PUBLISHED→REVOKED; ошибка→REJECTED. Опрос 5 мин.
- SourceProvider: list_releases, download, health; реализации GitHub, Website(releases/index.json), LocalDirectory. Только в Controller; смена источника=конфиг.
- Update API: только GET: /tuf/metadata/*, /tuf/targets/*, /{desktop|central|agent}/{stable|beta}.json, /api/v1/health, /api/v1/products/{p}/{c}. Публикация по SSH с одной разрешённой командой sg-receive: запрет перезаписи и уменьшения версий, timestamp последним. Старые /upload,/delete живут до Этапа 8.
- Windows: ServerGuardLauncher.exe, ServerGuardUpdater.exe (C++17 без Qt, статические OpenSSL/miniz/nlohmann, WinHTTP), ServerGuardSetup.exe=тот же Updater в режиме установки.
- Central: serverguard-update-fetch (без root, с сетью), serverguard-central-updater (root, без сети).
- Agent: serverguard-agent-updater (root, без сети, запуск через systemd .path).
## Доверие
TUF + отдельная подпись релиза. Только Ed25519, SHA-256, consistent_snapshot, один уровень делегирования. Controller/Central: python-tuf 7; Desktop и Agent: свой узкий клиент + tuf-conformance; Agent проверяет через `openssl pkeyutl -verify -rawin` (OpenSSL≥3.0).
Ключи: root×3 (порог 2, офлайн; root,targets); stable (офлайн; релизы и роли *-stable); beta-release (ПК сборки; релизы Beta); online (Controller; *-beta, snapshot, timestamp). На публичном сервере закрытых ключей нет.
Сроки: timestamp 3 дня (обновление 6 ч), snapshot 14, beta 30, stable 180, root/targets 365. Просрочка останавливает только новые установки.
Роли: {desktop,central,agent}-{stable,beta}, terminating; пути <p>/<c>.json, packages/<p>/<c>/*/*. targets подписывает trust/release-keys.json и trust/endpoints.json (адреса API, serial) → смена адреса без перекомпиляции.
Подпись релиза: "ServerGuard-Release-v1\n"+canonical_json(release).
Проверка: root→timestamp→snapshot/targets/роль→манифест→подпись релиза ключом канала→не отозван→совместимость→версия выше и не ниже минимума→размер/SHA-256→архив.
Одобрение Stable=офлайн-подпись после Beta, sg-sign показывает отличия кода.
## Манифест (один формат, три потока)
{"schema":1,"product":"agent","channel":"stable","manifest_version":7,"releases":[{"published_at":"…","release":{"release_id":"agent-core-1.5.0","product":"agent","component":"core","version":"1.5.0","channel":"stable","released_at":"…","source_commit":"…","mandatory":false,"severity":"normal","requires":{"updater":"1.0.0","central":"1.8.0","python":"3.10","openssl":"3.0"},"dependencies":[{"component":"…","range":">=1.0.0,<2.0.0"}],"artifacts":[{"os":"linux","os_versions":["any"],"arch":"any","url":"packages/agent/stable/1.5.0/agent-core-1.5.0.zip","size":21000,"sha256":"…","unpacked_size":60000,"file_count":20}],"info":{"changelog":{"ru":["…"]}}},"signature":{"keyid":"…","alg":"ed25519","sig":"…"}}],"revoked":[{"release_id":"…","reason":"…","revoked_at":"…"}]}
Компоненты: desktop app|updater|launcher; central api|updater; agent core|updater|module:<имя>. Central добавляет migration{schema_from,schema_to,class,expected_minutes}; ядро Agent provides{module_api,modules}; модуль module{name,module_api,state_reversible}. url относительный. Неизвестное поле в release (кроме info)=отказ.
Пакет: ZIP с package.json (путь,размер,sha256). Запрет: абсолютные пути, .., \, :, ссылки, дубли без учёта регистра, имена устройств, превышение объёма.
## Desktop
C:\Program Files\ServerGuard Central\{ServerGuardLauncher.exe,current.json,updater\<v>,versions\<v>\bin\Server.exe}; состояние C:\ProgramData\ServerGuard Central\Updates (пишет только админ); %APPDATA%-настройки не трогаем.
Порядок: проверка и загрузка без прав → UAC-установщик копирует в защищённую папку и проверяет заново → версия рядом → закрыть Desktop (отказ, если busy) → атомарная замена current.json → запуск → сигнал готовности 60 с → commit, иначе rollback. Службы SYSTEM нет. Исходников installer/ в пакете не будет: первая установка серверов через sg_bootstrap.py, сервер сам качает подписанный пакет. Политика из Central: канал, закреплённая и минимальная версии.
## Central
/opt/serverguard/releases/<v>/{app,venv,wheels}, ссылки current/previous, старый путь installer/fastapi=ссылка. Python-пакеты внутри релиза (--no-index --require-hashes).
Шаги с журналом: CLAIMED→VERIFIED→UNPACKED→VENV_READY→CHECKED(migrate.py --check)→STOPPED→BACKED_UP(pg_dump)→MIGRATED(одна транзакция)→SWITCHED→STARTED→HEALTHY(90 с)→DONE. После сбоя питания recover завершает или откатывает.
Класс миграции: none/compatible=откат кода; reversible=SQL отката+код; irreversible=без автоотката, файл согласия root, проверенная копия на другой машине, RECOVERY_REQUIRED.
## Agent
/usr/local/lib/serverguard-agent/{sets/<set_id>,current,previous,updater}. Набор=ядро+все модули с версиями, set_id=хеш; обновление модуля=новый набор, откат одинаковый.
heartbeat отвечает update{job_id,kind(install|rollback),channel,release_ids,deadline} → агент качает через Central → updater проверяет, собирает, переключает → health.json после первого успешного heartbeat за 120 с, иначе previous. Переход с 1.4.0: один раз по SSH.
Волны 1→10%→50%→100%, пауза 10 мин, предел ошибок 0 в первой, дальше 5% → PAUSED. Офлайн-серверы ждут до 7 дней. Контроллер и его подчинённые не обновляются одновременно; максимум 20 сразу.
Задание: PLANNED→QUEUED→OFFERED→DOWNLOADING→VERIFYING→INSTALLING→CHECKING→SUCCEEDED|FAILED|ROLLED_BACK; CANCELLED(до начала)|SKIPPED|EXPIRED.
## Права
Развёртывает только Super Administrator; остальные роли видят свою область; Viewer только обновляет свой Desktop. Проверка в API и в PostgreSQL.
Защищённые операции 1.7.0 [есть]: update.agents и update.central=HIGH (пароль, ожидание 5 мин); update.agent (1 сервер, до 10/сутки), update.control, update.configure=MEDIUM (пароль). Объект операции=план (object_type update_plan), хеш снимка фиксирует релиз и серверы. execution_enabled=FALSE останавливает всё.
## БД 1.8.0 (только добавление)
update_settings, update_releases (каталог для показа, не источник доверия), update_plans (DRAFT,ACTIVE,PAUSED,COMPLETED,CANCELLED,FAILED,RECOVERY_REQUIRED), update_plan_releases, update_jobs (одно открытое задание на сервер), update_job_events (только добавление).
Функции SECURITY DEFINER: sg_update_{configure,plan_create,plan_start_single,plan_activate,plan_control,tick,offer,report,claim_central,report_central}; расширить sg_operation_{scope,preview,create,execute}. Занятые серверы при активации остаются PLANNED.
## API Central /api/v1
GET updates/{overview,releases,releases/{id},servers,plans,plans/{id},history,desktop-policy,central/preflight}; POST updates/check, updates/plans, updates/plans/{id}/{start,pause,resume,cancel}; PUT updates/settings; DELETE updates/plans/{id}; POST operations [есть]. Агент: POST agents/heartbeat [есть], agents/update-status; GET agents/updates/{metadata,targets}/*.
## Интерфейс Updates
Вкладки: Обзор, Серверы, Развёртывания, История, Настройки. Код super_admin/updates/, common/updates/. Desktop вызывает Updater --check --json. Changelog только PlainText.
## Этапы
2 доверие, сборка, подпись → 3 Controller → 4 Update API → параллельно 5 Windows, 6 Agent, 7а Central Updater → 7б БД и API → 7в интерфейс → 8 испытания и ввод (Central→Desktop→агенты).
Новое: versions.toml, updates/{common,build,signing,controller,server,desktop}, installer/{agent_updater,central_updater,bootstrap}, installer/fastapi/{updates_api,update_worker,update_catalog}.py, migration_1.8.0_updates.sql.
## Ограничения
Update API сейчас не работает (заглушка, нет HTTPS); релизов и тегов нет; у модулей Agent нет версий; установка Agent копирует поверх и не сравнивает версии; migrate.py умеет один откат; Server.exe без Authenticode.
## Допущения
Controller на отдельном постоянно включённом хосте; ключом stable владеет один человек; .py в подписанных серверных пакетах допустимы; у админов есть права администратора Windows; один Central на компанию; старая линейка ServerGuard 1.1.x отдельно.
## Риски
Ошибка в своём клиенте TUF; потеря root-ключей; остановка Controller >3 дней; перевод Central на releases; подпись плохого релиза (Beta, волны, отзыв).
