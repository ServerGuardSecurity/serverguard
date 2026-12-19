# Обновления ServerGuard: что делать по шагам

## Что уже можно, а что нет

| Что | Можно сейчас? |
|---|---|
| Часть 1: запустить сервер обновлений | Да |
| Часть 2: первый выпуск и установка Desktop | Да, сначала на одном компьютере |
| Часть 3: перевести рабочий Central и агентов | **Нет.** Обновление Central ещё не испытано |
| Часть 4: следующие выпуски | Desktop: после части 2. Central и Agent: после части 3 |

Весь путь выпуска проверен на копии проекта с временными ключами. С вашим GitHub и вашим сервером он ещё не проверялся.

## Что понадобится

| Название в инструкции | Что это |
|---|---|
| **Мой ПК** | Ваш компьютер с `D:\Server` |
| **Controller** | Сервер Ubuntu 24.04, всегда включён. Не Central и не сервер обновлений |
| **Сервер обновлений** | `updates.serverguard.site`. Открыты порты 22, 80, 443 |
| **Флешки** | 4 штуки: `root-1`, `root-2`, `root-3`, `stable`. И столько же копий |

Ниже замените `USER` на имя входа по SSH, `CONTROLLER` на адрес сервера Controller. Диск флешки считаем `E:`.

Команды **на моём ПК** выполняйте в PowerShell в папке `D:\Server`. Начните каждый раз с этой:

```powershell
Set-Alias sgpy D:\Server\updates\.venv\Scripts\python.exe
```

---

# Часть 1. Один раз: запуск системы

## Шаг 1. Сохранить код на GitHub

**Где: мой ПК.** Проверьте, что программа проверена и лишних файлов нет:

```powershell
git status
```

```powershell
git add -A
```

```powershell
git commit -m "Система обновлений 1.0"
```

```powershell
git push
```

## Шаг 2. Получить токен GitHub

**Где: браузер, github.com.**

1. Нажмите на свою фотографию справа вверху → **Settings**.
2. Внизу слева **Developer settings** → **Personal access tokens** → **Fine-grained tokens**.
3. Нажмите **Generate new token**.
4. **Token name**: `sg-controller`.
5. **Resource owner**: `ServerGuardSecurity`.
6. **Expiration**: 1 год. Запишите дату, потом токен нужно заменить.
7. **Repository access**: **Only select repositories** → `serverguard`.
8. **Permissions** → **Repository permissions** → **Contents**: **Read-only**. Больше ничего не включайте.
9. **Generate token**. Скопируйте токен, он показывается один раз. Никому его не отправляйте.

## Шаг 3. Поставить Controller

**Где: мой ПК.** Скопируйте программу на сервер:

```powershell
git archive --format=tar.gz -o build/sg-project.tar.gz HEAD updates installer
```

```powershell
scp build/sg-project.tar.gz USER@CONTROLLER:/tmp/
```

**Где: Controller, по SSH.**

```bash
mkdir -p ~/sg && tar xzf /tmp/sg-project.tar.gz -C ~/sg && cd ~/sg
sudo python3 updates/controller/setup_controller.py --server updates.serverguard.site
```

Программа спросит `GitHub token`. Вставьте токен из шага 2 и нажмите Enter. На экране он не появится, так и должно быть.

**Должно быть:** `Installed` и строка `ssh-ed25519 … sg-controller`.

## Шаг 4. Поставить сервер обновлений

**Где: мой ПК.** Перенесите открытый ключ и программу на сервер обновлений:

```powershell
scp USER@CONTROLLER:/etc/sg-controller/publish.key.pub build/
```

```powershell
scp build/publish.key.pub updates/server/setup_server.py updates/server/sg_receive.py USER@updates.serverguard.site:/tmp/
```

**Где: сервер обновлений, по SSH.**

```bash
cd /tmp && sudo python3 setup_server.py --domain updates.serverguard.site --publish-key publish.key.pub
```

Certbot спросит почту для уведомлений о сертификате и согласие с условиями Let's Encrypt. Прочитайте и ответьте сами.

**Должно быть:** `Ready` и последняя строка вида `updates.serverguard.site ssh-ed25519 AAAA…`. Скопируйте её целиком.

**Где: Controller.** Вставьте эту строку вместо примера в кавычках:

```bash
echo 'updates.serverguard.site ssh-ed25519 AAAA…' | sudo tee /etc/sg-controller/known_hosts
```

## Шаг 5. Создать ключи

Лучше всего на компьютере без интернета. Если его нет, можно на моём ПК: флешки вставляйте только на время подписи. Это слабее: вирус на ПК сможет украсть ключ.

Для каждой флешки свой пароль, не короче 20 знаков. Пароли запишите на бумаге и храните отдельно от флешек. **Ключи и пароли никому не отправляйте, мне тоже.**

Вставьте первую флешку:

```powershell
sgpy updates/signing/sg_sign.py keygen root-1 --out E:/keys
```

Введите пароль, затем ещё раз. Повторите с другими флешками: `root-2`, `root-3`, `stable`. Ещё один ключ, для пробных версий, остаётся на моём ПК:

```powershell
sgpy updates/signing/sg_sign.py keygen beta-release --out C:/sg-keys
```

Соберите открытые файлы `*.pub.json` в одну папку `C:\sg-keys`: скопируйте их с флешек через Проводник. Последний возьмите с Controller:

```powershell
scp USER@CONTROLLER:/etc/sg-controller/online.pub.json C:/sg-keys/
```

Файлы `*.key.pem` с флешек не копируйте. Сделайте каждой флешке копию на запасную и уберите запасные в другое место.

## Шаг 6. Создать корень доверия

```powershell
sgpy updates/signing/sg_sign.py init --root C:/sg-keys/root-1.pub.json --root C:/sg-keys/root-2.pub.json --root C:/sg-keys/root-3.pub.json --online C:/sg-keys/online.pub.json --stable C:/sg-keys/stable.pub.json --beta C:/sg-keys/beta-release.pub.json --url https://updates.serverguard.site/ --out C:/sg-keys/trust
```

Вставьте флешку `root-1`:

```powershell
sgpy updates/signing/sg_sign.py root C:/sg-keys/trust --key E:/keys/root-1.key.pem
```

Программа покажет номера ключей и попросит ввести `root 1`. Введите, затем пароль. Потом то же с флешкой `root-2`:

```powershell
sgpy updates/signing/sg_sign.py root C:/sg-keys/trust --key E:/keys/root-2.key.pem
```

**Должно быть:** `Signatures: 2 of 2`.

## Шаг 7. Отдать корень доверия программам и Controller

**Где: мой ПК.** Вложить в проект, этот файл не секретный:

```powershell
Copy-Item C:/sg-keys/trust/1.root.json installer/sg_trust/root.json
```

```powershell
git add installer/sg_trust/root.json; git commit -m "Корень доверия обновлений"; git push
```

Передать на Controller:

```powershell
scp -r C:/sg-keys/trust USER@CONTROLLER:/tmp/
```

**Где: Controller.**

```bash
sudo chmod -R a+rX /tmp/trust
sudo sg-controller trust /tmp/trust
sudo systemctl start sg-controller
sudo sg-controller status
```

**Должно быть:** `Sent … files to the update server`, а в `status` пустой список `warnings`.

**Проверка в браузере:** откройте `https://updates.serverguard.site/api/v1/status`. Должны быть версия и дата.

Система запущена.

---

# Часть 2. Первый выпуск

Выпускаются сразу 6 пакетов. Central и Agent обязательны: Desktop берёт из них файлы для установки серверов.

## Шаг 8. Подготовить

**Где: мой ПК.** Библиотеки Python для Central. Если команда пишет `is not empty`, они уже есть:

```powershell
sgpy updates/build/make_lock.py --wheels build/wheels
```

Теги. Каждый тег должен указывать на коммит из шага 7:

```powershell
foreach ($tag in "central-updater-v1.0.0","central-v1.8.0","agent-updater-v1.0.0","agent-v1.5.0","desktop-updater-v1.0.0","desktop-v1.3.0") { git tag $tag }; git push --tags
```

## Шаг 9. Собрать

```powershell
sgpy updates/build/build_release.py central.updater --tag central-updater-v1.0.0
```

```powershell
sgpy updates/build/build_release.py central.api --tag central-v1.8.0 --wheels build/wheels
```

```powershell
sgpy updates/build/build_release.py agent.updater --tag agent-updater-v1.0.0
```

```powershell
sgpy updates/build/build_release.py agent.core --tag agent-v1.5.0
```

```powershell
sgpy updates/build/build_release.py desktop.updater --tag desktop-updater-v1.0.0 --mingw C:/Qt/Tools/mingw1310_64
```

```powershell
sgpy updates/build/build_release.py desktop.app --tag desktop-v1.3.0 --qt C:/Qt/6.12.0/mingw_64 --mingw C:/Qt/Tools/mingw1310_64
```

**Должно быть:** в папке `dist` шесть папок.

## Шаг 10. Подписать

Вставьте флешку `stable`. Для каждой из шести папок выполните команду, меняя имя:

```powershell
sgpy updates/signing/sg_sign.py release dist/central-updater-1.0.0 --key E:/keys/stable.key.pem --trust C:/sg-keys/trust --without-beta
```

Программа покажет, что внутри. Введите имя релиза, например `central-updater-1.0.0`, затем пароль ключа.

Остальные имена: `central-api-1.8.0`, `agent-updater-1.0.0`, `agent-core-1.5.0`, `desktop-updater-1.0.0`, `desktop-app-1.3.0`.

## Шаг 11. Загрузить на GitHub

Одной командой для каждого релиза:

```powershell
gh release create central-updater-v1.0.0 (Get-ChildItem dist/central-updater-1.0.0).FullName --verify-tag --title central-updater-v1.0.0 --notes "Первая версия"
```

| Тег | Папка в `dist` |
|---|---|
| `central-updater-v1.0.0` | `central-updater-1.0.0` |
| `central-v1.8.0` | `central-api-1.8.0` |
| `agent-updater-v1.0.0` | `agent-updater-1.0.0` |
| `agent-v1.5.0` | `agent-core-1.5.0` |
| `desktop-updater-v1.0.0` | `desktop-updater-1.0.0` |
| `desktop-v1.3.0` | `desktop-app-1.3.0` |

**Или мышкой:** репозиторий на GitHub → справа **Releases** → **Draft a new release** → **Choose a tag** → выберите тег → перетащите **все** файлы из папки → дождитесь загрузки → **Publish release**. Не публикуйте, пока файлы не загрузились: Controller отклонит такой релиз навсегда.

## Шаг 12. Дождаться проверки

**Где: Controller.** Он проверяет GitHub каждые 5 минут:

```bash
sudo sg-controller status
```

**Должно быть:** шесть строк `AWAITING_SIGNATURE`. Если `REJECTED`, рядом написана причина.

## Шаг 13. Одобрить

Три потока: `central`, `agent`, `desktop`. Для каждого одно и то же. Пример для `central`.

**Где: Controller.**

```bash
sudo sg-controller draft central-stable --out /tmp/draft-central
```

**Где: мой ПК,** с флешкой `stable`:

```powershell
scp -r USER@CONTROLLER:/tmp/draft-central C:/sg-keys/
```

```powershell
sgpy updates/signing/sg_sign.py approve C:/sg-keys/draft-central --key E:/keys/stable.key.pem --trust C:/sg-keys/trust --history E:/history --out C:/sg-keys/signed-central
```

Проверьте список. Введите `central-stable 1`, затем пароль. Папку `E:\history` не удаляйте: по ней программа замечает подмену.

```powershell
scp -r C:/sg-keys/signed-central USER@CONTROLLER:/tmp/
```

**Где: Controller.**

```bash
sudo chmod -R a+rX /tmp/signed-central
sudo sg-controller import-signed /tmp/signed-central
```

Повторите для `agent` (вводить `agent-stable 1`) и **последним** для `desktop` (вводить `desktop-stable 1`).

**Должно быть:** в `status` все шесть `PUBLISHED`.

## Шаг 14. Установить Desktop

**Где: компьютер администратора.** Сначала на одном.

1. Откройте `https://updates.serverguard.site/ServerGuardSetup.exe` и запустите загруженный файл.
2. Если Windows пишет «Система Windows защитила ваш компьютер»: у программы пока нет платного сертификата подписи. Убедитесь, что файл скачан с вашего адреса, нажмите **Подробнее** → **Выполнить в любом случае**.
3. Нажмите **Установить**.
4. Windows спросит разрешение: **Да**.
5. Программа откроется сама. Старые настройки входа сохранятся.

Старую папку с `Server.exe` можно удалить после успешного входа.

---

# Часть 3. Central и агенты

**Пока не выполняйте на рабочем сервере.** Программа обновления Central написана, но переход ещё не испытан ни разу. Сначала нужны проверки 5 и 6 из [UPDATE_TESTING.md](UPDATE_TESTING.md) и испытание перехода на копии.

Так это будет выглядеть после испытаний:

1. Central один раз обновляется вручную по SSH до 1.8.0, с резервной копией базы.
2. Каждый агент один раз ставится заново: **Assets** → сервер → **Загрузить и запустить новый агент**.
3. Дальше всё из программы, страница **Updates**:

| Что обновить | Куда нажимать |
|---|---|
| Свою программу | Полоса сверху «Доступна новая версия» → **Обновить**. Или **Updates** → **Обзор** → **Обновить программу** |
| Один агент | **Updates** → **Серверы** → отметить сервер → выбрать версию → **Обновить отмеченные…** → **Продолжить** → пароль |
| Много агентов | То же, отметить несколько → этапы → причина → пароль → ждать 5 минут |
| Central | **Updates** → **Обзор** → **Обновить Central…** → **Продолжить** → причина → пароль → ждать 5 минут |
| Следить | **Updates** → **Развёртывания** |
| Остановить | **Развёртывания** → **Приостановить** или **Отменить ожидающие** |
| Вернуть назад | Программа: **Вернуть прежнюю**. Агент: **Вернуть прежнюю версию…** |

---

# Часть 4. Каждый следующий выпуск

Выпускать все шесть пакетов не нужно, только то, что изменилось.

## 1. Поменять номер версии

Номер меняется в двух местах. Если забыть одно, сборка остановится и напишет где.

| Что | `versions.toml`, раздел | И ещё в файле |
|---|---|---|
| Desktop | `[desktop.app]` | `CMakeLists.txt`: `project(Server VERSION 1.3.1 …` |
| Central | `[central.api]` | `installer/fastapi/version.py` |
| Agent | `[agent.core]` | `installer/sg_agent/__init__.py` |
| Установщик Windows | `[desktop.updater]` | больше нигде |

В `versions.toml` напишите также `changelog`: этот текст увидят люди. Для исправления безопасности поставьте `severity = "security"`.

В Central, если база **не** менялась: `migration = { schema_from = ["1.8.0"], schema_to = "1.8.0", class = "none", expected_minutes = 1 }`.

## 2. Выпустить

1. Коммит и `git push`.
2. Тег: `git tag desktop-v1.3.1`, затем `git push --tags`.
3. Собрать, шаг 9.
4. Подписать, шаг 10.
5. Загрузить на GitHub, шаг 11.
6. Подождать 5 минут, шаг 12.
7. Одобрить нужный поток, шаг 13. Номер будет следующий: `desktop-stable 2`. Папки `draft-…` и `signed-…` называйте по-новому, например `draft-desktop-2`.

Desktop у людей проверяет новые версии при запуске и каждые 6 часов.

## 3. Сначала пробная версия (советую)

1. Номер `1.3.1-beta.1` в `versions.toml`. Для Central и Agent такой же и во втором файле, в `CMakeLists.txt` остаётся `1.3.1`.
2. Тег `desktop-v1.3.1-beta.1`, подпись ключом `C:/sg-keys/beta-release.key.pem` без `--without-beta`.
3. После загрузки на GitHub Beta публикуется **сама**, без шага 13.
4. Получат её те, у кого в **Updates → Настройки** выбран канал Beta.
5. Когда всё хорошо, выпустите `1.3.1` и при подписи вместо `--without-beta` укажите `--beta dist/desktop-app-1.3.1-beta.1 --repo .`: программа покажет все отличия.

---

# Если что-то пошло не так

| Что видите | Что делать |
|---|---|
| `REJECTED` в `status` | Прочитать причину, исправить, выпустить **следующим** номером |
| Выпущена плохая версия | `sudo sg-controller revoke desktop-app-1.3.1 --reason "Ошибка входа"`, затем шаг 13. Потом исправленная версия с большим номером |
| `busy` у `sg-controller` | Controller сейчас работает, повторить через 10 секунд |
| `--version 3` при одобрении | Сделать `draft` заново, добавив `--version 3` |
| «Сервер обновлений давно не обновлялся» | Controller стоит больше 3 дней: `sudo systemctl start sg-controller` |
| Новый Desktop не запускается | Прежняя версия возвращается сама |
| Токен GitHub истёк | `sudo rm /etc/sg-controller/github.token`, затем снова команда установки из шага 3 |

# Не забывать

| Когда | Что |
|---|---|
| Раз в 5 месяцев | Шаг 13 для всех трёх потоков, даже без новых версий: подпись действует 180 дней |
| Раз в 10 месяцев | Продлить корень доверия: [README Controller](../updates/controller/README.md), раздел о новых ключах |
| Раз в год | Новый токен GitHub |
| Всегда | Флешки и пароли отдельно друг от друга. Копия папки `/var/lib/sg-controller` |

`sudo sg-controller status` сам предупреждает о сроках подписей.
