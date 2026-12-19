# Как проверить обновления самому

Все проверки идут на вашем компьютере. Рабочие серверы не нужны. Команды выполняйте в PowerShell в папке `D:\Server`, каждую отдельно.

Что **не** делать:

- не ставить этот код на рабочий Central и рабочие серверы;
- не входить из пробной программы в свой настоящий Central;
- не раздавать людям файлы из папки `build`: в них тестовые ключи.

| Проверка | Время | Состояние |
|---|---|---|
| 1. Подписи, сборка, Controller | 5 мин | Проходили |
| 2. Установщик Windows, автоматически | 5 мин | Проходили |
| 3. Установщик Windows, руками | 10 мин | Проходили |
| 4. Agent на стенде | 10 мин | Проходили |
| 5. Central и база | 10–20 мин | **Ещё ни разу не запускались** |
| 6. Страница Updates | 15 мин | **Ещё ни разу не открывалась** |

Ошибки вероятнее всего в проверках 5 и 6.

## Сначала: сборка

Нужна, если вы меняли код или удаляли папку `build`. Иначе переходите к проверке 1.

```powershell
$env:Path = "C:\Qt\Tools\mingw1310_64\bin;C:\Qt\6.12.0\mingw_64\bin;$env:Path"
```

```powershell
cmake --build build/updater --parallel 8
```

```powershell
cmake --build build/desktop --parallel 8
```

```powershell
cmake --install build/desktop --prefix build/demo-files
```

Если папки `build/updater` и `build/desktop` удалены, их нужно создать заново, команды в конце документа.

## 1. Подписи, сборка, Controller

```powershell
updates/.venv/Scripts/python -m unittest updates.tests.test_updates updates.tests.test_controller updates.tests.test_clients
```

**Должно быть:** `OK` в конце. Слова `skipped` быть не должно.

## 2. Установщик Windows, автоматически

```powershell
updates/.venv/Scripts/python -m unittest updates.tests.test_updater
```

**Должно быть:** `OK`, 10 тестов. Окна при этом не открываются.

## 3. Установщик Windows, руками

```powershell
updates/.venv/Scripts/python updates/tests/demo_updater.py
```

Программа ставится в `build/demo`, а не в Program Files, и разрешение Windows не спрашивает. Пробуйте пункты меню по порядку:

| Пункт | Что должно произойти |
|---|---|
| Запуск | Окно «Установить ServerGuard Central 1.3.0?», затем откроется программа |
| 1 | Доступна новая версия. Программа сама закроется и откроется снова |
| 2 | Сообщение «Новая версия не запустилась. Возвращена прежняя», прежняя версия открывается |
| 3 | «Подпись данных обновления неверна», версия не меняется |
| 4 | «Сервер обновлений недоступен» |
| 5 | Сообщение, что сервер обновлений давно не обновлялся |
| 6 | Вопрос «Вернуть версию…?», затем открывается прежняя |
| 7 | Программа открывается через Launcher |
| 0 | Всё закрывается |

Посмотрите также: понятны ли тексты, видна ли полоса загрузки, работает ли «Отмена».

## Стенд Linux

Для проверок 4–6 есть отдельная система `sg-stand` в WSL. Это не ваша Ubuntu, её можно ломать и удалить. Проверьте, что она отвечает:

```powershell
wsl -d sg-stand -- hostname
```

**Должно быть:** `sg-stand`. Предупреждение про `systemd user session` не важно.

## 4. Agent

Ставит настоящий агент 1.4.0, обновляет его, ломает и откатывает.

```powershell
wsl -d sg-stand -- bash -c "cd /mnt/d/Server && PYTHONDONTWRITEBYTECODE=1 /root/venv/bin/python updates/tests/stand_agent.py --this-machine-may-be-destroyed"
```

**Должно быть:** строки `ok` и в конце `AGENT STAND OK`. Две проверки молчат по 2 минуты: агент ждёт связи перед откатом.

## 5. Central и база

Сначала один раз скачайте библиотеки Python. Если команда пишет `is not empty`, они уже есть.

```powershell
updates/.venv/Scripts/python updates/build/make_lock.py --wheels build/wheels
```

```powershell
updates/.venv/Scripts/python -m pip download httpx2 -d build/testwheels --only-binary=:all: --python-version 3.12 --implementation cp --abi cp312 --abi abi3 --abi none --platform manylinux_2_28_x86_64
```

Скрипт создаёт на стенде тестового администратора PostgreSQL с известным паролем, поэтому на других системах он отказывается работать.

Только обновления:

```powershell
wsl -d sg-stand -- bash /mnt/d/Server/updates/tests/stand_central.sh tests tests.test_updates_api
```

Переход базы 1.6.0 → 1.8.0 и обратно, защищённые операции:

```powershell
wsl -d sg-stand -- bash /mnt/d/Server/updates/tests/stand_central.sh tests tests.test_protected_operations
```

Все тесты Central и Agent:

```powershell
wsl -d sg-stand -- bash /mnt/d/Server/updates/tests/stand_central.sh tests
```

**Должно быть:** `OK`. Если видите `FAILED` или `Traceback`, скопируйте весь текст и пришлите мне.

## 6. Страница Updates

В первом окне PowerShell запустите пробный Central:

```powershell
wsl -d sg-stand -- bash /mnt/d/Server/updates/tests/stand_central.sh desktop
```

Через минуту появится строка `READY https://127.0.0.1:58443 <длинный отпечаток>`. Окно не закрывайте.

Во втором окне PowerShell, подставив отпечаток из этой строки:

```powershell
build/desktop/operations_test.exe https://127.0.0.1:58443 ОТПЕЧАТОК --window
```

Откроется главное окно программы. Вход уже выполнен, пользователь `boss`, пароль для подтверждений `correct horse battery`. Ваши настоящие настройки эта программа не использует.

Проверьте раздел **Updates**:

1. **Обзор.** Для Central доступна 1.9.0, для агентов 1.6.0, есть описания.
2. **Серверы.** Фильтр по сети работает. Серверы с агентом 1.4.0 отметить нельзя, причина видна.
3. Отметьте **один** сервер, нажмите «Обновить отмеченные…». Спросит только пароль. На вкладке «Развёртывания» появится строка со состоянием «Ждёт связи»: настоящих агентов здесь нет, так и должно быть.
4. Отметьте **несколько** серверов. Нужны причина, пароль и ожидание 5 минут. Операция видна на странице Operations, там её можно отменить.
5. «Приостановить», «Продолжить», «Отменить ожидающие» спрашивают причину и пароль.
6. **Обновить Central…** показывает предупреждение о базе и перерыве, затем ту же защищённую операцию. Само обновление не начнётся.
7. **Настройки.** Сохранение требует пароль. Версия `latest` не принимается, `1.3.0` принимается.

Откройте и другие страницы: я менял главное окно, старое не должно было сломаться. Кнопки API больше нет.

Остановить пробный Central: `Ctrl+C` в первом окне.

## Что этим не проверяется

- Обновление самого Central: миграция, сбой, откат, восстановление из копии. Программа написана (`installer/central_updater`), испытания для неё ещё нет.
- Первая установка Central и Agent по SSH после моих изменений.
- Установка Desktop в Program Files с запросом Windows.
- Загрузка файлов для серверов с сервера обновлений (`--fetch-kit`).
- Настоящий GitHub и настоящий сервер обновлений.

Пока это не проверено, выпускать обновления нельзя.

## Что прислать, если что-то не так

Номер проверки, команду, весь текст из окна и снимок экрана, если дело в окне. Для Desktop ещё файл `%TEMP%\serverguard_client.log`.

## После проверок

```powershell
Remove-Item -Recurse -Force build/demo, build/demo-files
```

Удалить стенд целиком. Восстановить его нельзя, он ещё понадобится для проверки Central:

```powershell
wsl --unregister sg-stand
```

## Собрать с нуля

Библиотеки для установщика, один раз, около получаса:

```powershell
vcpkg/vcpkg.exe install openssl:x64-mingw-static-release miniz:x64-mingw-static-release --host-triplet=x64-mingw-static-release
```

Тестовые ключи:

```powershell
updates/.venv/Scripts/python -c "import sys,pathlib; sys.path.insert(0,'updates/tests'); import test_controller as t; t.make_trust(pathlib.Path('build/updater-trust'))"
```

Установщик, затем Desktop:

```powershell
cmake -S updates/desktop -B build/updater -G "MinGW Makefiles" -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_COMPILER=C:/Qt/Tools/mingw1310_64/bin/g++.exe -DSERVERGUARD_ROOT_JSON=D:/Server/build/updater-trust/1.root.json -DSERVERGUARD_UPDATER_VERSION=1.0.0 -DSERVERGUARD_UPDATER_TESTS=ON
```

```powershell
cmake -S . -B build/desktop -G "MinGW Makefiles" -DCMAKE_BUILD_TYPE=Release -DSERVERGUARD_TESTS=ON -DCMAKE_PREFIX_PATH=C:/Qt/6.12.0/mingw_64 -DCMAKE_CXX_COMPILER=C:/Qt/Tools/mingw1310_64/bin/g++.exe
```

После этого вернитесь к разделу «Сначала: сборка».
