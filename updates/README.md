# Выпуск обновлений ServerGuard

Готовы Этап 2 (сборка, проверка, подпись) и Этап 3 (Controller). Сервера обновлений и установки на компьютеры пока нет. Полный проект: [UPDATE_SYSTEM_ARCHITECTURE.md](../docs/UPDATE_SYSTEM_ARCHITECTURE.md).

| Папка | Назначение |
|---|---|
| `common/sg_trust` | Проверка релизов, манифестов, подписей и архивов |
| `common/testdata` | Примеры, которые обязаны пройти все реализации, включая будущие на C++ и в Agent |
| `build` | Сборка пакетов |
| `signing` | Создание ключей, подпись, одобрение Stable |
| `controller` | [Controller](controller/README.md): поиск, проверка и публикация |
| `server` | Приём файлов на сервере обновлений |
| `tests` | Тесты |

Нужны git и Python 3.12 или новее с отдельным окружением:

```powershell
py -m venv updates/.venv; updates/.venv/Scripts/python -m pip install -r updates/requirements.txt
```

Ниже `py` означает `updates/.venv/Scripts/python`.

## Выпустить версию

1. Измените версию и описание в `versions.toml` и версию в исходниках компонента. Если они расходятся, сборка остановится.
2. Сделайте коммит и тег: `desktop-v1.3.0-beta.1`, `central-v1.8.0`, `agent-v1.5.0`.
3. Соберите пакет:

   ```powershell
   py updates/build/build_release.py agent.core --tag agent-v1.5.0-beta.1
   ```

   Для Desktop добавьте `--qt C:/Qt/6.12.0/mingw_64 --mingw C:/Qt/Tools/mingw1310_64`.
4. Подпишите Beta:

   ```powershell
   py updates/signing/sg_sign.py release dist/agent-core-1.5.0-beta.1 --key E:/keys/beta-release.key.pem --trust trust
   ```

5. Для Stable повторите шаги с версией без `-beta`. Подписывайте на компьютере без сети ключом `stable` и добавьте `--beta <папка подписанной Beta> --repo <папка проекта>`: программа покажет все отличия.
6. Загрузите файлы из `dist/<релиз>` в GitHub Release с этим тегом. Дальше работает [Controller](controller/README.md).

Пакет собирается из коммита с тегом, незакоммиченные файлы в него не попадают. Для пробы есть `--dev`: он берёт рабочую папку, но такую сборку нельзя подписать.

Одинаковые байты получаются при одинаковых Python, Qt, MinGW и vcpkg. Записывайте их версии при выпуске.

## Чего пока нет

- **Выпуск Central** остановится: нужны `installer/fastapi/requirements.lock` с хешами и папка пакетов Python (`--wheels`). Они появятся на Этапе 7. Проба `--dev` работает.
- **Отдельные модули Agent** нельзя выпустить, пока в Agent нет `MODULE_API`, а в модулях `VERSION` (Этап 6).
- **Пакет Desktop** всё ещё содержит `installer/`: без него не работает установка серверов по SSH. После Этапа 6 поставьте `bundled_installer = false`.

## Тесты

```powershell
updates/.venv/Scripts/python -m unittest discover -s updates/tests
```
