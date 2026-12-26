# Разработка

Мои рабочие заметки по ведению репозитория.

- [Выпуск новой версии](release.md)
- [Сборка Desktop](../05-desktop/build.md) и [языки](../05-desktop/languages.md)
- [Запуск тестов и проверок качества](../08-testing/running-tests.md)

## Структура папок

| Папка | Содержимое |
| --- | --- |
| `super_admin/` | Окно администратора. Открывается для всех ролей, кроме Viewer |
| `super_admin/window/` | Само окно, меню и загрузка данных |
| `super_admin/overview/` | Страница Overview: карточки серверов |
| `super_admin/events/` | Страница Events: журнал событий |
| `super_admin/assets/` | Страница Assets: серверы, сети, установка и управление агентом |
| `super_admin/map/` | Страница Map: карта соединений |
| `super_admin/access/` | Страница Access: управление администраторами |
| `super_admin/updates/` | Окно Updates: обновление программы, Central и агентов |
| `super_admin/operations/` | Страница Operations: защищённые операции и ключи безопасности |
| `viewer/` | Окно роли Viewer |
| `auth/` | Стартовое окно, вход, первая регистрация, приглашения |
| `common/` | Код, общий для всех окон: запросы к Central, сеанс, защищённая конфигурация, проверка сертификата и ключей SSH |
| `common/notifications/` | Центр уведомлений: список, настройки, сообщения Windows |
| `installer/fastapi/` | Центральный API и скрипт его установки |
| `installer/modules/` | Настройка системы, PostgreSQL и WireGuard |
| `installer/serverguard_agent.py` | Агент для управляемых серверов (запускаемый файл) |
| `installer/sg_agent/` | Ядро агента и его модули |
| `serverguard-lab/` | **Отдельная программа** ServerGuard Agent Lab: тестовые мини-серверы Ubuntu (контейнеры Incus) для проверки агентов. Не входит в сборку ServerGuard, см. [её README](../../serverguard-lab/README.md) |

## Секреты

Пароли, ключи, сертификаты и файлы `.env` в репозиторий не добавляются.
