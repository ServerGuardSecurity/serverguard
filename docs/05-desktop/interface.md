# Интерфейс Desktop

Названия разделов — как в `super_admin/window/mainwindow.ui`.

| Раздел | Статус | Что делает | API |
|---|---|---|---|
| Стартовое окно | ✅ | Войти; установить Central; открыть приглашение; язык 🌐 | — |
| **Overview** | ✅ | Карточки серверов: состояние, память, диск, агент; Central | `/infrastructure/servers`, `/server/statistics`, `/server/network` |
| **Events** | ✅ | Журнал событий безопасности по страницам, уровни, источник («напрямую», «через посредника», «замечено Central», «от сервера, через соседей» с путём) | `/admin/events` |
| **Assets** | ✅ | Дерево дата-центр → зона → группа → сервер; создание; окно сервера: телеметрия, агент (модули, интервалы, перезапуск, отзыв), «Порты»; установка агента | `/infrastructure/*`, `/servers/{id}/agent`, `/servers/{id}/ports` |
| **Map** (Connection map) | ✅ | Дерево контроллеров, состояние связи, настройки карты и пересылки (порт 47600) | `/infrastructure/map*` |
| **Relay** (Резервная доставка) | ✅ | Agent Relay v2: серверы-узлы и их флаги, соседи и приоритеты, очереди, пропуски, ошибки; регистрация сервера по SSH, отзыв сертификата. Виден с правом `agents.view` | `/admin/relay/*`, `/agents/relay/register` |
| **Networks** (Network fabric) | 🟡 заглушка | Текст «WireGuard peers, zones, routes and connectivity health will appear here.» | — |
| **Access** | ✅ | Администраторы, приглашения, области доступа, сеансы | `/admin/administrators*`, `/admin/invitations`, `/admin/access-tree` |
| **Operations** | ✅ | Защищённые операции, вкладка «Security keys» | `/operations*`, `/security-keys*` |
| **Settings** | 🟡 | Вкладки General (сеансы, SSH-ключ программы), Email (если Central поддерживает); остальное — текст «Central configuration, notifications, retention and integrations will appear here.» | `/auth/sessions`, `/admin/mail/*` |
| **🔔 Messages** | ✅ | Центр уведомлений, счётчик непрочитанных, настройки | `/notifications*` |
| **Updates** | ✅ | Обновление программы (GitHub Releases через `gh`), Central, агентов | SSH, `gh` |
| **Sign out** | ✅ | Выход | `/auth/logout` |

Разделов «API» и «Security» в меню нет: события безопасности — раздел Events, ключи — вкладка Operations. Отдельного раздела «Console» нет: `ConsoleWindow` — окно вывода SSH-операций.
