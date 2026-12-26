# Уведомления

Диаграмма: [16 — система уведомлений](../02-architecture/diagrams/16-notifications.drawio). Код: `installer/fastapi/notifications.py`.

## Поток

```
security_events ──▶ обработчик (поток, каждые 3 с, по 200) ──▶ категория, уровень, группировка ──▶ notifications
                                                                                                    │
                     notification_recipients ◀── кто должен знать (роль, область, предпочтения) ◀──┘
                                    │
Desktop: POST /notifications/push ──┴──▶ notification_deliveries ──▶ показ ──▶ POST /notifications/push/confirm
```

1. Событие сначала записывается в `security_events` — перезапуск Central ничего не теряет.
2. Обработчик определяет категорию (`security`, `connections`, `servers`, `controllers`, `administration`, `system`; неизвестные типы от агента — `security`) и уровень (`low`, `medium`, `high`, `critical`).
3. Повторяющиеся события объединяются в одно уведомление (не дольше 24 часов в группе); повторный показ — только если уровень вырос.
4. Потерю сервера держат 30 секунд: она может оказаться частью потери его контроллера.
5. Получатели — администраторы с правом `view` на сервер, подходящими категориями и уровнем в личных настройках.
6. **Единственный канал — Desktop**: клиент опрашивает очередь и подтверждает показ. Неподтверждённое предлагается снова через 1, 5, 15, 60 минут (всего 5 попыток).

## События, которые создаёт сам Central

| Тип | Категория | Уровень | Источник |
|---|---|---|---|
| `disk_high`, `disk_critical`, `disk_ok` | servers | high / critical / — | телеметрия; пороги в политике (`disk_high` по умолчанию 90 %, `disk_critical` > `disk_high`) |
| `memory_high`, `memory_ok` | servers | medium / — | телеметрия; `memory_high` по умолчанию 95 % |
| `server_lost`, `server_back` | servers | | нет сигнала агента |
| `controller_lost`, `controller_replaced` | controllers | | карта соединений |
| `connection_warning`, `connection_restored`, `central_unreachable` | connections | | пересылка через соседей |
| `account_locked` | administration | high | вход |
| `agent_settings_changed` | | info / medium | изменение модулей агента |

## Настройки

- Глобальная политика — `PUT /api/v1/notifications/policy` (подтверждение паролем): уровни, пороги диска и памяти, часы тишины.
- Личные — `GET/PUT /api/v1/notifications/preferences`.
- Прочитано / подтверждено — `.../read`, `.../read-all`, `.../ack`. Подтверждение критичного сообщения Viewer запрещено (это действие того, кто разбирает тревогу).

## Почта

`mail_api.py` даёт Super Administrator настройку SMTP компании, проверку, тестовое письмо и **ручную** рассылку выбранным получателям. Автоматической отправки уведомлений по почте нет (📋).
