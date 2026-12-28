# Этап 8: управление Agent — отчёт

> Дата: 2026-12-28. Предыдущий этап: [access-control-stage7.md](access-control-stage7.md).

## Что сделано

Управление агентом идёт, как и раньше, через **ответ Central на heartbeat** агента (Central → агент), а установка и обновление — по SSH с Desktop. **Agent Relay v2 не затронут**: в его протоколе по-прежнему нет команд (решение D3), и команды через него не добавлялись.

| Файл | Что |
|---|---|
| `installer/fastapi/infrastructure_api.py` | `POST /api/v1/infrastructure/servers/{id}/agent/restart` — перезапуск по праву `agents.restart` (с 1.13.0 есть у Infrastructure/OT Administrator и Operator; `agents.configure` по-прежнему тоже позволяет); в пределах области и домена; аудит `agent.restart`. `POST .../agent/update` — одноразовый токен для обновления/переустановки агента по праву `agents.update` (опасное: у системных ролей, кроме Super Admin, его нет); аудит `agent.update`. В ответе об агенте — `can_restart`, `can_update` |
| `installer/fastapi/operation_policy.py` | обновление агента требует повторного ввода пароля (политика `agent.enroll`) |
| `super_admin/assets/agentcontrolpanel.*` | «Перезапустить агента» использует новый маршрут и доступна по `can_restart` (со старым Central — по `can_manage`, как раньше) |

Как и раньше, `agents.revoke` (отзыв агента) — только у Super Administrator через защищённую операцию.

## Тесты

| Набор | Результат |
|---|---|
| `installer/tests/test_agent_management.py` | 3 — Operator перезапускает, но не меняет настройки; права в ответе (`can_restart/can_manage/can_update`); перезапуск только в своей области и домене (IT-администратор не перезапускает OT-агента; Viewer — нет); обновление: у системных ролей нет, пользовательская роль с `agents.update` — только после повторного пароля и только в своей области; аудит |

## Ограничения

- Кнопка установки агента в окне сервера по-прежнему получает токен через `agents.enroll` (как в 1.12.0); маршрут `agent/update` — для клиентов и ролей, которым нужно именно обновление без права первичной регистрации.
