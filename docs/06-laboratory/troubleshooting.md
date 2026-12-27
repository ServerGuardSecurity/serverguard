# Неполадки лаборатории

| Признак | Причина | Решение |
|---|---|---|
| `systemctl stop/restart` в контейнере не завершает процесс; агент «на связи» после остановки; два процесса агента | AppArmor Ubuntu 26.04 ([incus-architecture.md](incus-architecture.md#apparmor-на-ubuntu-2604)) | Исправлено 27.12.2026 скриптом `serverguard-lab/scripts/04-apparmor-signals.sh`. Если повторилось — запустить его снова (sudo, `yes`) и перезапустить контейнер |
| Агент остановлен, а Desktop показывает «на связи» до 90 с | `AGENT_ONLINE_SECONDS = 90` на Central | Подождать. Лаборатория показывает состояние службы сразу |
| «ENOSPC guard: …» при создании или запуске | На `/` мало места с учётом роста пула | Освободить место или уменьшить `host_disk_reserve_gib` осознанно |
| «at most 3 servers may run at once» | `max_running` | Остановить другой сервер или изменить в Settings |
| «host has N MiB available …» | Мало свободной RAM на хосте | Закрыть программы, остановить сервер |
| «pool sglab: … does not fit» | Сумма квот больше пула | Удалить сервер или уменьшить квоты |
| Desktop: «ключ хоста изменился» | Сервер удалён и создан заново с тем же IP | Сброс сохраняет ключ; при новом создании — убрать старый ключ в Desktop |
| `df /` в контейнере показывает 20G | btrfs не показывает квоту в `df` | Реальная квота — в лаборатории, колонка «Диск» |
| Нет IP после запуска | dnsmasq не запущен | `ip -br a show sglab0`; `systemctl status incus` (нужен sudo) |
| Интерфейс: 401/403 | Нет токена или чужой Host/Origin | Открывать через `bin/sglab-ui` (ссылка с токеном) |
| `Use of low-level config "limits.memory.swap" … is forbidden` | Ограничения проекта | Ожидаемо, swap не ограничивается |
| Сертификат Incus не принят | `data/incus-client.*` удалены или сертификат отозван | Повторить `scripts/03-finish-init.sh` |

## Где смотреть

| | |
|---|---|
| Журнал операций лаборатории | Logs в интерфейсе (в памяти процесса интерфейса, последние 300 записей; пропадает при остановке интерфейса) |
| Журнал интерфейса (stdout/stderr) | `serverguard-lab/data/ui.log` |
| Журнал агента | Agent Management → «Журнал» или `journalctl -u serverguard-agent` внутри |
| Incus | `sudo journalctl -u incus` (нужен sudo) |
| Отказы AppArmor | `sudo journalctl -k | grep apparmor=\"DENIED\"` |

## Полная очистка лаборатории

Удалить все серверы в интерфейсе. Удаление пула, сети и проекта Incus (не автоматизировано, требует sudo и меняет хост — выполнять осознанно):

```bash
sudo incus project delete sglab        # после удаления всех экземпляров и образов проекта
sudo incus network delete sglab0
sudo incus storage delete sglab        # удаляет /var/lib/incus/disks/sglab.img
```
