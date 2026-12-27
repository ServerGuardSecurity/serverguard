# Неполадки агента

Журнал: `sudo journalctl -u serverguard-agent -f`. Подробнее: `SERVERGUARD_AGENT_LOG_LEVEL=DEBUG`.

| Признак в журнале | Причина | Решение |
|---|---|---|
| `Enrollment token is invalid or expired` | Прошло больше 30 минут или токен уже использован | Переустановить агента из Desktop (выдаст новый токен) |
| `The certificate of Central has an unknown fingerprint` | Сертификат Central заменён без объявления или `config.json` с другим отпечатком | Проверить `certificate.py status` на Central; переустановить агента |
| `central_api_url has to start with https://` | Ошибка в `config.json` | Исправить адрес |
| `certificate_sha256 in config.json is damaged` | Отпечаток не 64 hex | Исправить или переустановить |
| `Agent token is invalid or revoked` (401) | Агент отозван или запись удалена | Новый enrollment и переустановка |
| `<модуль> failed: ...` | Ошибка модуля; остальные работают | Текст виден также в Desktop (модуль с ошибкой) |
| `journalctl exited with code ...` | Нет journald или прав | `security.ssh_logins` работает только с journald |
| `Unknown SERVERGUARD_AGENT_LOG_LEVEL=...` | Неверный уровень | `DEBUG/INFO/WARNING/ERROR` |
| Служба `active`, но Central «не на связи» | Нет сети к TCP 8000, неверный адрес | `curl -vk https://<central>:8000/health` с сервера |
| `systemctl stop` не останавливает агента, в журнале `Failed to kill main process: Permission denied` | **Только в контейнерах Incus на Ubuntu 26.04** (AppArmor) | [06-laboratory/troubleshooting.md](../06-laboratory/troubleshooting.md) |

## Проверка вручную

```bash
sudo systemctl status serverguard-agent --no-pager
sudo python3 /usr/local/lib/serverguard_agent.py --version
sudo python3 /usr/local/lib/serverguard_agent.py modules
sudo python3 -c "import json;c=json.load(open('/etc/serverguard-agent/config.json'));print(c['central_api_url'], 'enrolled' if c.get('agent_token') else 'not enrolled')"
sudo python3 /usr/local/lib/serverguard_agent.py queue   # события, ждущие Central (у агентов без этой команды — /var/lib/serverguard-agent/events.json)
```

Не выводите `config.json` целиком: в нём `agent_token`.
