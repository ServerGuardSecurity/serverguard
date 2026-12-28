# Установка агента

Диаграмма: [18 — развёртывание агента](../02-architecture/diagrams/18-agent-deployment.png).

## Требования к серверу

| Что | Значение |
|---|---|
| ОС | Linux с systemd и journald; проверено на Ubuntu Server 24.04 |
| Python | 3.10+ по заявлению агента (`serverguard_agent.py`); на Ubuntu 24.04 — 3.12 |
| Права | root или пользователь с sudo |
| Сеть | исходящий TCP 8000 к Central; входящий TCP 22 от Desktop на время установки; TCP 51821 между серверами только на узлах relay v2 |
| Утилиты | `journalctl` (модуль `security.ssh_logins`), `ping` (модуль `connections`) |
| Зависимости Python | нет: только стандартная библиотека |

## Установка из Desktop ✅

Assets → сервер → **установить агента** (`super_admin/window/mainwindow.cpp`, `super_admin/assets/installagent.cpp`):

1. Desktop запрашивает у Central enrollment token: `POST /api/v1/infrastructure/servers/{id}/enrollment` (право `operate`, подтверждение паролем). Токен действует 30 минут.
2. Подключается по SSH к `management_url`/`management_port` от `management_username`: ключом программы Ed25519 или выбранным для сервера ключом/паролем; ключ хоста сверяется с сохранённым.
3. По SFTP загружает файлы во временный каталог SSH-пользователя (доступен только ему — там enrollment token).
4. Выполняет через `sudo` (или напрямую, если `id -u` = 0) установочный сценарий:

```sh
install -d -m 0755 /usr/local/lib/sg_agent
# ... файлы пакета sg_agent
install -o root -g root -m 0755 "$stage/serverguard_agent.py" /usr/local/lib/serverguard_agent.py
install -d -m 0750 /etc/serverguard-agent
[ -f "$stage/config.json" ] && install -o root -g root -m 0600 "$stage/config.json" /etc/serverguard-agent/config.json
install -o root -g root -m 0644 "$stage/serverguard-agent.service" /etc/systemd/system/serverguard-agent.service
```

Затем отдельными шагами `[5/5]`: `systemctl daemon-reload`, `systemctl enable serverguard-agent.service`, `systemctl restart serverguard-agent.service` (именно restart, чтобы переустановка запустила новый код).


5. Проверяет содержимое загруженных файлов (`sftpContentEquals`).

Создаваемый `config.json`:

```json
{
  "central_api_url": "https://<central>:8000",
  "enrollment_token": "<одноразовый>",
  "interval_seconds": 5,
  "certificate_sha256": "<sha256 текущего сертификата, нижний регистр>",
  "certificate_sha256_next": "<если объявлен следующий>"
}
```

Файл службы `serverguard-agent.service`:

```ini
[Unit]
Description=ServerGuard telemetry agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 /usr/local/lib/serverguard_agent.py
Restart=always
RestartSec=5
User=root
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
```

(Дословно из `installagent.cpp`.)

6. Опционально Desktop предлагает «sudo без пароля»: дальше на этот сервер входить только ключом.

## Переустановка и обновление ✅

Updates → **Обновить отмеченные**: те же шаги без нового `config.json` (если он уже есть — существующий сохраняется, токен агента не теряется). `modules.json` переживает переустановку. После переустановки «с нуля» (сервер переустановлен) Central восстанавливает модули и интервалы из последнего отчёта (`exchange_agent_state`, `configuration_version == 0`).

## Удаление 🟡

Отдельной кнопки удаления агента с сервера в Desktop нет; есть **отзыв** агента в Central (FIDO2). Вручную на сервере:

```bash
sudo systemctl disable --now serverguard-agent
sudo rm -f /etc/systemd/system/serverguard-agent.service /usr/local/lib/serverguard_agent.py
sudo rm -rf --one-file-system /usr/local/lib/sg_agent /etc/serverguard-agent /var/lib/serverguard-agent
sudo systemctl daemon-reload
```

Лаборатория делает то же кнопкой «Удалить агента» (`serverguard-lab/sglab/agent.py`, `uninstall`). Запись сервера в Central при этом остаётся.
