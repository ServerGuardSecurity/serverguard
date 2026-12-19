# Update Controller

Находит релизы в источнике, проверяет их и публикует на сервере обновлений. Beta публикует сам. Stable публикуется только после подписи на компьютере без сети.

Работает на отдельном хосте, который не принимает соединений из интернета. Если он стоит дольше 3 дней, клиенты перестают ставить новые версии, но установленные программы работают.

## Команды

```bash
python -m sg_controller --config controller.toml <команда>
```

| Команда | Что делает |
|---|---|
| `run` | Работает постоянно, проверяет источники каждые 5 минут |
| `check` | Одна проверка |
| `status` | Релизы, причины отказов, сроки подписей |
| `publish` | Повторить отправку на сервер |
| `trust <папка>` | Принять `root` и `targets`, подписанные офлайн |
| `draft desktop-stable --out <папка>` | Подготовить Stable к подписи |
| `import-signed <папка>` | Опубликовать подписанный Stable |
| `revoke <release_id> --reason "…"` | Отозвать релиз |

Пока работает `run`, другие изменяющие команды могут ответить `busy`. Повторите через несколько секунд.

## Выпустить Stable

1. Создайте на GitHub черновик Release с тегом, добавьте `release.json`, `release.sig.json` и пакеты, затем опубликуйте черновик. Если опубликовать раньше файлов, Controller отклонит релиз.
2. Дождитесь состояния `AWAITING_SIGNATURE` в `status`.
3. `draft agent-stable --out draft`, перенесите папку на компьютер подписи.
4. На компьютере подписи:

   ```powershell
   py updates/signing/sg_sign.py approve draft --key E:/keys/stable.key.pem --trust trust --history E:/history --out signed
   ```

   Папка `history` хранится только там. По ней программа замечает подмену или пропажу прежних решений.
5. Верните папку `signed` и выполните `import-signed signed`.

Роль Stable нужно подписывать заново раз в 180 дней, даже если новых версий нет: те же шаги 3–5. `status` предупреждает за 30 дней.

Отозвать Stable: `revoke`, затем шаги 3–5. Beta отзывается сразу.

Отклонённый релиз повторно не проверяется. Исправление выпускайте новой версией.

## Новые ключи `root`, `stable` или `beta-release`

1. На компьютере подписи: `sg_sign.py init … --previous trust --out trust-new`, затем `sg_sign.py root` двумя прежними ключами `root`.
2. Если менялся ключ `stable`: для каждого опубликованного Stable выполните `draft … --trust trust-new` и `approve` новым ключом.
3. `trust trust-new --signed <папка> --signed <папка>`. Без подписанных заново Stable программа откажет.

Релизы, подписанные прежним ключом, из манифестов исчезнут. Выпустите их заново новой версией.

## Установка

Ещё не выполнялась. Нужны Ubuntu 24.04 или новее и готовые ключи ([KEY_CEREMONY.md](../signing/KEY_CEREMONY.md)).

```bash
sudo useradd --system --home-dir /var/lib/sg-controller --shell /usr/sbin/nologin sg-controller
sudo mkdir -p /opt/sg-controller /etc/sg-controller
sudo cp -r updates /opt/sg-controller/
sudo python3 -m venv /opt/sg-controller/venv
sudo /opt/sg-controller/venv/bin/pip install -r updates/requirements.txt
sudo cp updates/controller/controller.toml /etc/sg-controller/
sudo install -o root -g sg-controller -m 0640 online.key.pem publish.key known_hosts /etc/sg-controller/
systemd-ask-password "Passphrase:" | sudo systemd-creds encrypt --name=online-passphrase - /etc/sg-controller/online-passphrase.cred
systemd-ask-password "GitHub token:" | sudo systemd-creds encrypt --name=github-token - /etc/sg-controller/github-token.cred
sudo cp updates/controller/sg-controller.service /etc/systemd/system/
sudo systemctl enable --now sg-controller
```

- Токен GitHub: fine-grained, один репозиторий, право `Contents: Read-only`.
- `ssh` не принимает ключ, который может читать группа. Поэтому `publish.key` принадлежит `sg-controller` с правами `0600`: `sudo chown sg-controller /etc/sg-controller/publish.key && sudo chmod 600 /etc/sg-controller/publish.key`.
- Команды вручную запускайте от имени службы: `sudo systemd-run --pty --uid=sg-controller -p LoadCredentialEncrypted=online-passphrase:/etc/sg-controller/online-passphrase.cred -p LoadCredentialEncrypted=github-token:/etc/sg-controller/github-token.cred …` и укажите в `controller.toml` путь из `$CREDENTIALS_DIRECTORY`. Удобную обёртку добавит Этап 4 вместе с настройкой сервера.
- Делайте копию `/var/lib/sg-controller`. Если вернуть старую копию, сервер обновлений откажет: версии не могут уменьшаться.

## На сервере обновлений

Controller подключается по SSH ключом, которому разрешена одна программа [sg_receive.py](../server/sg_receive.py). Она не перезаписывает опубликованные файлы, проверяет, что состояние полное и версии не уменьшились, и открывает новую версию последним шагом. Настройка сервера: Этап 4.
