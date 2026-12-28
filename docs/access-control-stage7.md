# Этап 7: SSH через Bastion и SSH-сертификаты Central — отчёт

> Дата: 2026-12-28. Предыдущий этап: [access-control-stage6.md](access-control-stage6.md).

## Как это устроено

```text
Desktop ──POST /ssh/sessions──────────▶ Central: маршрут (свой bastion сервера → bastion зоны → напрямую)
Desktop ──POST /ssh/certificates {открытые ключи}─▶ Central: решение decide() заново, подпись CA на ≤ 5 мин
Desktop ══SSH══▶ Bastion (ключ хоста: SshHostKey + отпечаток из Central; сертификат с permit-port-forwarding, без pty)
          └─direct-tcpip──▶ Server:22  ══ второе SSH-соединение внутри канала ══ (ключ хоста цели проверяется так же;
                                         сертификат с permit-pty, без переадресации)
```

- **Серверная проверка прав (В5).** sshd сервера доверяет ключу CA Central (`TrustedUserCAKeys`) и пускает пользователя `deploy` только с принципалом `sg-<server>-deploy` (`AuthorizedPrincipalsFile`). Central подписывает сертификат только после `decide()` и не дольше конца доступа и 5 минут. Сертификат для одного сервера на другом не работает — это проверено настоящим `sshd`.
- **Закрытые ключи не передаются.** На каждую сессию и каждый шаг (bastion, сервер) Desktop создаёт в памяти новый ключ ECDSA P-256 (`SshCertificate::generate`), отправляет только открытую часть, после входа ключ уничтожается. Ключ CA — файл root на Central (`/etc/serverguard/ssh-ca/ca.key`, создаёт `ssh_ca.py --init` из `setup_https.py`, как ключи Relay), в БД — только журнал выпущенных сертификатов.
- **SSH не идёт через Central и Relay**: bastion — SSH-сервер компании; он видит только зашифрованное второе соединение.
- Bastion не хранит секретов: адрес, порт, пользователь, ожидаемый отпечаток ключа хоста. Встроенный ProxyJump libssh не используется: он проверял бы ключ bastion по `known_hosts` в обход `SshHostKey`.

### Найдено: ошибка libssh 0.11.3

`ssh_pki_copy_cert_to_privkey` не прикрепляет сертификат к ключу **Ed25519** (в сборке с OpenSSL `ssh_key_cmp` считает сертификат и ключ разными; ECDSA и RSA — работают, проверено отдельной программой). Поэтому сертификаты выпускаются на одноразовые ключи ECDSA, а не на постоянный Ed25519-ключ программы. Это заодно безопаснее: украденный файл ничего не даёт, ключа на диске нет вообще.

## Что сделано

### Central (миграция 1.15.0)

| Файл | Что |
|---|---|
| `migration_1.15.0_ssh_bastions.sql` (+ `schema.sql`, `migrate.py`) | `ssh_bastions`; `servers.ssh_bastion_id`, `network_zones.ssh_bastion_id`; `ssh_sessions.bastion_id`, `certificate_serial`; `ssh_certificates` (серийный номер, принципалы, отпечаток ключа, срок; история — менять и удалять нельзя) |
| `ssh_ca.py` | CA: создание ключа (root, 0640, группа serverguard), подпись сертификатов (`cryptography`, без вызова `ssh-keygen`), принципалы, скрипт настройки сервера (`sshd -t` перед перезагрузкой) |
| `ssh_api.py` | маршрут через bastion в ответе на старт сессии; `POST /api/v1/ssh/certificates` (свой ключ на каждый шаг); `GET /api/v1/ssh/ca`; `GET /api/v1/ssh/ca/setup?server=&users=` (`ssh.connect.privileged` на сервере); `GET/POST/PATCH /api/v1/ssh/bastions`, `POST .../archive` (нельзя, пока используется), `PUT /api/v1/ssh/routes` (`ssh.bastions.manage` в области) |
| `setup_https.py` | `ensure_ssh_ca()` при установке и обновлении Central |

### Desktop

| Файл | Что |
|---|---|
| `common/ssh/sshjump.{h,cpp}` | Канал `direct-tcpip` на bastion + пара сокетов (socketpair; на Windows — пара через loopback) + поток, переносящий байты |
| `common/ssh/sshcertificate.{h,cpp}` | Одноразовый ключ ECDSA в памяти; прикрепление сертификата к ключу |
| `common/sshclient.{h,cpp}` | `setCertificate()` (сертификат пробуется первым), `setSocket()` (соединение поверх канала bastion; ключ хоста цели проверяется как обычно) |
| `common/ssh/rootshell.h` | `RootShell` вынесен без изменений из `installagent.cpp` — им пользуются установка агента и настройка доверия к CA |
| `common/ssh/sshsessionmanager.*` | сертификаты для каждого шага, маршрут через bastion с проверкой отпечатка, «Доверять сертификатам ServerGuard» (скрипт идёт в base64, выполняется через sudo, проверяется маркер) |
| `super_admin/access/bastionsview.*` | вкладка «Bastion-хосты»: список, создание/изменение/архив, «Маршрут SSH...» для зон и серверов |
| `super_admin/assets/serverdetaildialog.*` | кнопка «Доверять сертификатам ServerGuard...» (`ssh.connect.privileged`) |

## Тесты

| Набор | Результат |
|---|---|
| `installer/tests/test_ssh_bastions.py` | 8 — сертификат на 5 минут для одного сервера и логина (принципал, ключ, `permit-pty` без переадресации, серийный номер в журнале, аудит); нет сертификата без доступа, для чужой сессии, для RSA, для закрытой сессии; срок не дольше привязки; журнал сертификатов — история; скрипт настройки (только `ssh.connect.privileged`, недопустимое имя — 422); маршрут через bastion зоны (сертификат bastion: `permit-port-forwarding` без `permit-pty`), архив занятого bastion — отказ; кто управляет bastion-хостами; **настоящий `sshd`, доверяющий только CA Central**: свой сертификат — вход, сертификат для другого сервера — `Permission denied` |
| `tests/terminal_test.cpp` | + `throughABastion` (тестовый sshd как собственный bastion: shell через `SshJump`, `$SSH_CONNECTION` от 127.0.0.1) и `signInWithACertificate` (одноразовый ключ: без сертификата — отказ, чужой принципал — отказ, сертификат другого ключа не прикрепляется, свой — вход). 9/9 |
| `tests/access_test.cpp` | + проверка данных bastion. 12/12 |
| Весь набор Central | 588 пройдено, 21 падение — все из числа старых (было 23), новых нет |

Всё на локальном тестовом `sshd` (127.0.0.1, распакованный `openssh-server`, тестовый CA в scratchpad); реальные серверы не использовались.

## Ограничения

- Сервер начинает проверять сертификаты только после «Доверять сертификатам ServerGuard...». Ключи в `authorized_keys` при этом продолжают работать, пока их не удалят: полный переход на сертификаты — решение администратора (удалить ключи с сервера, «Настройки > SSH-ключ > Удалить с сервера»).
- Принципалы задаются на сервере для перечисленных при настройке пользователей; новый логин — повторить настройку.
- Сертификат нужен только для входа: уже открытую сессию закрывает heartbeat (этап 6).
