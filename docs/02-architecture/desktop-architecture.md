# Архитектура ServerGuard Desktop

Диаграмма: [05 — архитектура Desktop](diagrams/05-desktop.drawio). Подробно: [05-desktop/](../05-desktop/).

## Технологии

C++17, Qt 6.12 (Core, Gui, Widgets, Network; Test для тестов), libssh ≥ 0.10 (SSH и SFTP), OpenSSL 3 (AES-256-GCM, хеши), QtKeychain на Linux, Windows DPAPI на Windows, Windows WebAuthn API (`webauthn.h`) для ключей безопасности FIDO2 (`common/securitykeydevice.cpp`; на Linux — заглушка `securitykeydevice_unsupported.cpp`, ключи недоступны). Сборка CMake ≥ 3.21, пресеты, vcpkg на Windows. Исполняемый файл `Server` (`qt_add_executable(Server WIN32 ...)`).

## Слои

| Каталог | Роль | Ключевые классы |
|---|---|---|
| `main.cpp` | Журнал в `%TEMP%/serverguard_client.log` (2 МБ + `.old`), тема, язык, стартовое окно, проверка обновления | `fileLogHandler`, `StartWindow` |
| `auth/startup` | Первое окно: войти / установить Central / приглашение | `StartWindow` |
| `auth/login` | Вход | `LoginWindow` |
| `auth/registration` | Установка Central по SSH и создание Super Administrator | `RegistrationWindow`, `AdministratorWindow` |
| `auth/invitation` | Принятие приглашения, обязательная смена пароля | `InvitationWindow`, `ChangePasswordDialog` |
| `common/` | Сеть, сеанс, безопасное хранение, SSH, уведомления, тема, переводы | `ApiClient`, `AuthSession`, `SecureConfig`, `KeyProtector`, `AesGcm`, `certificatepinning.h`, `SshClient`, `SshIdentity`, `SshHostKey`, `SshAccess`, `NotificationCenter` |
| `super_admin/window` | Главное окно администратора | `MainWindow`, `OverviewController` |
| `super_admin/overview` | Overview: карточки серверов | `DashboardView`, `ServerCard` |
| `super_admin/events` | Журнал событий безопасности | `EventsView` |
| `super_admin/assets` | Серверы, сети, установка агента, порты, управление агентом | `AssetsView`, `InfrastructureManager`, функции установки `installagent.cpp`, `AgentControlPanel`, `PortsView`, `ServerDetailDialog` |
| `super_admin/map` | Карта соединений | `ConnectionMapView` |
| `super_admin/access` | Администраторы и права | `AdministratorManager`, `AdministratorsView` |
| `super_admin/operations` | Защищённые операции, ключи безопасности | `OperationsView`, `ProtectedOperationDialog`, `SecurityKeysView` |
| `super_admin/settings` | Почта компании | `EmailSettingsView` |
| `super_admin/updates` | Обновление программы, Central, агентов | `UpdatesDialog`, `ProgramUpdate`, `CentralAccessDialog` |
| `viewer/` | Отдельное окно роли Viewer | `ViewerWindow`, `InfrastructureView`, `ResponsibleView` |

Моделей Qt Model/View в отдельном слое нет: данные приходят JSON-ом из `ApiClient` и раскладываются в виджеты прямо во view-классах. Контроллер в явном виде один — `OverviewController`.

## Что через API, что через SSH

| Операция | Канал |
|---|---|
| Вход, сеансы, всё чтение и изменение данных инфраструктуры, агентов, событий, уведомлений, администраторов, операций | **API Central** (HTTPS) |
| Установка Central (загрузка `installer/`, запуск модулей, `setup_https.py`) | **SSH/SFTP** к будущему Central |
| Создание первого администратора (`server.py --register-stdin`) | **SSH** к Central |
| Обновление Central (загрузка файлов, `pip install`, `setup_https.py`, перезапуск службы) | **SSH** к Central |
| Установка и обновление агента (`installagent.cpp`) | **SSH/SFTP** к управляемому серверу; enrollment token предварительно получен **через API** |
| Добавление публичного ключа программы в `authorized_keys`, «sudo без пароля» | **SSH** |
| Обновление самой программы | `gh` (GitHub CLI) + проверка SHA-256 архива |

Desktop никогда не передаёт Central паролей SSH: `infrastructure_api.py` прямо говорит, что SSH-пароли не принимаются и не хранятся.
