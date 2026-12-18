#include "mainwindow.h"
#include "ui_mainwindow.h"
#include "common/consolewindow.h"
#include "super_admin/assets/serverdetaildialog.h"
#include "super_admin/map/connectionmapview.h"
#include "super_admin/overview/dashboardview.h"
#include "super_admin/overview/mainserverdialog.h"
#include "overviewcontroller.h"
#include "common/uistrings.h"
#include "common/apiclient.h"
#include "common/authsession.h"
#include "common/certificatepinning.h"
#include "common/installerpath.h"
#include "common/sessionsview.h"
#include "common/sshhostkey.h"
#include "super_admin/events/eventsview.h"
#include "common/notifications/notificationsview.h"
#include "common/notifications/notificationcenter.h"
#include "super_admin/assets/InfrastructureManager.h"
#include "super_admin/assets/assetsview.h"
#include "super_admin/assets/installagent.h"
#include "super_admin/access/administratormanager.h"
#include "super_admin/operations/operationsview.h"
#include "super_admin/operations/securitykeysview.h"

#include <libssh/libssh.h>
#include <libssh/sftp.h>

#include <fcntl.h>
#include <QPointer>
#include <QCoreApplication>
#include <QDebug>
#include <QDir>
#include <QElapsedTimer>
#include <QEvent>
#include <QFile>
#include <QFileInfo>
#include <QHeaderView>
#include <QInputDialog>
#include <QJsonObject>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QTabWidget>
#include <QThread>
#include <QTimer>
#include <QTreeWidget>
#include <QTreeWidgetItem>
#include <QUrl>
#include <QVariant>

namespace
{

// The session must not close the window while a server is being changed.
class Busy
{
public:
    explicit Busy(QWidget* window) : window_(window) { window_->setProperty("busy", true); }
    ~Busy() { if (window_) window_->setProperty("busy", false); }
    Busy(const Busy&) = delete;
    Busy& operator=(const Busy&) = delete;

private:
    QPointer<QWidget> window_;
};

class SshConnection
{
public:
    SshConnection() : session_(ssh_new()) {}

    ~SshConnection()
    {
        if (!session_)
            return;
        if (connected_)
            ssh_disconnect(session_);
        ssh_free(session_);
    }

    SshConnection(const SshConnection&) = delete;
    SshConnection& operator=(const SshConnection&) = delete;

    bool open(const QString& host, unsigned int port, const QString& user,
              const QString& password, QString& error)
    {
        if (!session_)
        {
            error = "Could not initialize SSH.";
            return false;
        }

        const QByteArray hostBytes = host.toUtf8();
        const QByteArray userBytes = user.toUtf8();
        ssh_options_set(session_, SSH_OPTIONS_HOST, hostBytes.constData());
        ssh_options_set(session_, SSH_OPTIONS_USER, userBytes.constData());
        ssh_options_set(session_, SSH_OPTIONS_PORT, &port);

        if (!SshHostKey::connectVerified(session_, host, port, error))
            return false;
        connected_ = true;

        QByteArray passwordBytes = password.toUtf8();
        const int authenticated = ssh_userauth_password(session_, nullptr, passwordBytes.constData());
        passwordBytes.fill('\0');
        if (authenticated != SSH_AUTH_SUCCESS)
        {
            error = lastError();
            return false;
        }
        return true;
    }

    ssh_session get() const { return session_; }

    QString lastError() const { return QString::fromUtf8(ssh_get_error(session_)); }

    bool exec(const QByteArray& command, QString& output, int timeoutMs, int* exitCode, QString& error)
    {
        ssh_channel channel = ssh_channel_new(session_);
        if (!channel || ssh_channel_open_session(channel) != SSH_OK)
        {
            error = "Could not open SSH command channel.";
            if (channel)
                ssh_channel_free(channel);
            return false;
        }

        if (ssh_channel_request_exec(channel, command.constData()) != SSH_OK)
        {
            error = lastError();
            ssh_channel_close(channel);
            ssh_channel_free(channel);
            return false;
        }

        char buffer[4096];
        QElapsedTimer timer;
        timer.start();
        bool timedOut = false;

        while (!ssh_channel_is_eof(channel))
        {
            if (timer.elapsed() > timeoutMs)
            {
                timedOut = true;
                break;
            }

            const int out = ssh_channel_read_nonblocking(channel, buffer, sizeof(buffer), 0);
            if (out > 0)
                output += QString::fromUtf8(buffer, out);

            const int err = ssh_channel_read_nonblocking(channel, buffer, sizeof(buffer), 1);
            if (err > 0)
                output += QString::fromUtf8(buffer, err);

            if (out == SSH_ERROR || err == SSH_ERROR)
                break;
            if (out <= 0 && err <= 0)
                QThread::msleep(25);
            QCoreApplication::processEvents();
        }

        if (exitCode)
            *exitCode = timedOut ? -1 : ssh_channel_get_exit_status(channel);

        ssh_channel_close(channel);
        ssh_channel_free(channel);

        if (timedOut)
        {
            error = "Command timeout";
            return false;
        }
        return true;
    }

private:
    ssh_session session_ = nullptr;
    bool connected_ = false;
};

struct SftpHandle
{
    sftp_session session;

    explicit SftpHandle(ssh_session ssh) : session(sftp_new(ssh)) {}

    ~SftpHandle()
    {
        if (session)
            sftp_free(session);
    }

    SftpHandle(const SftpHandle&) = delete;
    SftpHandle& operator=(const SftpHandle&) = delete;

    bool init() { return session && sftp_init(session) == SSH_OK; }
};

bool sftpEnsureDir(sftp_session sftp, const QString& path, int mode, QString& error)
{
    const QByteArray bytes = path.toUtf8();

    if (sftp_attributes attributes = sftp_stat(sftp, bytes.constData()))
    {
        const bool isDir = attributes->type == SSH_FILEXFER_TYPE_DIRECTORY;
        sftp_attributes_free(attributes);
        if (!isDir)
        {
            error = "Remote path is not a directory: " + path;
            return false;
        }
        return true;
    }

    if (sftp_mkdir(sftp, bytes.constData(), static_cast<mode_t>(mode)) != SSH_OK)
    {
        error = "Could not create remote directory: " + path;
        return false;
    }
    return true;
}

bool sftpWrite(sftp_session sftp, const QString& remotePath, const QByteArray& data,
               int mode, QString& error)
{
    const QByteArray path = remotePath.toUtf8();
    sftp_file file = sftp_open(sftp, path.constData(), O_WRONLY | O_CREAT | O_TRUNC,
                               static_cast<mode_t>(mode));
    if (!file)
    {
        error = "Could not open remote file: " + remotePath;
        return false;
    }

    qint64 offset = 0;
    while (offset < data.size())
    {
        const ssize_t written = sftp_write(file, data.constData() + offset,
                                           static_cast<size_t>(data.size() - offset));
        if (written <= 0)
        {
            sftp_close(file);
            error = "Could not upload remote file: " + remotePath;
            return false;
        }
        offset += written;
    }

    sftp_close(file);
    return true;
}

bool sftpContentEquals(sftp_session sftp, const QString& remotePath, const QByteArray& expected)
{
    const QByteArray path = remotePath.toUtf8();
    sftp_file file = sftp_open(sftp, path.constData(), O_RDONLY, 0);
    if (!file)
        return false;

    QByteArray actual;
    char buffer[4096];
    int bytes = 0;
    while ((bytes = static_cast<int>(sftp_read(file, buffer, sizeof(buffer)))) > 0)
        actual.append(buffer, bytes);

    sftp_close(file);
    return actual == expected;
}

bool uploadDirectory(sftp_session sftp, const QString& localDir, const QString& remoteDir,
                     QString& error)
{
    if (!sftpEnsureDir(sftp, remoteDir, 0755, error))
        return false;

    const QFileInfoList entries = QDir(localDir).entryInfoList(
        QDir::NoDotAndDotDot | QDir::AllEntries, QDir::DirsFirst | QDir::Name);

    for (const QFileInfo& entry : entries)
    {
        const QString remotePath = remoteDir + "/" + entry.fileName();

        if (entry.isDir())
        {
            if (!uploadDirectory(sftp, entry.absoluteFilePath(), remotePath, error))
                return false;
            continue;
        }

        QFile source(entry.absoluteFilePath());
        if (!source.open(QIODevice::ReadOnly))
        {
            error = "Could not open local file: " + entry.absoluteFilePath();
            return false;
        }

        if (!sftpWrite(sftp, remotePath, source.readAll(), 0644, error))
            return false;
        QCoreApplication::processEvents();
    }
    return true;
}

}

MainWindow::MainWindow(
    const CentralConfig& config,
    const QString& usernameText,
    const QString& sshHostValue,
    unsigned int sshPortValue,
    const QString& sshUsernameValue,
    QWidget* parent)
    : QMainWindow(parent),
    ui(new Ui::MainWindow),
    username(usernameText),
    apiBaseUrl(config.apiBaseUrl),
    trustedFingerprints(config.trusted()),
    sshHost(sshHostValue),
    sshPort(sshPortValue),
    sshUsername(sshUsernameValue)
{
    setupUi();

    overviewController->start();

    notificationCenter_ = new NotificationCenter(
        apiBaseUrl, trustedFingerprints, this, this);

    connect(notificationCenter_, &NotificationCenter::unreadCountChanged,
            this, &MainWindow::updateNotificationsButton);
    connect(notificationCenter_, &NotificationCenter::openRequested, this, [this](const QString& id)
            {
                showNormal();
                activateWindow();
                openNotifications();
                notificationsDialog_->openNotification(id);
            });

    notificationCenter_->start();
}

MainWindow::~MainWindow()
{
    delete ui;
}

void MainWindow::setupUi()
{
    ui->setupUi(this);

    infrastructureManager = new InfrastructureManager(this);
    administratorManager = new AdministratorManager(infrastructureManager, this, this);
    notificationsButton_ = ui->notificationsButton;

    auto* assetsView = new AssetsView(infrastructureManager, ui->assetsPage);
    ui->assetsPageLayout->addWidget(assetsView);
    infrastructureTree = assetsView->tree();
    infrastructureTree->viewport()->installEventFilter(this);
    infrastructureManager->onTreeLoaded = [assetsView]() { assetsView->treeChanged(); };
    connect(assetsView, &AssetsView::serverOpenRequested, this, &MainWindow::openServerItem);

    overviewController = new OverviewController(
        apiBaseUrl, trustedFingerprints, username, this);

    dashboard_ = new DashboardView(ui->overviewPage);
    ui->overviewLayout->addWidget(dashboard_, 1);

    connect(overviewController, &OverviewController::mainServerChanged,
            dashboard_, &DashboardView::setMainServer);
    connect(overviewController, &OverviewController::managedServersChanged,
            dashboard_, &DashboardView::setManagedServers);
    connect(overviewController, &OverviewController::connectionChanged,
            dashboard_, &DashboardView::setConnection);
    connect(overviewController, &OverviewController::statusChanged,
            dashboard_, &DashboardView::setStatus);
    connect(overviewController, &OverviewController::errorRaised,
            this, &MainWindow::showError);
    connect(dashboard_, &DashboardView::mainServerRequested,
            this, &MainWindow::openMainServerDetails);
    connect(dashboard_, &DashboardView::managedServerDetailsRequested,
            this, &MainWindow::openManagedServerDetails);
    connect(dashboard_, &DashboardView::refreshRequested,
            overviewController, &OverviewController::refreshNow);

    connect(ui->logoutButton, &QPushButton::clicked, this, &MainWindow::logout);
    connect(ui->downloadsApiButton, &QPushButton::clicked, this, &MainWindow::downloadApi);
    connect(ui->notificationsButton, &QPushButton::clicked, this, &MainWindow::openNotifications);

    ui->accessPageLayout->addWidget(administratorManager->createView(ui->accessPage));

    InfrastructureManager* manager = infrastructureManager;

    eventsView_ = new EventsView(apiBaseUrl, trustedFingerprints, ui->eventsPage);
    ui->eventsPageLayout->addWidget(eventsView_);

    connect(ui->eventsButton, &QPushButton::clicked, eventsView_, &EventsView::reload);

    auto* connectionMap = new ConnectionMapView(
        [manager](const QString& method, const QString& path, const QJsonObject& payload,
                  const ConnectionMapView::Callback& callback)
        {
            manager->apiRequest(method, path,
                                [callback](const InfrastructureManager::ApiResult& result)
                                {
                                    callback({result.ok, result.statusCode, result.object, result.error});
                                },
                                payload);
        },
        QUrl(apiBaseUrl).host(), ui->mapPage);
    ui->mapPageLayout->addWidget(connectionMap, 1);

    auto* operations = new OperationsView(manager->api());
    operations->onExecuted = [this]()
    {
        infrastructureManager->refreshInfrastructureView();
        administratorManager->refreshAdministrators();
    };
    auto* operationTabs = new QTabWidget(ui->operationsPage);
    operationTabs->addTab(operations, "Операции"_s);
    const int keysTab = operationTabs->addTab(new SecurityKeysView(manager->api()), "Ключи безопасности"_s);
    operationTabs->setTabVisible(keysTab, false);
    // Keys are not required yet. The page appears once Central can register them.
    connect(ui->operationsButton, &QPushButton::clicked, operationTabs, [manager, operationTabs, keysTab]()
            {
                manager->api()->request("GET", "/api/v1/security-keys"_s,
                                        [tabs = QPointer<QTabWidget>(operationTabs), keysTab](const ApiClient::Response& response)
                                        {
                                            if (tabs && response.ok)
                                                tabs->setTabVisible(keysTab, response.object.value("available"_s).toBool());
                                        });
            });
    ui->operationsPageLayout->addWidget(operationTabs);

    ui->settingsPageText->setText(
        "Компьютеры, на которых выполнен вход под вашей учётной записью. "
        "Если вы не узнаёте сеанс, завершите его и смените пароль."_s);
    delete ui->settingsPageLayout->takeAt(ui->settingsPageLayout->indexOf(ui->settingsPageSpacer));
    ui->settingsPageLayout->addWidget(
        new SessionsView(new ApiClient(apiBaseUrl, trustedFingerprints, this),
                         "/api/v1/auth/sessions"_s, ui->settingsPage), 1);

    connectNavigation();

    QTimer::singleShot(0, this, [manager]() { manager->refreshInfrastructureView(); });
}

void MainWindow::connectNavigation()
{
    struct Entry { QPushButton* button; QWidget* page; };

    const Entry entries[] = {
                              {ui->dashboardButton, ui->overviewPage},
                              {ui->eventsButton, ui->eventsPage},
                              {ui->assetsButton, ui->assetsPage},
                              {ui->networkButton, ui->networkPage},
                              {ui->mapButton, ui->mapPage},
                              {ui->accessButton, ui->accessPage},
                              {ui->operationsButton, ui->operationsPage},
                              {ui->settingsButton, ui->settingsPage},
                              };

    for (const Entry& entry : entries)
    {
        QWidget* page = entry.page;
        connect(entry.button, &QPushButton::clicked, this,
                [this, page]() { ui->contentStack->setCurrentWidget(page); });
    }
}

void MainWindow::showError(const QString& message)
{
    QMessageBox::critical(this, "ServerGuard Dashboard", message);
}

bool MainWindow::eventFilter(QObject* watched, QEvent* event)
{
    if (infrastructureManager && infrastructureManager->handleEventFilter(watched, event))
        return true;
    return QMainWindow::eventFilter(watched, event);
}

void MainWindow::logout()
{
    AuthSession::instance().finish();

    if (notificationCenter_)
        notificationCenter_->stop();

    overviewController->stop();

    if (eventsView_)
        eventsView_->stop();
    if (mainServerDialog_)
        mainServerDialog_->close();
    if (notificationsDialog_)
        notificationsDialog_->close();

    emit logoutRequested();
    close();
}

void MainWindow::updateNotificationsButton(int unreadCount)
{
    if (!notificationsButton_)
        return;

    notificationsButton_->setText(
        unreadCount > 0 ? QString("🔔 Messages (%1)").arg(unreadCount) : QString("🔔 Messages"));
}

void MainWindow::openNotifications()
{
    if (notificationsDialog_)
    {
        notificationsDialog_->raise();
        notificationsDialog_->activateWindow();
        notificationsDialog_->reload();
        return;
    }

    auto* dialog = new NotificationsView(apiBaseUrl, trustedFingerprints, this);
    notificationsDialog_ = dialog;
    dialog->setAttribute(Qt::WA_DeleteOnClose);

    connect(dialog, &NotificationsView::notificationsChanged, this, [this]()
            {
                if (notificationCenter_)
                    notificationCenter_->refreshNow();
            });

    connect(dialog, &QObject::destroyed, this, [this]() { notificationsDialog_ = nullptr; });

    dialog->show();
    dialog->raise();
    dialog->activateWindow();
}

void MainWindow::openMainServerDetails()
{
    if (mainServerDialog_)
    {
        mainServerDialog_->raise();
        mainServerDialog_->activateWindow();
        return;
    }

    auto* dialog = new MainServerDialog(overviewController->mainServer(), this);
    mainServerDialog_ = dialog;

    connect(overviewController, &OverviewController::mainServerChanged,
            dialog, &MainServerDialog::setSnapshot);
    connect(overviewController, &OverviewController::networkSampled,
            dialog, &MainServerDialog::addNetworkSample);
    connect(dialog, &QObject::destroyed, this, [this]() { mainServerDialog_ = nullptr; });

    dialog->show();
}

void MainWindow::openManagedServerDetails(const ManagedServer& server)
{
    if (server.publicId.isEmpty())
        return;

    auto* dialog = new ServerDetailDialog(
        server.name, server.hostname, server.publicId, server.managementIp,
        server.publicIp, server.managementUsername, server.managementPort,
        apiBaseUrl, trustedFingerprints, this);

    connect(dialog, &ServerDetailDialog::logMessage, this,
            [](const QString& message) { qDebug() << "ServerDetailDialog:" << message; });

    connect(dialog, &ServerDetailDialog::installAgentRequested,
            this, &MainWindow::onInstallAgentRequested);

    dialog->setAttribute(Qt::WA_DeleteOnClose);
    dialog->show();
    dialog->raise();
    dialog->activateWindow();
}

void MainWindow::openServerItem(QTreeWidgetItem* item)
{
    using Manager = InfrastructureManager;

    if (!item || item->data(0, Manager::KindRole).toInt() != static_cast<int>(Manager::Kind::Server))
        return;

    ManagedServer server;
    server.publicId = item->data(0, Manager::PublicIdRole).toString();
    server.name = item->text(0);
    server.hostname = item->data(0, Manager::HostnameRole).toString();
    server.managementIp = item->data(0, Manager::ManagementIpRole).toString();
    server.managementUsername = item->data(0, Manager::UserNameRole).toString();
    server.managementPort = static_cast<unsigned int>(qMax(1, item->data(0, Manager::PortRole).toInt()));
    server.publicIp = item->data(0, Manager::PublicIpRole).toString();

    openManagedServerDetails(server);
}

void MainWindow::onInstallAgentRequested(
    const QString& publicId,
    const QString& managementIp,
    const QString& publicIp,
    const QString& managementUsername,
    unsigned int managementPort,
    const QString& enrollmentToken)
{
    Q_UNUSED(publicId);

    QString host = managementIp.trimmed();
    if (host.isEmpty())
        host = publicIp.trimmed();

    if (host.isEmpty())
    {
        QMessageBox::warning(this, "Agent installation",
                             "The selected server has no management address.");
        return;
    }

    QString user = managementUsername.trimmed();
    if (user.isEmpty())
        user = "root";

    bool accepted = false;
    QString password = QInputDialog::getText(
        this, "SSH authentication", "SSH password for %1@%2:"_s.arg(user, host),
        QLineEdit::Password, QString(), &accepted);

    if (!accepted || password.isEmpty())
        return;

    const Busy busy(this);
    QPointer<ConsoleWindow> console = new ConsoleWindow(this);
    console->setAttribute(Qt::WA_DeleteOnClose);
    console->setConsoleTitle("ServerGuard Agent Installation");
    console->show();
    console->raise();
    console->activateWindow();

    console->appendOutput("=== ServerGuard Agent Installation ===\n\n");
    console->appendOutput("Target: %1@%2:%3\n\n"_s.arg(user, host).arg(managementPort));
    console->appendOutput("[1/5] Connecting via SSH...\n");
    QCoreApplication::processEvents();

    QString output;
    QString error;

    const bool installed = InstallAgent::install(
        host, managementPort, user, password, enrollmentToken, apiBaseUrl,
        ServerGuardNet::trustedFingerprints(trustedFingerprints), output, error,
        [console](const QString& message)
        {
            if (console)
                console->appendOutput(message + "\n");
            QCoreApplication::processEvents();
        });

    password.fill(QChar());

    if (!console)
        return;

    if (!installed)
    {
        console->appendError("INSTALLATION FAILED:\n" + error + "\n");
        console->finish(-1);
        return;
    }

    console->appendOutput(output + "\n");
    console->appendOutput("\nAgent uploaded, configured and started successfully.\n");
    console->finish(0);
}

bool MainWindow::testSshConnection(const QString& host, unsigned int port, const QString& user,
                                   const QString& password, QString& errorMessage)
{
    SshConnection ssh;
    if (!ssh.open(host, port, user, password, errorMessage))
        return false;

    QString output;
    int exitCode = 0;
    if (!ssh.exec("echo SSH_OK", output, 15000, &exitCode, errorMessage))
        return false;

    if (exitCode != 0 || !output.contains("SSH_OK"))
    {
        errorMessage = "SSH command test failed (exit code %1). Output: %2"_s
                           .arg(exitCode).arg(output.trimmed());
        return false;
    }
    return true;
}

bool MainWindow::uploadApplication(const QString& password, QString& errorMessage)
{
    const QString localRoot = findInstallerRoot() + "/app";

    if (!QDir(localRoot).exists())
    {
        errorMessage = "Application directory was not found:\n" + localRoot;
        return false;
    }

    SshConnection ssh;
    if (!ssh.open(sshHost, sshPort, sshUsername, password, errorMessage))
        return false;

    SftpHandle sftp(ssh.get());
    if (!sftp.init())
    {
        errorMessage = "Could not initialize SFTP.";
        return false;
    }

    return uploadDirectory(sftp.session, localRoot, "/opt/serverguard/app", errorMessage);
}

bool MainWindow::executeRemoteDeployment(const QString& password, QString& output,
                                         QString& errorMessage)
{
    SshConnection ssh;
    if (!ssh.open(sshHost, sshPort, sshUsername, password, errorMessage))
        return false;

    const QByteArray command =
        "cd /opt/serverguard/app && "
        "chmod +x install.py start.py && "
        "python3 -u install.py && "
        "nohup python3 -u start.py > /var/log/serverguard-app.log 2>&1 "
        "</dev/null & "
        "echo APPLICATION_STARTED";

    int exitCode = 0;
    if (!ssh.exec(command, output, 20 * 60 * 1000, &exitCode, errorMessage))
    {
        if (errorMessage == "Command timeout")
            errorMessage = "Remote installation timed out.";
        return false;
    }

    if (exitCode != 0)
    {
        errorMessage = "install.py returned exit code " + QString::number(exitCode);
        return false;
    }
    return true;
}

void MainWindow::downloadApi()
{
    if (sshUsername.trimmed().isEmpty())
        sshUsername = "root";

    bool accepted = false;
    QString password = QInputDialog::getText(
        this, "SSH authentication", "Enter SSH password for user '%1':"_s.arg(sshUsername),
        QLineEdit::Password, QString(), &accepted);

    if (!accepted)
        return;

    if (password.isEmpty())
    {
        QMessageBox::warning(this, "SSH authentication", "SSH password cannot be empty.");
        return;
    }

    const Busy busy(this);

    auto* console = new ConsoleWindow(this);
    console->setAttribute(Qt::WA_DeleteOnClose);
    console->setConsoleTitle("ServerGuard Application Deployment");
    console->show();
    console->raise();
    console->activateWindow();

    ui->downloadsApiButton->setEnabled(false);

    console->appendOutput(
        "=== ServerGuard Application Deployment ===\n\n"
        "Source: " + findInstallerRoot() + "/app\n"
        "Destination: /opt/serverguard/app\n\n"
        "[1/3] Connecting and uploading application files...\n");
    QCoreApplication::processEvents();

    QString output;
    QString error;

    if (!uploadApplication(password, error))
    {
        password.fill(QChar());
        console->appendError("UPLOAD FAILED:\n" + error + "\n");
        console->finish(-1);
        ui->downloadsApiButton->setEnabled(true);
        return;
    }

    console->appendOutput("Upload completed successfully.\n\n[2/3] Running install.py...\n");
    QCoreApplication::processEvents();

    const bool deployed = executeRemoteDeployment(password, output, error);
    password.fill(QChar());

    if (!deployed)
    {
        console->appendOutput(output);
        console->appendError("DEPLOYMENT FAILED:\n" + error + "\n");
        console->finish(-1);
        ui->downloadsApiButton->setEnabled(true);
        return;
    }

    console->appendOutput(output);
    console->appendOutput(
        "\n[3/3] start.py launched in background.\n"
        "Application deployment completed successfully.\n");
    console->finish(0);

    ui->downloadsApiButton->setEnabled(true);
}