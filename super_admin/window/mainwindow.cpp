#include "mainwindow.h"
#include "ui_mainwindow.h"
#include "common/consolewindow.h"
#include "super_admin/assets/serverdetaildialog.h"
#include "super_admin/map/connectionmapview.h"
#include "super_admin/overview/dashboardview.h"
#include "super_admin/overview/mainserverdialog.h"
#include "overviewcontroller.h"
#include "common/uistrings.h"
#include "common/secureconfig.h"
#include "super_admin/events/eventsview.h"
#include "common/notifications/notificationsview.h"
#include "common/notifications/notificationcenter.h"
#include "super_admin/assets/InfrastructureManager.h"
#include "super_admin/assets/installagent.h"
#include "super_admin/access/administratormanager.h"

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
#include <QJsonDocument>
#include <QJsonObject>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QThread>
#include <QTimer>
#include <QTreeWidget>
#include <QTreeWidgetItem>
#include <QUrl>
#include <QVariant>

namespace
{

QString normalizeFingerprint(QString fp)
{
    for (const QChar c : {QLatin1Char(':'), QLatin1Char(' '), QLatin1Char('\n'), QLatin1Char('\r')})
        fp.remove(c);
    return fp.trimmed().toUpper();
}

QJsonObject readCentralConfiguration()
{
    const QString appData = qEnvironmentVariable("APPDATA").trimmed();
    if (appData.isEmpty())
    {
        qWarning() << "APPDATA is not set; central_config.dat cannot be read.";
        return {};
    }

    const QString path = QDir(appData).filePath("ServerGuard/Central/central_config.dat");
    QByteArray data;
    QString error;
    if (!SecureConfig::loadDecrypted(path, data, error))
    {
        qWarning() << "central_config.dat could not be decrypted:" << error;
        return {};
    }

    const QJsonDocument document = QJsonDocument::fromJson(data);
    if (!document.isObject())
    {
        qWarning() << "central_config.dat does not contain a JSON object.";
        return {};
    }
    return document.object();
}

QString readApiBaseUrl()
{
    QString url = readCentralConfiguration().value("api_base_url"_s).toString().trimmed();
    while (url.endsWith(QLatin1Char('/')))
        url.chop(1);
    return url;
}

QString readTrustedCertificateFingerprint()
{
    return normalizeFingerprint(readCentralConfiguration().value("certificate_sha256"_s).toString());
}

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

        if (ssh_connect(session_) != SSH_OK)
        {
            error = lastError();
            return false;
        }
        connected_ = true;

        const QByteArray passwordBytes = password.toUtf8();
        if (ssh_userauth_password(session_, nullptr, passwordBytes.constData()) != SSH_AUTH_SUCCESS)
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
    const QString& serverHostValue,
    unsigned int serverPortValue,
    const QString& serverUsernameValue,
    const QString& serverPasswordValue,
    const QString& usernameText,
    const QString& authenticationToken,
    QWidget* parent)
    : QMainWindow(parent),
    ui(new Ui::MainWindow),
    username(usernameText),
    token(authenticationToken),
    apiBaseUrl(readApiBaseUrl()),
    trustedCertificateFingerprint(readTrustedCertificateFingerprint()),
    sshHost(serverHostValue),
    sshPort(serverPortValue),
    sshUsername(serverUsernameValue),
    sshPassword(serverPasswordValue)
{
    setupUi();

    if (apiBaseUrl.isEmpty())
    {
        showError("api_base_url could not be read from the encrypted "
                  "central_config.dat. Sign in again after checking the file.");
        return;
    }

    overviewController->start();

    notificationCenter_ = new NotificationCenter(
        apiBaseUrl, token, trustedCertificateFingerprint, this, this);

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
    infrastructureTree = ui->infrastructureTree;

    overviewController = new OverviewController(
        apiBaseUrl, token, trustedCertificateFingerprint, username, this);

    dashboard_ = new DashboardView(ui->overviewPage);
    ui->overviewLayout->addWidget(dashboard_, 1);

    connect(overviewController, &OverviewController::mainServerChanged,
            dashboard_, &DashboardView::setMainServer);
    connect(overviewController, &OverviewController::managedServersChanged,
            dashboard_, &DashboardView::setManagedServers);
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

    ui->administratorListLayout->addWidget(
        administratorManager->createListPanel(ui->administratorListHost));

    connect(ui->createAdministratorButton, &QPushButton::clicked,
            administratorManager, &AdministratorManager::createAdministrator);

    using Kind = InfrastructureManager::Kind;
    InfrastructureManager* manager = infrastructureManager;

    connect(ui->createDataCenterButton, &QPushButton::clicked, this,
            [manager]() { manager->createDataCenter(); });
    connect(ui->createNetworkButton, &QPushButton::clicked, this,
            [manager]() { manager->createNetwork(); });
    connect(ui->createServerGroupButton, &QPushButton::clicked, this,
            [manager]() { manager->createServerGroup(); });
    connect(ui->createManagedServerButton, &QPushButton::clicked, this,
            [manager]() { manager->createManagedServer(); });
    connect(ui->createLocalServerButton, &QPushButton::clicked, this,
            [manager]() { manager->createLocalServer(); });
    connect(ui->deleteServerButton, &QPushButton::clicked, this,
            [manager]() { manager->cascadeDelete(Kind::Server); });
    connect(ui->deleteGroupButton, &QPushButton::clicked, this,
            [manager]() { manager->cascadeDelete(Kind::Group); });
    connect(ui->deleteNetworkButton, &QPushButton::clicked, this,
            [manager]() { manager->cascadeDelete(Kind::Network); });
    connect(ui->deleteDataCenterButton, &QPushButton::clicked, this,
            [manager]() { manager->cascadeDelete(Kind::DataCenter); });

    const QHeaderView::ResizeMode modes[] = {
                                              QHeaderView::ResizeToContents, QHeaderView::Stretch,
                                              QHeaderView::Stretch, QHeaderView::ResizeToContents};
    for (int i = 0; i < 4; ++i)
        infrastructureTree->header()->setSectionResizeMode(i, modes[i]);

    infrastructureTree->viewport()->installEventFilter(this);

    connect(infrastructureTree, &QTreeWidget::itemSelectionChanged, this, [this]()
            {
                const auto selected = infrastructureTree->selectedItems();
                if (!selected.isEmpty())
                    lastSelectedInfrastructureItem = selected.first();
            });

    connect(infrastructureTree, &QTreeWidget::itemDoubleClicked,
            this, &MainWindow::onServerDoubleClicked);

    eventsView_ = new EventsView(apiBaseUrl, token, trustedCertificateFingerprint, ui->eventsPage);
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
    token.clear();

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

    auto* dialog = new NotificationsView(apiBaseUrl, token, trustedCertificateFingerprint, this);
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
        apiBaseUrl, token, trustedCertificateFingerprint, this);

    connect(dialog, &ServerDetailDialog::logMessage, this,
            [](const QString& message) { qDebug() << "ServerDetailDialog:" << message; });

    connect(dialog, &ServerDetailDialog::installAgentRequested,
            this, &MainWindow::onInstallAgentRequested);

    dialog->setAttribute(Qt::WA_DeleteOnClose);
    dialog->show();
    dialog->raise();
    dialog->activateWindow();
}

void MainWindow::onServerDoubleClicked(QTreeWidgetItem* item, int column)
{
    Q_UNUSED(column);

    if (!item || item->text(0) != "Server")
        return;

    ManagedServer server;
    server.publicId = item->data(0, Qt::UserRole + 5).toString();
    server.name = item->text(1);
    server.hostname = item->text(2);
    server.managementIp = item->data(0, Qt::UserRole + 1).toString();
    server.managementUsername = item->data(0, Qt::UserRole + 2).toString();
    server.managementPort = static_cast<unsigned int>(qMax(1, item->data(0, Qt::UserRole + 3).toInt()));
    server.publicIp = item->data(0, Qt::UserRole + 4).toString();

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
        host, managementPort, user, password, enrollmentToken, apiBaseUrl, output, error,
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

bool MainWindow::uploadApplication(QString& errorMessage)
{
    const QString localRoot = "D:/Server/installer/app";

    if (!QDir(localRoot).exists())
    {
        errorMessage = "Application directory was not found:\n" + localRoot;
        return false;
    }

    SshConnection ssh;
    if (!ssh.open(sshHost, sshPort, sshUsername, sshPassword, errorMessage))
        return false;

    SftpHandle sftp(ssh.get());
    if (!sftp.init())
    {
        errorMessage = "Could not initialize SFTP.";
        return false;
    }

    return uploadDirectory(sftp.session, localRoot, "/opt/serverguard/app", errorMessage);
}

bool MainWindow::executeRemoteDeployment(QString& output, QString& errorMessage)
{
    SshConnection ssh;
    if (!ssh.open(sshHost, sshPort, sshUsername, sshPassword, errorMessage))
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
    const QString entered = QInputDialog::getText(
        this, "SSH authentication", "Enter SSH password for user '%1':"_s.arg(sshUsername),
        QLineEdit::Password, QString(), &accepted);

    if (!accepted)
        return;

    if (entered.isEmpty())
    {
        QMessageBox::warning(this, "SSH authentication", "SSH password cannot be empty.");
        return;
    }

    sshPassword = entered;

    auto* console = new ConsoleWindow(this);
    console->setAttribute(Qt::WA_DeleteOnClose);
    console->setConsoleTitle("ServerGuard Application Deployment");
    console->show();
    console->raise();
    console->activateWindow();

    ui->downloadsApiButton->setEnabled(false);

    console->appendOutput(
        "=== ServerGuard Application Deployment ===\n\n"
        "Source: D:/Server/installer/app\n"
        "Destination: /opt/serverguard/app\n\n"
        "[1/3] Connecting and uploading application files...\n");
    QCoreApplication::processEvents();

    QString output;
    QString error;

    if (!uploadApplication(error))
    {
        console->appendError("UPLOAD FAILED:\n" + error + "\n");
        console->finish(-1);
        ui->downloadsApiButton->setEnabled(true);
        return;
    }

    console->appendOutput("Upload completed successfully.\n\n[2/3] Running install.py...\n");
    QCoreApplication::processEvents();

    if (!executeRemoteDeployment(output, error))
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