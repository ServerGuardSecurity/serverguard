#include "registrationwindow.h"
#include "ui_registrationwindow.h"
#include "auth/backbutton.h"
#include "common/consolewindow.h"
#include "common/installerpath.h"
#include "common/sshchannel.h"
#include "common/sshhostkey.h"
#include "administratorwindow.h"
#include "sshlogin.h"
#include "common/sshaccess.h"

#include <libssh/libssh.h>
#include <libssh/sftp.h>

#include <fcntl.h>

#include <algorithm>

#include <QApplication>
#include <QCloseEvent>
#include <QCoreApplication>
#include <QDebug>
#include <QDir>
#include <QDirIterator>
#include <QFile>
#include <QFileInfo>
#include <QBoxLayout>
#include <QComboBox>
#include <QFileDialog>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QStandardPaths>
#include <QObject>
#include <QPushButton>
#include <QThread>
#include <QElapsedTimer>
#include <QStringList>
#include <QTcpSocket>
#include <QList>
#include <QPair>

#include <memory>

namespace
{

// ============================================================
// REMOTE LAYOUT
// ============================================================
//
// FastAPI files are uploaded to a STAGING directory (fastapi_src).
// setup_https.py copies the .py files from the directory
// it is started from into /opt/serverguard/installer/fastapi.
// If it were started from that same directory, shutil.copy2() would
// fail with SameFileError, so source and target must be different.

const QString REMOTE_INSTALLER_ROOT =
    "/opt/serverguard/installer";

const QString REMOTE_MODULES_DIRECTORY =
    REMOTE_INSTALLER_ROOT + "/modules";

const QString REMOTE_POSTGRESQL_DIRECTORY =
    REMOTE_MODULES_DIRECTORY + "/postgresql";

// Staging directory: files are uploaded here and setup_https.py is run from here.
const QString REMOTE_FASTAPI_SOURCE_DIRECTORY =
    REMOTE_INSTALLER_ROOT + "/fastapi_src";

const QString REMOTE_SETUP_HTTPS_STAGING_PATH =
    REMOTE_FASTAPI_SOURCE_DIRECTORY + "/setup_https.py";

// Final deployment directory (created by setup_https.py).
// AdministratorWindow runs server.py from here.
const QString REMOTE_FASTAPI_DIRECTORY =
    REMOTE_INSTALLER_ROOT + "/fastapi";

// nginx listens here, see HTTPS_PORT in setup_https.py.
constexpr quint16 CENTRAL_API_PORT = 8000;

const QString REMOTE_FASTAPI_PYTHON =
    REMOTE_FASTAPI_DIRECTORY + "/.venv/bin/python";


// ============================================================
// FILES RELATIVE TO THE LOCAL "installer" DIRECTORY
// ============================================================

const QString REL_SYSTEM_CHECK     = "modules/system_check.py";
const QString REL_UPDATES_SETUP    = "modules/updates_setup.py";
const QString REL_TIME_SETUP       = "modules/time_setup.py";
const QString REL_USER_SETUP       = "modules/user_setup.py";

const QString REL_PG_SETUP         = "modules/postgresql/01_postgresql_setup.py";
const QString REL_PG_SERVICE       = "modules/postgresql/02_postgresql_service.py";
const QString REL_PG_SECURITY      = "modules/postgresql/03_postgresql_security.py";
const QString REL_PG_DATABASE      = "modules/postgresql/04_postgresql_database.py";
const QString REL_PG_SCHEMA        = "modules/postgresql/schema.sql";

const QString REL_AUTH_API         = "fastapi/auth_api.py";
const QString REL_NETWORK_MONITOR  = "fastapi/network_monitor.py";
const QString REL_SETUP_HTTPS      = "fastapi/setup_https.py";
const QString REL_SERVER           = "fastapi/server.py";


// ============================================================
// REMOTE FILE PATHS
// ============================================================

const QString REMOTE_SYSTEM_CHECK_PATH =
    REMOTE_MODULES_DIRECTORY + "/system_check.py";

const QString REMOTE_UPDATES_SETUP_PATH =
    REMOTE_MODULES_DIRECTORY + "/updates_setup.py";

const QString REMOTE_TIME_SETUP_PATH =
    REMOTE_MODULES_DIRECTORY + "/time_setup.py";

const QString REMOTE_USER_SETUP_PATH =
    REMOTE_MODULES_DIRECTORY + "/user_setup.py";

const QString REMOTE_POSTGRESQL_SETUP_PATH =
    REMOTE_POSTGRESQL_DIRECTORY + "/01_postgresql_setup.py";

const QString REMOTE_POSTGRESQL_SERVICE_PATH =
    REMOTE_POSTGRESQL_DIRECTORY + "/02_postgresql_service.py";

const QString REMOTE_POSTGRESQL_SECURITY_PATH =
    REMOTE_POSTGRESQL_DIRECTORY + "/03_postgresql_security.py";

// 04_postgresql_database.py reads schema.sql from its own directory.
const QString REMOTE_POSTGRESQL_DATABASE_PATH =
    REMOTE_POSTGRESQL_DIRECTORY + "/04_postgresql_database.py";

const QString REMOTE_POSTGRESQL_SCHEMA_PATH =
    REMOTE_POSTGRESQL_DIRECTORY + "/schema.sql";

const QString REMOTE_AUTH_API_DEPLOYED_PATH =
    REMOTE_FASTAPI_DIRECTORY + "/auth_api.py";

const QString REMOTE_SERVER_DEPLOYED_PATH =
    REMOTE_FASTAPI_DIRECTORY + "/server.py";


// ============================================================
// SSH RESOURCE MANAGEMENT
// ============================================================

struct SshSessionDeleter
{
    void operator()(ssh_session session) const
    {
        if (session)
        {
            ssh_disconnect(session);
            ssh_free(session);
        }
    }
};

struct SftpSessionDeleter
{
    void operator()(sftp_session sftp) const
    {
        if (sftp)
            sftp_free(sftp);
    }
};

struct SftpFileDeleter
{
    void operator()(sftp_file file) const
    {
        if (file)
            sftp_close(file);
    }
};

struct SshChannelDeleter
{
    void operator()(ssh_channel channel) const
    {
        if (channel)
        {
            ssh_channel_close(channel);
            ssh_channel_free(channel);
        }
    }
};

using SshSessionPtr =
    std::unique_ptr<ssh_session_struct, SshSessionDeleter>;

using SftpSessionPtr =
    std::unique_ptr<sftp_session_struct, SftpSessionDeleter>;

using SftpFilePtr =
    std::unique_ptr<sftp_file_struct, SftpFileDeleter>;

using SshChannelPtr =
    std::unique_ptr<ssh_channel_struct, SshChannelDeleter>;


// ============================================================
// SHELL QUOTING
// ============================================================

QString shellQuote(const QString& value)
{
    QString escaped = value;
    escaped.replace("'", "'\\''");

    return "'" + escaped + "'";
}


// ============================================================
// UTF-8 STREAM DECODING
// ============================================================
//
// SSH delivers data in arbitrary chunks, so a multi-byte UTF-8
// character can be split between two reads. Incomplete trailing
// bytes are kept in "pending" until the rest arrives.

QString takeCompleteUtf8(QByteArray& pending)
{
    const int size = pending.size();
    int incompleteTail = 0;

    for (int back = 1; back <= qMin(3, size); ++back)
    {
        const uchar c =
            static_cast<uchar>(pending.at(size - back));

        if ((c & 0xC0) == 0x80)
            continue; // continuation byte, look further back

        int needed = 1;

        if (c >= 0xF0)
            needed = 4;
        else if (c >= 0xE0)
            needed = 3;
        else if (c >= 0xC0)
            needed = 2;

        if (needed > back)
            incompleteTail = back;

        break;
    }

    const QString text =
        QString::fromUtf8(pending.constData(), size - incompleteTail);

    pending = pending.right(incompleteTail);

    return text;
}


// ============================================================
// REMOTE DIRECTORY CREATION
// ============================================================

bool isRemoteDirectory(sftp_session sftp, const QByteArray& encodedPath)
{
    sftp_attributes attributes =
        sftp_stat(sftp, encodedPath.constData());

    if (!attributes)
        return false;

    const bool isDirectory =
        attributes->type == SSH_FILEXFER_TYPE_DIRECTORY;

    sftp_attributes_free(attributes);

    return isDirectory;
}

bool createRemoteDirectory(sftp_session sftp, const QString& path)
{
    const QByteArray encodedPath = path.toUtf8();

    if (isRemoteDirectory(sftp, encodedPath))
        return true;

    if (sftp_mkdir(sftp, encodedPath.constData(), 0755) == SSH_OK)
        return true;

    // Another process may have created it in the meantime.
    return isRemoteDirectory(sftp, encodedPath);
}

bool createRemoteDirectories(sftp_session sftp, const QString& path)
{
    const QStringList parts =
        QDir::cleanPath(path).split('/', Qt::SkipEmptyParts);

    QString currentPath;

    for (const QString& part : parts)
    {
        currentPath += "/" + part;

        if (!createRemoteDirectory(sftp, currentPath))
            return false;
    }

    return true;
}


// ============================================================
// SFTP FILE UPLOAD (with size verification)
// ============================================================

bool uploadFile(
    sftp_session sftp,
    const QString& localPath,
    const QString& remotePath,
    QString& errorMessage)
{
    QFile localFile(localPath);

    if (!localFile.open(QIODevice::ReadOnly))
    {
        errorMessage =
            QObject::tr("Cannot open local file:\n") + localPath;

        return false;
    }

    const qint64 expectedSize = localFile.size();

    const QByteArray encodedRemotePath =
        remotePath.toUtf8();

    {
        SftpFilePtr remoteFile(
            sftp_open(
                sftp,
                encodedRemotePath.constData(),
                O_WRONLY | O_CREAT | O_TRUNC,
                0644
                )
            );

        if (!remoteFile)
        {
            errorMessage =
                QObject::tr("Cannot create remote file:\n") + remotePath;

            return false;
        }

        QByteArray buffer(64 * 1024, '\0');

        while (!localFile.atEnd())
        {
            const qint64 bytesRead =
                localFile.read(buffer.data(), buffer.size());

            if (bytesRead < 0)
            {
                errorMessage =
                    QObject::tr("Error reading local file:\n") + localPath;

                return false;
            }

            if (bytesRead == 0)
                break;

            qint64 totalWritten = 0;

            while (totalWritten < bytesRead)
            {
                const ssize_t bytesWritten =
                    sftp_write(
                        remoteFile.get(),
                        buffer.constData() + totalWritten,
                        static_cast<size_t>(bytesRead - totalWritten)
                        );

                if (bytesWritten <= 0)
                {
                    errorMessage =
                        QObject::tr("Error writing file to VPS:\n") + remotePath;

                    return false;
                }

                totalWritten += bytesWritten;
            }
        }

        // remoteFile is closed here (sftp_close) before the size check.
    }

    sftp_attributes attributes =
        sftp_stat(sftp, encodedRemotePath.constData());

    if (!attributes)
    {
        errorMessage =
            QObject::tr("Uploaded file could not be verified on the VPS:\n")
            + remotePath;

        return false;
    }

    const qint64 remoteSize =
        static_cast<qint64>(attributes->size);

    sftp_attributes_free(attributes);

    if (remoteSize != expectedSize)
    {
        errorMessage =
            QObject::tr("Uploaded file size does not match the local file:\n")
            + remotePath
            + QObject::tr("\nLocal: ") + QString::number(expectedSize)
            + QObject::tr(" bytes, remote: ") + QString::number(remoteSize)
            + QObject::tr(" bytes.");

        return false;
    }

    return true;
}


// ============================================================
// REMOTE FILE CHECK
// ============================================================

bool remoteFileExists(ssh_session session, const QString& remotePath)
{
    SftpSessionPtr sftp(sftp_new(session));

    if (!sftp || sftp_init(sftp.get()) != SSH_OK)
        return false;

    const QByteArray encodedPath = remotePath.toUtf8();

    sftp_attributes attributes =
        sftp_stat(sftp.get(), encodedPath.constData());

    if (!attributes)
        return false;

    const bool isFile =
        attributes->type == SSH_FILEXFER_TYPE_REGULAR;

    sftp_attributes_free(attributes);

    return isFile;
}


// ============================================================
// LOCAL FILE VALIDATION
// ============================================================

bool validateLocalScripts(
    const QString& installerRoot,
    QString& errorMessage)
{
    QStringList requiredFiles = {
        REL_SYSTEM_CHECK,
        REL_UPDATES_SETUP,
        REL_TIME_SETUP,
        REL_USER_SETUP,

        REL_PG_SETUP,
        REL_PG_SERVICE,
        REL_PG_SECURITY,
        REL_PG_DATABASE,
        REL_PG_SCHEMA,

        REL_AUTH_API,
        REL_NETWORK_MONITOR,
        REL_SETUP_HTTPS,
        REL_SERVER
    };

    QStringList missing;

    for (const QString& relativePath : requiredFiles)
    {
        const QString fullPath =
            installerRoot + "/" + relativePath;

        if (!QFileInfo(fullPath).isFile())
            missing.append(fullPath);
    }

    if (!missing.isEmpty())
    {
        errorMessage =
            QObject::tr("Required installation files were not found.\n\nInstaller directory used:\n")
            + installerRoot
            + QObject::tr("\n\nMissing files:\n")
            + missing.join("\n")
            + QObject::tr("\n\nThe 'installer' folder must be located next to the application executable:\n")
            + QDir::cleanPath(
                QCoreApplication::applicationDirPath() + "/installer")
            + QObject::tr("\n\nAlternatively, set the SERVERGUARD_INSTALLER_DIR environment variable.");

        return false;
    }

    return true;
}


// ============================================================
// FASTAPI SOURCE TREE DISCOVERY
// ============================================================
//
// Collect every Python file recursively from installer/fastapi.
// Relative paths are preserved on the VPS, including package folders
// and __init__.py files. Virtual environments and generated folders
// are deliberately excluded.

bool collectFastApiPythonFiles(
    const QString& installerRoot,
    QList<QPair<QString, QString>>& files,
    QString& errorMessage)
{
    files.clear();

    const QString sourceDirectory =
        QDir::cleanPath(installerRoot + "/fastapi");

    if (!QFileInfo(sourceDirectory).isDir())
    {
        errorMessage =
            QObject::tr("FastAPI source directory was not found:\n")
            + sourceDirectory;
        return false;
    }

    const QDir rootDirectory(sourceDirectory);

    QDirIterator iterator(
        sourceDirectory,
        QStringList{"*.py"},
        QDir::Files | QDir::Readable,
        QDirIterator::Subdirectories
        );

    bool hasAuthApi = false;
    bool hasServer = false;
    bool hasSetupHttps = false;

    while (iterator.hasNext())
    {
        iterator.next();

        const QString localFile =
            QDir::cleanPath(iterator.filePath());

        const QString relativePath =
            QDir::fromNativeSeparators(
                rootDirectory.relativeFilePath(localFile)
                );

        const QStringList components =
            relativePath.split('/', Qt::SkipEmptyParts);

        bool excluded = false;

        for (const QString& component : components)
        {
            if (component == ".venv"
                || component == "venv"
                || component == "__pycache__"
                || component == ".git"
                || component == "build"
                || component == "dist")
            {
                excluded = true;
                break;
            }
        }

        if (excluded)
            continue;

        files.append(qMakePair(localFile, relativePath));

        if (relativePath == "auth_api.py")
            hasAuthApi = true;
        else if (relativePath == "server.py")
            hasServer = true;
        else if (relativePath == "setup_https.py")
            hasSetupHttps = true;
    }

    std::sort(
        files.begin(),
        files.end(),
        [](const QPair<QString, QString>& left,
           const QPair<QString, QString>& right)
        {
            return left.second < right.second;
        });

    QStringList missingRequired;

    if (!hasAuthApi)
        missingRequired.append("auth_api.py");

    if (!hasServer)
        missingRequired.append("server.py");

    if (!hasSetupHttps)
        missingRequired.append("setup_https.py");

    if (!missingRequired.isEmpty())
    {
        errorMessage =
            QObject::tr("The FastAPI source folder is incomplete.\n\nRequired Python files are missing:\n")
            + missingRequired.join("\n")
            + QObject::tr("\n\nExpected directory:\n")
            + sourceDirectory;
        return false;
    }

    if (files.isEmpty())
    {
        errorMessage =
            QObject::tr("No Python files were found in:\n")
            + sourceDirectory;
        return false;
    }

    return true;
}


// ============================================================
// REMOTE STAGING DIRECTORY CLEANUP
// ============================================================
//
// Remove old staging contents before uploading the current source tree.
// This prevents obsolete Python modules from remaining on the VPS and
// accidentally satisfying imports from a previous deployment.

bool removeRemoteEntry(
    sftp_session sftp,
    const QString& remotePath,
    QString& errorMessage)
{
    const QByteArray encodedPath = remotePath.toUtf8();

    sftp_attributes attributes =
        sftp_lstat(sftp, encodedPath.constData());

    if (!attributes)
        return true;

    const bool isDirectory =
        attributes->type == SSH_FILEXFER_TYPE_DIRECTORY;

    sftp_attributes_free(attributes);

    if (!isDirectory)
    {
        if (sftp_unlink(sftp, encodedPath.constData()) != SSH_OK)
        {
            errorMessage =
                QObject::tr("Could not remove old staging file:\n")
                + remotePath;
            return false;
        }

        return true;
    }

    sftp_dir directory =
        sftp_opendir(sftp, encodedPath.constData());

    if (!directory)
    {
        errorMessage =
            QObject::tr("Could not open old staging directory:\n")
            + remotePath;
        return false;
    }

    bool success = true;

    while (!sftp_dir_eof(directory))
    {
        sftp_attributes entry =
            sftp_readdir(sftp, directory);

        if (!entry)
            break;

        const QString name =
            QString::fromUtf8(entry->name);

        sftp_attributes_free(entry);

        if (name == "." || name == "..")
            continue;

        const QString childPath =
            remotePath + "/" + name;

        if (!removeRemoteEntry(sftp, childPath, errorMessage))
        {
            success = false;
            break;
        }
    }

    const bool reachedEnd = sftp_dir_eof(directory);
    sftp_closedir(directory);

    if (!success)
        return false;

    if (!reachedEnd)
    {
        errorMessage =
            QObject::tr("Error while reading old staging directory:\n")
            + remotePath;
        return false;
    }

    if (sftp_rmdir(sftp, encodedPath.constData()) != SSH_OK)
    {
        errorMessage =
            QObject::tr("Could not remove old staging directory:\n")
            + remotePath;
        return false;
    }

    return true;
}

bool resetRemoteStagingDirectory(
    ssh_session session,
    const QString& remotePath,
    QString& errorMessage)
{
    SftpSessionPtr sftp(sftp_new(session));

    if (!sftp || sftp_init(sftp.get()) != SSH_OK)
    {
        errorMessage =
            QObject::tr("Could not initialize SFTP to prepare the FastAPI staging directory.");
        return false;
    }

    if (!removeRemoteEntry(sftp.get(), remotePath, errorMessage))
        return false;

    if (!createRemoteDirectories(sftp.get(), remotePath))
    {
        errorMessage =
            QObject::tr("Could not recreate FastAPI staging directory:\n")
            + remotePath;
        return false;
    }

    return true;
}


// ============================================================
// REACHABILITY FROM THIS COMPUTER
// ============================================================
//
// setup_https.py can check the API only on the server itself. A firewall
// of the hosting provider is visible only from outside.

bool isPortReachable(const QString& host, quint16 port)
{
    QString address = host;

    if (address.startsWith('[') && address.endsWith(']'))
        address = address.mid(1, address.size() - 2);

    for (int attempt = 0; attempt < 3; ++attempt)
    {
        QTcpSocket socket;
        socket.connectToHost(address, port);

        if (socket.waitForConnected(5000))
            return true;
    }

    return false;
}


// ============================================================
// FINAL VERIFICATION TABLE
// ============================================================

struct VerificationItem
{
    QString description;
    QString title;
    QString remotePath;
    QStringList arguments;
    QString failureTitle;
    QString failureTag;
    QString resultLabel;
};

} // namespace


// ============================================================
// CONSTRUCTOR
// ============================================================

RegistrationWindow::RegistrationWindow(QWidget *parent)
    : QMainWindow(parent),
    ui(new Ui::RegistrationWindow)
{
    ui->setupUi(this);
    addBackButton(this, ui->registrationLayout);

    ui->registration_vps_Button->setEnabled(true);
    addSignInChoice();

    connect(
        ui->registration_vps_Button,
        &QPushButton::clicked,
        this,
        &RegistrationWindow::connectToServer
        );
}


namespace
{

// The layout that holds the widget: searched in the layout of the widget's own
// parent (the form sits in a panel with its own layout), nested layouts included.
QBoxLayout* layoutOf(QLayout* root, QWidget* widget, int& index)
{
    if (!root)
        return nullptr;
    for (int i = 0; i < root->count(); ++i)
    {
        QLayoutItem* item = root->itemAt(i);
        if (item->widget() == widget)
        {
            index = i;
            return qobject_cast<QBoxLayout*>(root);
        }
        if (QBoxLayout* found = layoutOf(item->layout(), widget, index))
            return found;
    }
    return nullptr;
}

QBoxLayout* layoutOf(QWidget* widget, int& index)
{
    return widget && widget->parentWidget() ? layoutOf(widget->parentWidget()->layout(), widget, index) : nullptr;
}

}

// Above the password: sign in with the password or with a private key file.
void RegistrationWindow::addSignInChoice()
{
    passwordLabel_ = findChild<QLabel*>(QStringLiteral("label_3"));
    int labelIndex = -1;
    QBoxLayout* box = layoutOf(passwordLabel_, labelIndex);
    int editIndex = -1;
    QBoxLayout* editBox = layoutOf(ui->password_registration_vps_edit, editIndex);
    if (!box || !editBox)
    {
        qWarning() << "The SSH form has another layout: only the password can be used.";
        return;
    }

    signInMethod_ = new QComboBox(this);
    signInMethod_->addItem(QObject::tr("Password"));
    signInMethod_->addItem(QObject::tr("SSH key file"));
    signInMethod_->setMinimumHeight(ui->password_registration_vps_edit->minimumHeight());
    box->insertWidget(labelIndex, signInMethod_);
    auto* methodLabel = new QLabel(QObject::tr("Sign in with"), this);
    // The same look as the other labels of the form (QLabel#label_3 in the .ui stylesheet).
    methodLabel->setStyleSheet(QStringLiteral("color: #34332F; font-size: 9pt; font-weight: bold;"));
    box->insertWidget(labelIndex, methodLabel);

    keyFileRow_ = new QWidget(this);
    auto* row = new QHBoxLayout(keyFileRow_);
    row->setContentsMargins(0, 0, 0, 0);
    keyFileEdit_ = new QLineEdit(keyFileRow_);
    keyFileEdit_->setPlaceholderText(QObject::tr("Private key, for example ~/.ssh/id_ed25519"));
    keyFileEdit_->setMinimumHeight(ui->password_registration_vps_edit->minimumHeight());
    auto* browse = new QPushButton(QObject::tr("Browse..."), keyFileRow_);
    row->addWidget(keyFileEdit_, 1);
    row->addWidget(browse);
    layoutOf(ui->password_registration_vps_edit, editIndex);  // its place after the two new rows
    editBox->insertWidget(editIndex + 1, keyFileRow_);
    keyFileRow_->hide();

    connect(browse, &QPushButton::clicked, this, [this]()
            {
                const QString start = keyFileEdit_->text().isEmpty()
                                          ? QDir::homePath() + QStringLiteral("/.ssh")
                                          : QFileInfo(keyFileEdit_->text()).absolutePath();
                const QString file = QFileDialog::getOpenFileName(this, QObject::tr("Private SSH key"), start);
                if (!file.isEmpty())
                    keyFileEdit_->setText(file);
            });
    connect(signInMethod_, &QComboBox::currentIndexChanged, this, [this](int index)
            {
                const bool key = index == 1;
                ui->password_registration_vps_edit->setVisible(!key);
                keyFileRow_->setVisible(key);
                passwordLabel_->setText(key ? QObject::tr("SSH key file") : QObject::tr("SSH Password"));
            });
}

// ============================================================
// DESTRUCTOR
// ============================================================

RegistrationWindow::~RegistrationWindow()
{
    delete ui;
}


// The installation keeps running without its window, so the window stays.
void RegistrationWindow::closeEvent(QCloseEvent *event)
{
    if (ui->registration_vps_Button->isEnabled())
    {
        QMainWindow::closeEvent(event);
        return;
    }

    event->ignore();

    QMessageBox::information(
        this,
        QObject::tr("Installation in Progress"),
        QObject::tr("Wait until the installation is finished.")
        );
}


// ============================================================
// UPLOAD PYTHON SCRIPT (any file)
// ============================================================

bool RegistrationWindow::uploadPythonScript(
    ssh_session session,
    const QString& localPath,
    const QString& remotePath,
    QString& errorMessage)
{
    if (!QFileInfo::exists(localPath))
    {
        errorMessage =
            QObject::tr("Local file was not found:\n") + localPath;

        return false;
    }

    SftpSessionPtr sftp(sftp_new(session));

    if (!sftp)
    {
        errorMessage =
            QObject::tr("Could not initialize SFTP session.");

        return false;
    }

    if (sftp_init(sftp.get()) != SSH_OK)
    {
        errorMessage =
            QObject::tr("Could not initialize SFTP:\n")
            + QString::fromUtf8(ssh_get_error(session));

        return false;
    }

    const QString remoteDirectory =
        QFileInfo(remotePath).path();

    if (!createRemoteDirectories(sftp.get(), remoteDirectory))
    {
        errorMessage =
            QObject::tr("Could not create remote directory:\n")
            + remoteDirectory;

        return false;
    }

    return uploadFile(
        sftp.get(),
        localPath,
        remotePath,
        errorMessage
        );
}


// ============================================================
// EXECUTE PYTHON SCRIPT THROUGH SSH
// ============================================================

bool RegistrationWindow::executePythonScript(
    ssh_session session,
    ConsoleWindow *console,
    const QString& remoteScriptPath,
    const QStringList& arguments,
    int& exitCode,
    QString& errorMessage)
{
    exitCode = -1;

    SshChannelPtr channel(ssh_channel_new(session));

    if (!channel)
    {
        errorMessage =
            QObject::tr("Could not create SSH channel.");

        return false;
    }

    if (ssh_channel_open_session(channel.get()) != SSH_OK)
    {
        errorMessage =
            QObject::tr("Could not open SSH channel:\n")
            + QString::fromUtf8(ssh_get_error(session));

        return false;
    }

    QString command =
        "python3 -u " + shellQuote(remoteScriptPath);

    for (const QString& argument : arguments)
        command += " " + shellQuote(argument);

    const QByteArray encodedCommand =
        command.toUtf8();

    if (ssh_channel_request_exec(
            channel.get(),
            encodedCommand.constData()) != SSH_OK)
    {
        errorMessage =
            QObject::tr("Could not execute Python script:\n")
            + remoteScriptPath
            + "\n\n"
            + QString::fromUtf8(ssh_get_error(session));

        return false;
    }

    // The scripts never read stdin; close it so nothing waits for input.
    ssh_channel_send_eof(channel.get());

    QElapsedTimer elapsedTimer;
    elapsedTimer.start();

    // A long silent step (system updates) must not look like an idle
    // connection to routers and firewalls on the way.
    QElapsedTimer keepaliveTimer;
    keepaliveTimer.start();

    constexpr qint64 KEEPALIVE_INTERVAL_MS = 30LL * 1000LL;

    constexpr qint64 MAX_EXECUTION_TIME_MS =
        40LL * 60LL * 1000LL;

    char buffer[4096];

    QByteArray pendingStdout;
    QByteArray pendingStderr;

    auto readStream =
        [&](int isStderr, QByteArray& pending) -> int
    {
        const int bytesRead =
            ssh_channel_read_nonblocking(
                channel.get(),
                buffer,
                sizeof(buffer),
                isStderr
                );

        if (bytesRead > 0)
        {
            pending.append(buffer, bytesRead);

            const QString text = takeCompleteUtf8(pending);

            if (!text.isEmpty())
            {
                if (isStderr)
                    console->appendError(text);
                else
                    console->appendOutput(text);
            }
        }

        return bytesRead;
    };

    bool readError = false;
    bool timedOut = false;

    while (true)
    {
        const int outBytes = readStream(0, pendingStdout);
        const int errBytes = readStream(1, pendingStderr);

        if (outBytes == SSH_ERROR || errBytes == SSH_ERROR)
        {
            readError = true;
            break;
        }

        const bool receivedData = outBytes > 0 || errBytes > 0;

        // Leave the loop only after a read pass returned nothing AND the
        // channel reported EOF: this guarantees buffered data is drained.
        if (!receivedData && ssh_channel_is_eof(channel.get()))
            break;

        if (elapsedTimer.elapsed() > MAX_EXECUTION_TIME_MS)
        {
            timedOut = true;
            break;
        }

        if (keepaliveTimer.elapsed() > KEEPALIVE_INTERVAL_MS)
        {
            ssh_send_ignore(session, "");
            keepaliveTimer.restart();
        }

        QCoreApplication::processEvents();

        if (!receivedData)
            QThread::msleep(20);
    }

    // Flush any incomplete trailing bytes.
    if (!pendingStdout.isEmpty())
        console->appendOutput(QString::fromUtf8(pendingStdout));

    if (!pendingStderr.isEmpty())
        console->appendError(QString::fromUtf8(pendingStderr));

    if (timedOut)
    {
        errorMessage =
            QObject::tr("Python script execution timed out (40 minutes).");

        return false;
    }

    if (readError)
    {
        errorMessage =
            QObject::tr("Error while receiving Python script output:\n")
            + QString::fromUtf8(ssh_get_error(session));

        return false;
    }

    exitCode = SshChannel::exitStatus(channel.get());

    if (exitCode < 0)
    {
        errorMessage =
            QObject::tr("The VPS did not report an exit status for:\n")
            + remoteScriptPath
            + QObject::tr("\nThe connection may have been interrupted.");

        return false;
    }

    return true;
}


// ============================================================
// MAIN INSTALLATION
// ============================================================

void RegistrationWindow::connectToServer()
{
    const QString host =
        ui->ip_address_registration_Edit->text().trimmed();

    const QString username =
        ui->user_name_registartion_vps_edit->text().trimmed();

    const QString portText =
        ui->port_registration_vps_edit->text().trimmed();

    SshLogin login;
    const bool withKey = signInMethod_ && signInMethod_->currentIndex() == 1;
    if (withKey)
    {
        QString keyFile = keyFileEdit_->text().trimmed();
        if (keyFile.startsWith(QStringLiteral("~/")))
            keyFile = QDir::homePath() + keyFile.mid(1);
        QString keyError;
        if (keyFile.isEmpty() || !SshAccess::checkKeyFile(keyFile, keyError))
        {
            QMessageBox::warning(this, QObject::tr("SSH key"),
                                 keyFile.isEmpty() ? QObject::tr("Choose the private key file.") : keyError);
            return;
        }
        login.keyFile = keyFile;
    }
    else
        login.password = ui->password_registration_vps_edit->text();
    const QString password = withKey ? QStringLiteral("-") : login.password;

    bool portOk = false;

    const uint port =
        portText.toUInt(&portOk);

    if (host.isEmpty()
        || username.isEmpty()
        || password.isEmpty()
        || !portOk
        || port == 0
        || port > 65535)
    {
        QMessageBox::warning(
            this,
            QObject::tr("Invalid Input"),
            withKey ? QObject::tr("Please enter a valid IP address, username and port.")
                    : QObject::tr("Please enter a valid IP address, username, port and password.")
            );

        return;
    }

    if (username != "root")
    {
        QMessageBox::warning(
            this,
            QObject::tr("Root Access Required"),
            QObject::tr("For the current installation stage, please connect using the root account.")
            );

        return;
    }

    const QString installerRoot = findInstallerRoot();

    auto localPath =
        [&](const QString& relativePath) -> QString
    {
        return installerRoot + "/" + relativePath;
    };

    QString errorMessage;

    if (!validateLocalScripts(installerRoot, errorMessage))
    {
        QMessageBox::critical(
            this,
            QObject::tr("File Not Found"),
            errorMessage
            );

        return;
    }

    QList<QPair<QString, QString>> fastApiPythonFiles;

    if (!collectFastApiPythonFiles(
            installerRoot,
            fastApiPythonFiles,
            errorMessage))
    {
        QMessageBox::critical(
            this,
            QObject::tr("FastAPI Source Error"),
            errorMessage
            );

        return;
    }

    ui->registration_vps_Button->setEnabled(false);

    SshSessionPtr session(ssh_new());

    if (!session)
    {
        ui->registration_vps_Button->setEnabled(true);

        QMessageBox::critical(
            this,
            QObject::tr("SSH Error"),
            QObject::tr("Could not initialize SSH session.")
            );

        return;
    }

    const QByteArray encodedHost =
        host.toUtf8();

    const QByteArray encodedUsername =
        username.toUtf8();

    unsigned int sshPort = port;
    long connectTimeoutSeconds = 30;

    int optionResult = SSH_OK;

    optionResult |= ssh_options_set(
        session.get(),
        SSH_OPTIONS_HOST,
        encodedHost.constData()
        );

    optionResult |= ssh_options_set(
        session.get(),
        SSH_OPTIONS_USER,
        encodedUsername.constData()
        );

    optionResult |= ssh_options_set(
        session.get(),
        SSH_OPTIONS_PORT,
        &sshPort
        );

    optionResult |= ssh_options_set(
        session.get(),
        SSH_OPTIONS_TIMEOUT,
        &connectTimeoutSeconds
        );

    if (optionResult != SSH_OK)
    {
        ui->registration_vps_Button->setEnabled(true);

        QMessageBox::critical(
            this,
            QObject::tr("SSH Error"),
            QObject::tr("Could not configure SSH connection.")
            );

        return;
    }

    QString error;

    if (!SshHostKey::connectVerified(session.get(), host, port, error))
    {
        ui->registration_vps_Button->setEnabled(true);

        QMessageBox::critical(
            this,
            QObject::tr("Connection Failed"),
            error
            );

        return;
    }

    if (!sshSignIn(session.get(), login, this, error))
    {
        ui->registration_vps_Button->setEnabled(true);

        QMessageBox::critical(
            this,
            QObject::tr("Authentication Failed"),
            error
            );

        return;
    }

    auto *console = new ConsoleWindow(this);

    console->show();
    console->raise();
    console->activateWindow();

    QCoreApplication::processEvents();

    console->appendOutput(
        QObject::tr("Installer directory: ") + installerRoot + "\n\n"
        );


    // ========================================================
    // INSTALLATION FAILURE HANDLER
    // ========================================================

    auto failInstallation =
        [&](const QString& title,
            const QString& message,
            const QString& consoleMessage)
    {
        console->appendError(
            "\n" + consoleMessage + "\n"
            );

        console->finish(-1);

        ui->registration_vps_Button->setEnabled(true);

        QMessageBox::critical(
            this,
            title,
            message
            );
    };


    // ========================================================
    // UPLOAD STEP
    // ========================================================

    auto uploadStep =
        [&](const QString& localFile,
            const QString& remotePath,
            const QString& displayName) -> bool
    {
        console->appendOutput(
            QObject::tr("Uploading ") + displayName + QObject::tr(" to VPS...\n")
            );

        errorMessage.clear();

        if (!uploadPythonScript(
                session.get(),
                localFile,
                remotePath,
                errorMessage))
        {
            failInstallation(
                QObject::tr("Upload Failed"),
                errorMessage,
                QObject::tr("UPLOAD FAILED:\n") + errorMessage
                );

            return false;
        }

        console->appendOutput(
            displayName + QObject::tr(" uploaded successfully.\n\n")
            );

        return true;
    };


    // ========================================================
    // EXECUTION STEP
    // ========================================================

    auto executeStep =
        [&](const QString& remotePath,
            const QStringList& arguments,
            const QString& displayName) -> bool
    {
        console->appendOutput(
            QObject::tr("Starting ") + displayName + "...\n\n"
            );

        int exitCode = -1;

        errorMessage.clear();

        const bool executed =
            executePythonScript(
                session.get(),
                console,
                remotePath,
                arguments,
                exitCode,
                errorMessage
                );

        if (!executed || exitCode != 0)
        {
            const QString details =
                executed
                    ? QObject::tr("Exit code: %1").arg(exitCode)
                    : errorMessage;

            failInstallation(
                displayName + QObject::tr(" Failed"),
                details,
                displayName.toUpper() + QObject::tr(" FAILED:\n") + details
                );

            return false;
        }

        console->appendOutput(
            "\n" + displayName + QObject::tr(" completed successfully.\n\n")
            );

        return true;
    };


    // ========================================================
    // VERIFICATION STEP
    // ========================================================

    auto runVerification =
        [&](const QString& title,
            const QString& remoteScriptPath,
            const QStringList& arguments) -> bool
    {
        console->appendOutput(
            "\n------------------------------------------------------------\n"
            + title
            + "\n------------------------------------------------------------\n"
            );

        console->appendOutput(
            QObject::tr("Command: python3 ")
            + remoteScriptPath
            + (arguments.isEmpty()
                   ? QString()
                   : " " + arguments.join(" "))
            + "\n\n"
            );

        int verificationExitCode = -1;

        errorMessage.clear();

        const bool executed =
            executePythonScript(
                session.get(),
                console,
                remoteScriptPath,
                arguments,
                verificationExitCode,
                errorMessage
                );

        if (!executed)
        {
            console->appendError(
                QObject::tr("\nVERIFICATION EXECUTION FAILED:\n")
                + errorMessage
                + "\n"
                );

            return false;
        }

        if (verificationExitCode != 0)
        {
            console->appendError(
                QObject::tr("\nVERIFICATION FAILED.\nExit code: ")
                + QString::number(verificationExitCode)
                + "\n"
                );

            return false;
        }

        console->appendOutput(
            QObject::tr("\nVERIFICATION PASSED. Exit code: 0\n")
            );

        return true;
    };

    auto banner =
        [&](const QString& consoleTitle, const QString& text)
    {
        console->setConsoleTitle(consoleTitle);

        console->appendOutput(
            "\n\n============================================================\n"
            + text
            + "\n============================================================\n\n"
            );
    };


    // ========================================================
    // 1. SYSTEM CHECK
    // ========================================================

    banner(QObject::tr("System Check"),
           QObject::tr("SERVERGUARD CENTRAL - SYSTEM CHECK"));

    if (!uploadStep(
            localPath(REL_SYSTEM_CHECK),
            REMOTE_SYSTEM_CHECK_PATH,
            "system_check.py"))
        return;

    if (!executeStep(
            REMOTE_SYSTEM_CHECK_PATH,
            {},
            QObject::tr("System Diagnostics")))
        return;


    // ========================================================
    // 2. UBUNTU UPDATES
    // ========================================================

    banner(QObject::tr("Ubuntu System Updates"),
           QObject::tr("SERVERGUARD CENTRAL - UBUNTU SYSTEM UPDATES"));

    if (!uploadStep(
            localPath(REL_UPDATES_SETUP),
            REMOTE_UPDATES_SETUP_PATH,
            "updates_setup.py"))
        return;

    console->appendOutput(
        QObject::tr("Mode: --apply\nThe script will create and verify backups before applying updates.\n\n")
        );

    if (!executeStep(
            REMOTE_UPDATES_SETUP_PATH,
            {"--apply"},
            QObject::tr("Ubuntu System Updates")))
        return;


    // ========================================================
    // 3. TIME AND NTP
    // ========================================================

    banner(QObject::tr("Time and NTP Setup"),
           QObject::tr("SERVERGUARD CENTRAL - TIMEZONE AND NTP"));

    if (!uploadStep(
            localPath(REL_TIME_SETUP),
            REMOTE_TIME_SETUP_PATH,
            "time_setup.py"))
        return;

    if (!executeStep(
            REMOTE_TIME_SETUP_PATH,
            {},
            QObject::tr("Timezone and NTP Setup")))
        return;


    // ========================================================
    // 4. SERVERGUARD USER
    // ========================================================

    banner(QObject::tr("ServerGuard User Setup"),
           QObject::tr("SERVERGUARD CENTRAL - USER AND DIRECTORY SETUP"));

    if (!uploadStep(
            localPath(REL_USER_SETUP),
            REMOTE_USER_SETUP_PATH,
            "user_setup.py"))
        return;

    if (!executeStep(
            REMOTE_USER_SETUP_PATH,
            {},
            QObject::tr("ServerGuard User and Directory Setup")))
        return;


    // ========================================================
    // 5. POSTGRESQL
    // ========================================================

    banner(QObject::tr("PostgreSQL Installation"),
           QObject::tr("SERVERGUARD CENTRAL - POSTGRESQL INSTALLATION"));

    // All PostgreSQL files are uploaded before any of them runs.
    // schema.sql must sit next to 04_postgresql_database.py:
    // the script reads it from its own directory.
    if (!uploadStep(
            localPath(REL_PG_SETUP),
            REMOTE_POSTGRESQL_SETUP_PATH,
            "01_postgresql_setup.py"))
        return;

    if (!uploadStep(
            localPath(REL_PG_SERVICE),
            REMOTE_POSTGRESQL_SERVICE_PATH,
            "02_postgresql_service.py"))
        return;

    if (!uploadStep(
            localPath(REL_PG_SECURITY),
            REMOTE_POSTGRESQL_SECURITY_PATH,
            "03_postgresql_security.py"))
        return;

    if (!uploadStep(
            localPath(REL_PG_DATABASE),
            REMOTE_POSTGRESQL_DATABASE_PATH,
            "04_postgresql_database.py"))
        return;

    if (!uploadStep(
            localPath(REL_PG_SCHEMA),
            REMOTE_POSTGRESQL_SCHEMA_PATH,
            "schema.sql"))
        return;

    console->appendOutput(
        QObject::tr("\n[1/4] PostgreSQL installation.\n")
        );

    if (!executeStep(
            REMOTE_POSTGRESQL_SETUP_PATH,
            {},
            QObject::tr("PostgreSQL Installation")))
        return;

    console->appendOutput(
        QObject::tr("\n[2/4] PostgreSQL service configuration.\n")
        );

    if (!executeStep(
            REMOTE_POSTGRESQL_SERVICE_PATH,
            {},
            QObject::tr("PostgreSQL Service Setup")))
        return;

    console->appendOutput(
        QObject::tr("\n[3/4] PostgreSQL security configuration.\nMode: --apply\n\n")
        );

    if (!executeStep(
            REMOTE_POSTGRESQL_SECURITY_PATH,
            {"--apply"},
            QObject::tr("PostgreSQL Security Setup")))
        return;

    console->appendOutput(
        QObject::tr("\n[4/4] PostgreSQL database configuration.\n")
        );

    if (!executeStep(
            REMOTE_POSTGRESQL_DATABASE_PATH,
            {},
            QObject::tr("PostgreSQL Database Setup")))
        return;

    console->appendOutput(
        QObject::tr("\nPOSTGRESQL INSTALLATION SEQUENCE COMPLETED.\n")
        );


    // ========================================================
    // 6. FINAL SYSTEM VERIFICATION
    // ========================================================

    banner(QObject::tr("ServerGuard Final Verification"),
           QObject::tr("SERVERGUARD CENTRAL - FINAL SYSTEM VERIFICATION"));

    console->appendOutput(
        QObject::tr("Starting read-only verification of installed components.\n\n")
        );

    const QList<VerificationItem> verificationItems = {
        {
            QObject::tr("Checking Ubuntu, network, firewall and system resources."),
            QObject::tr("SYSTEM CHECK"),
            REMOTE_SYSTEM_CHECK_PATH,
            {},
            QObject::tr("System Verification Failed"),
            QObject::tr("SYSTEM CHECK"),
            QObject::tr("System Check")
        },
        {
            QObject::tr("Checking Ubuntu package manager and updates state."),
            QObject::tr("UBUNTU UPDATES VERIFICATION"),
            REMOTE_UPDATES_SETUP_PATH,
            {"--verify"},
            QObject::tr("Ubuntu Updates Verification Failed"),
            QObject::tr("UBUNTU UPDATES"),
            QObject::tr("Ubuntu Updates")
        },
        {
            QObject::tr("Checking UTC timezone and NTP synchronization."),
            QObject::tr("TIMEZONE AND NTP VERIFICATION"),
            REMOTE_TIME_SETUP_PATH,
            {"--verify"},
            QObject::tr("Time Verification Failed"),
            QObject::tr("TIMEZONE AND NTP"),
            QObject::tr("Timezone and NTP")
        },
        {
            QObject::tr("Checking ServerGuard user, group and directory permissions."),
            QObject::tr("SERVERGUARD USER AND DIRECTORY VERIFICATION"),
            REMOTE_USER_SETUP_PATH,
            {"--verify"},
            QObject::tr("User Setup Verification Failed"),
            QObject::tr("SERVERGUARD USER SETUP"),
            QObject::tr("ServerGuard User and Directories")
        },
        {
            QObject::tr("Checking PostgreSQL installation."),
            QObject::tr("POSTGRESQL INSTALLATION VERIFICATION"),
            REMOTE_POSTGRESQL_SETUP_PATH,
            {"--verify"},
            QObject::tr("PostgreSQL Verification Failed"),
            QObject::tr("POSTGRESQL INSTALLATION"),
            QObject::tr("PostgreSQL Installation")
        },
        {
            QObject::tr("Checking PostgreSQL service and autostart."),
            QObject::tr("POSTGRESQL SERVICE VERIFICATION"),
            REMOTE_POSTGRESQL_SERVICE_PATH,
            {"--verify"},
            QObject::tr("PostgreSQL Service Verification Failed"),
            QObject::tr("POSTGRESQL SERVICE"),
            QObject::tr("PostgreSQL Service")
        },
        {
            QObject::tr("Checking PostgreSQL security configuration."),
            QObject::tr("POSTGRESQL SECURITY VERIFICATION"),
            REMOTE_POSTGRESQL_SECURITY_PATH,
            {"--verify"},
            QObject::tr("PostgreSQL Security Verification Failed"),
            QObject::tr("POSTGRESQL SECURITY"),
            QObject::tr("PostgreSQL Security")
        },
        {
            QObject::tr("Checking PostgreSQL database and schema."),
            QObject::tr("POSTGRESQL DATABASE VERIFICATION"),
            REMOTE_POSTGRESQL_DATABASE_PATH,
            {"--verify"},
            QObject::tr("PostgreSQL Database Verification Failed"),
            QObject::tr("POSTGRESQL DATABASE"),
            QObject::tr("PostgreSQL Database")
        }
    };

    for (int i = 0; i < verificationItems.size(); ++i)
    {
        const VerificationItem& item = verificationItems.at(i);

        console->appendOutput(
            "\n[" + QString::number(i + 1)
            + "/" + QString::number(verificationItems.size())
            + "] " + item.description + "\n"
            );

        if (!runVerification(
                item.title,
                item.remotePath,
                item.arguments))
        {
            failInstallation(
                item.failureTitle,
                QObject::tr("The verification failed:\n") + item.title + QObject::tr(
                                        "\n\nReview the ConsoleWindow output for details."),
                QObject::tr("FINAL VERIFICATION FAILED AT ") + item.failureTag + "."
                );

            return;
        }
    }


    // ========================================================
    // 9. FASTAPI: UPLOAD ALL PYTHON FILES TO STAGING
    // ========================================================

    banner(QObject::tr("ServerGuard FastAPI Files"),
           QObject::tr("SERVERGUARD CENTRAL - FASTAPI FILE DEPLOYMENT"));

    console->appendOutput(
        QObject::tr("Local FastAPI source directory:\n")
        + QDir::cleanPath(installerRoot + "/fastapi")
        + QObject::tr("\nRemote staging directory:\n")
        + REMOTE_FASTAPI_SOURCE_DIRECTORY
        + QObject::tr("\nFinal deployment directory:\n")
        + REMOTE_FASTAPI_DIRECTORY
        + QObject::tr("\n\nPython files discovered: ")
        + QString::number(fastApiPythonFiles.size())
        + "\n\n"
        );

    // Clear old staging contents first. This avoids stale modules from
    // an earlier deployment being imported accidentally.
    console->appendOutput(
        QObject::tr("Preparing a clean FastAPI staging directory...\n")
        );

    errorMessage.clear();

    if (!resetRemoteStagingDirectory(
            session.get(),
            REMOTE_FASTAPI_SOURCE_DIRECTORY,
            errorMessage))
    {
        failInstallation(
            QObject::tr("FastAPI Staging Preparation Failed"),
            errorMessage,
            QObject::tr("FASTAPI STAGING PREPARATION FAILED:\n") + errorMessage
            );
        return;
    }

    // Upload every .py file recursively. The relative directory structure
    // is preserved, so Python packages and nested modules remain importable.
    for (const QPair<QString, QString>& sourceFile : fastApiPythonFiles)
    {
        const QString remotePath =
            REMOTE_FASTAPI_SOURCE_DIRECTORY
            + "/"
            + sourceFile.second;

        if (!uploadStep(
                sourceFile.first,
                remotePath,
                sourceFile.second))
        {
            return;
        }
    }

    console->appendOutput(
        QObject::tr("\nAll ")
        + QString::number(fastApiPythonFiles.size())
        + QObject::tr(" Python files were uploaded to the staging directory.\nDirectory structure was preserved.\n\n")
        );


    // ========================================================
    // 10. HTTPS/SSL + AUTH API SERVICE
    // ========================================================
    //
    // setup_https.py: installs nginx, deploys the complete FastAPI
    // source tree (all uploaded Python files and package directories),
    // creates the venv, installs Python packages, creates the systemd
    // service, certificate, nginx configuration and firewall rules.

    banner(QObject::tr("HTTPS/SSL Setup"),
           QObject::tr("SERVERGUARD CENTRAL - HTTPS/SSL SETUP"));

    // The address entered here is the one known to work, also in a private
    // network. Agents and invitations receive it.
    if (!executeStep(
            REMOTE_SETUP_HTTPS_STAGING_PATH,
            {"--api-host", host},
            QObject::tr("HTTPS/SSL Setup (nginx + certificate + systemd service)")))
        return;

    // Verify that every Python source file uploaded to staging was copied
    // into the final deployment directory with the same relative path.
    for (const QPair<QString, QString>& sourceFile : fastApiPythonFiles)
    {
        const QString deployedFile =
            REMOTE_FASTAPI_DIRECTORY + "/" + sourceFile.second;

        if (!remoteFileExists(session.get(), deployedFile))
        {
            failInstallation(
                QObject::tr("FastAPI Deployment Failed"),
                QObject::tr("A Python source file is missing from the final VPS deployment:\n")
                    + deployedFile,
                QObject::tr("FASTAPI DEPLOYMENT CHECK FAILED:\n") + deployedFile
                );

            return;
        }
    }

    const QStringList requiredDeployedFiles = {
        REMOTE_AUTH_API_DEPLOYED_PATH,
        REMOTE_SERVER_DEPLOYED_PATH,
        REMOTE_FASTAPI_PYTHON
    };

    for (const QString& deployedFile : requiredDeployedFiles)
    {
        if (!remoteFileExists(session.get(), deployedFile))
        {
            failInstallation(
                QObject::tr("FastAPI Deployment Failed"),
                QObject::tr("A required deployment file is missing on the VPS:\n")
                    + deployedFile,
                QObject::tr("FASTAPI DEPLOYMENT CHECK FAILED:\n") + deployedFile
                );

            return;
        }
    }

    console->appendOutput(
        QObject::tr("FastAPI deployment verified on the VPS.\nAll ")
        + QString::number(fastApiPythonFiles.size())
        + QObject::tr(" Python source files are present in the deployment directory.\nNginx is listening on port "
                      "8000, Auth API on 127.0.0.1:8001.\n\n")
        );


    // ========================================================
    // 11. INSTALLATION SUMMARY
    // ========================================================

    QString summary =
        QObject::tr("\n\n============================================================\nSERVERGUARD CENTRAL - "
                    "INSTALLATION STAGE 1 FINISHED\n"
                    "============================================================\n\nINSTALLATION RESULTS:\n1. "
                    "System diagnostics completed.\n2. Ubuntu system updates applied.\n3. UTC timezone and NTP "
                    "setup completed.\n4. ServerGuard system user, group, directories and permissions "
                    "configured.\n5. PostgreSQL installed, secured and database schema created.\n6. All FastAPI "
                    "Python files deployed recursively, HTTPS/SSL (nginx + certificate) configured.\n\nFINAL "
                    "VERIFICATION RESULTS:\n");

    for (int i = 0; i < verificationItems.size(); ++i)
    {
        summary +=
            QString::number(i + 1)
            + ". "
            + verificationItems.at(i).resultLabel
            + QObject::tr(": PASSED\n");
    }

    summary += "\n============================================================\n";

    console->appendOutput(summary);

    // The administrator window opens a new connection. A fresh system may have
    // replaced its SSH keys since this one was opened.
    bool hostKeyChanged = false;
    QString hostKeyError;

    if (!SshHostKey::rememberCurrentKey(
            session.get(), host, port, hostKeyChanged, hostKeyError))
    {
        console->appendError(
            QObject::tr("\nWARNING: the current SSH key of the server could not be checked: ")
            + hostKeyError + "\n"
            );
    }
    else if (hostKeyChanged)
    {
        console->appendOutput(
            QObject::tr("\nThe server has replaced its SSH key during the setup. The new key was received through "
                        "the verified connection.\n")
            );
    }

    const bool apiReachable = isPortReachable(host, CENTRAL_API_PORT);

    if (!apiReachable)
    {
        console->appendError(
            QObject::tr("\nWARNING: TCP port %1 of %2 is not reachable from this computer. Open it in the firewall "
                        "of the hosting provider.\n")
                .arg(CENTRAL_API_PORT)
                .arg(host)
            );
    }

    console->finish(0);

    ui->registration_vps_Button->setEnabled(true);


    // ========================================================
    // 12. OPEN ADMINISTRATOR REGISTRATION
    // ========================================================

    if (!apiReachable)
    {
        QMessageBox::warning(
            this,
            QObject::tr("Port Is Closed"),
            QObject::tr("ServerGuard Central is installed, but TCP port %1 of %2 is not reachable from this "
                        "computer.\n\nOpen this port in the firewall (security group) of the hosting provider. Until "
                        "then nobody can sign in and agents cannot connect.\n\nThe administrator can already be "
                        "registered: this uses SSH.")
                .arg(CENTRAL_API_PORT)
                .arg(host)
            );
    }

    QMessageBox::information(
        this,
        QObject::tr("Installation Stage 1 Completed"),
        QObject::tr("ServerGuard Central installation stage 1 completed successfully.\n\nUbuntu setup: "
                    "completed.\nPostgreSQL setup: completed.\nFinal verification: passed.\nFastAPI + HTTPS/SSL: "
                    "deployed and verified.\n\nThe administrator registration window will now open.")
        );

    if (login.usesKey())
    {
        // Updates of this Central from Desktop sign in with the same key (SshAccess).
        SshAccess::Choice choice;
        choice.method = SshAccess::Method::KeyFile;
        choice.keyFile = login.keyFile;
        QString saveError;
        if (!SshAccess::save(host, sshPort, username, choice, saveError)
            || !SshAccess::saveAccount(host, {username, sshPort}, saveError))
            qWarning() << "SSH access of Central not remembered:" << saveError;
    }

    // No parent: the window must be a real top-level window.
    // (A QMainWindow created with a parent but without Qt::Window
    // is embedded into the parent instead of opening separately.)
    auto *administratorWindow =
        new AdministratorWindow(
            host,
            sshPort,
            username,
            login,
            nullptr
            );

    administratorWindow->setAttribute(
        Qt::WA_DeleteOnClose
        );

    // Closed without a registration: back to this window.
    connect(
        administratorWindow,
        &QObject::destroyed,
        this,
        [this]()
        {
            show();
            raise();
            activateWindow();
        }
        );

    // Registered: this window is not needed any more. It goes together with
    // the login window, and then StartWindow returns.
    connect(
        administratorWindow,
        &AdministratorWindow::loginOpened,
        this,
        [this, administratorWindow](QWidget *loginWindow)
        {
            disconnect(administratorWindow, nullptr, this, nullptr);
            connect(loginWindow, &QObject::destroyed, this, &QObject::deleteLater);
        }
        );

    administratorWindow->show();
    administratorWindow->raise();
    administratorWindow->activateWindow();

    console->close();
    hide();
}