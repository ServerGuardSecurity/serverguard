#include "administratorwindow.h"
#include "auth/login/loginwindow.h"
#include "common/secureconfig.h"

#include <libssh/libssh.h>

#include <QWidget>
#include <QVBoxLayout>
#include <QFormLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QMessageBox>
#include <QRegularExpression>
#include <QFrame>
#include <QElapsedTimer>
#include <QCoreApplication>
#include <QThread>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QByteArray>
#include <QStringList>
#include <QDebug>
#include <QApplication>
#include <QDir>
#include <QFileInfo>
#include <QUrl>

#include <memory>

namespace
{

constexpr int CENTRAL_API_PORT = 8000;

const QString CENTRAL_CONFIG_REMOTE_PATH =
    "/opt/serverguard/central_config.dat";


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

using SshChannelPtr =
    std::unique_ptr<ssh_channel_struct, SshChannelDeleter>;


QString shellQuote(const QString& value)
{
    QString escaped = value;
    escaped.replace("'", "'\\''");

    return "'" + escaped + "'";
}


// Deployment directory created by setup_https.py during stage 1.
// (Registration Window uploads the files to ".../fastapi_src";
//  setup_https.py copies them here.)
QString pythonDirectory()
{
    return "/opt/serverguard/installer/fastapi";
}


QString pythonScriptPath()
{
    return pythonDirectory() + "/server.py";
}


QString pythonEnvironmentPath()
{
    return pythonDirectory() + "/.venv";
}


QString pythonExecutablePath()
{
    return pythonEnvironmentPath() + "/bin/python";
}


// Same path as in loginwindow.cpp and viewerwindow.cpp:
// %APPDATA%\ServerGuard\Central\central_config.dat
QString localCentralConfigPath()
{
    const QString appDataPath =
        qEnvironmentVariable("APPDATA").trimmed();

    if (appDataPath.isEmpty())
        return QString();

    return QDir(appDataPath).filePath(
        "ServerGuard/Central/central_config.dat"
        );
}


// A SSH read can split a multi-byte UTF-8 character between two chunks.
// Data is therefore accumulated as bytes and decoded only once at the end.


// The registration script prints one JSON object. Be tolerant of
// extra lines (warnings) printed before it: try the whole output first,
// then the last line that looks like a JSON object.
QJsonObject parseJsonObjectResponse(const QString& output, bool& ok)
{
    ok = false;

    const QByteArray raw = output.toUtf8();

    QJsonDocument document = QJsonDocument::fromJson(raw);

    if (document.isObject())
    {
        ok = true;
        return document.object();
    }

    const QStringList lines =
        output.split('\n', Qt::SkipEmptyParts);

    for (int i = lines.size() - 1; i >= 0; --i)
    {
        const QString line = lines.at(i).trimmed();

        if (!line.startsWith('{'))
            continue;

        document = QJsonDocument::fromJson(line.toUtf8());

        if (document.isObject())
        {
            ok = true;
            return document.object();
        }
    }

    return QJsonObject();
}

}


// ============================================================================
// Constructor
// ============================================================================

AdministratorWindow::AdministratorWindow(
    const QString& host,
    unsigned int port,
    const QString& username,
    const QString& sshPassword,
    QWidget *parent
    )
    : QMainWindow(parent),
    firstNameEdit(nullptr),
    lastNameEdit(nullptr),
    emailEdit(nullptr),
    loginEdit(nullptr),
    passwordEdit(nullptr),
    confirmPasswordEdit(nullptr),
    registerButton(nullptr),
    serverHost(host),
    serverPort(port),
    serverUsername(username),
    serverPassword(sshPassword)
{
    setupUi();
    applyStyle();

    setWindowTitle("ServerGuard Central - Administrator Registration");

    setMinimumSize(520, 680);
    resize(560, 720);
}


// ============================================================================
// UI
// ============================================================================

void AdministratorWindow::setupUi()
{
    QWidget *centralWidget = new QWidget(this);
    setCentralWidget(centralWidget);

    QVBoxLayout *mainLayout = new QVBoxLayout(centralWidget);

    mainLayout->setContentsMargins(45, 35, 45, 35);
    mainLayout->setSpacing(18);

    QLabel *logoLabel = new QLabel(
        "SERVERGUARD",
        centralWidget
        );

    logoLabel->setObjectName("logoLabel");
    logoLabel->setAlignment(Qt::AlignCenter);

    QLabel *titleLabel = new QLabel(
        "Create Super Administrator",
        centralWidget
        );

    titleLabel->setObjectName("titleLabel");
    titleLabel->setAlignment(Qt::AlignCenter);

    QLabel *descriptionLabel = new QLabel(
        "Create the primary administrator account for ServerGuard Central.",
        centralWidget
        );

    descriptionLabel->setObjectName("descriptionLabel");
    descriptionLabel->setAlignment(Qt::AlignCenter);
    descriptionLabel->setWordWrap(true);

    mainLayout->addWidget(logoLabel);
    mainLayout->addWidget(titleLabel);
    mainLayout->addWidget(descriptionLabel);

    QFrame *separator = new QFrame(centralWidget);

    separator->setFrameShape(QFrame::HLine);
    separator->setObjectName("separator");

    mainLayout->addWidget(separator);

    QFormLayout *formLayout = new QFormLayout();

    formLayout->setSpacing(14);
    formLayout->setLabelAlignment(Qt::AlignLeft);

    formLayout->setFieldGrowthPolicy(
        QFormLayout::AllNonFixedFieldsGrow
        );

    firstNameEdit = new QLineEdit(centralWidget);
    firstNameEdit->setPlaceholderText("Enter first name");
    firstNameEdit->setMaxLength(100);

    lastNameEdit = new QLineEdit(centralWidget);
    lastNameEdit->setPlaceholderText("Enter last name");
    lastNameEdit->setMaxLength(100);

    emailEdit = new QLineEdit(centralWidget);
    emailEdit->setPlaceholderText("admin@example.com");
    emailEdit->setMaxLength(254);

    loginEdit = new QLineEdit(centralWidget);
    loginEdit->setPlaceholderText("Enter login");
    loginEdit->setMaxLength(64);

    passwordEdit = new QLineEdit(centralWidget);
    passwordEdit->setPlaceholderText("Enter password");
    passwordEdit->setEchoMode(QLineEdit::Password);
    passwordEdit->setMaxLength(128);

    confirmPasswordEdit = new QLineEdit(centralWidget);
    confirmPasswordEdit->setPlaceholderText("Confirm password");
    confirmPasswordEdit->setEchoMode(QLineEdit::Password);
    confirmPasswordEdit->setMaxLength(128);

    formLayout->addRow("First name:", firstNameEdit);
    formLayout->addRow("Last name:", lastNameEdit);
    formLayout->addRow("Email address:", emailEdit);
    formLayout->addRow("Login:", loginEdit);
    formLayout->addRow("Password:", passwordEdit);
    formLayout->addRow("Confirm password:", confirmPasswordEdit);

    mainLayout->addLayout(formLayout);

    QLabel *passwordHint = new QLabel(
        "Password must contain at least 12 characters.",
        centralWidget
        );

    passwordHint->setObjectName("hintLabel");
    passwordHint->setWordWrap(true);

    mainLayout->addWidget(passwordHint);

    registerButton = new QPushButton(
        "Register Super Administrator",
        centralWidget
        );

    registerButton->setObjectName("registerButton");
    registerButton->setMinimumHeight(48);
    registerButton->setCursor(Qt::PointingHandCursor);

    mainLayout->addSpacing(10);
    mainLayout->addWidget(registerButton);

    QLabel *informationLabel = new QLabel(
        "Initial ServerGuard Central administrator registration.\n"
        "The server will be accessed through SSH.",
        centralWidget
        );

    informationLabel->setObjectName("informationLabel");
    informationLabel->setAlignment(Qt::AlignCenter);
    informationLabel->setWordWrap(true);

    mainLayout->addWidget(informationLabel);
    mainLayout->addStretch();

    connect(
        registerButton,
        &QPushButton::clicked,
        this,
        &AdministratorWindow::registerAdministrator
        );
}


// ============================================================================
// Style
// ============================================================================

void AdministratorWindow::applyStyle()
{
    setStyleSheet(R"(
        QMainWindow {
            background-color: #111827;
        }

        QWidget {
            color: #E5E7EB;
            font-family: "Segoe UI";
            font-size: 10pt;
        }

        QLabel#logoLabel {
            color: #60A5FA;
            font-size: 16pt;
            font-weight: bold;
            letter-spacing: 3px;
        }

        QLabel#titleLabel {
            color: #F9FAFB;
            font-size: 20pt;
            font-weight: bold;
        }

        QLabel#descriptionLabel {
            color: #9CA3AF;
            font-size: 9pt;
        }

        QLabel#hintLabel {
            color: #9CA3AF;
            font-size: 9pt;
        }

        QLabel#informationLabel {
            color: #FBBF24;
            font-size: 9pt;
            padding: 10px;
        }

        QLineEdit {
            background-color: #1F2937;
            border: 1px solid #374151;
            border-radius: 7px;
            padding: 11px;
            color: #F9FAFB;
            selection-background-color: #2563EB;
            min-height: 20px;
        }

        QLineEdit:focus {
            border: 1px solid #3B82F6;
        }

        QLineEdit::placeholder {
            color: #6B7280;
        }

        QPushButton#registerButton {
            background-color: #2563EB;
            border: none;
            border-radius: 7px;
            color: white;
            font-size: 10pt;
            font-weight: bold;
            padding: 12px;
        }

        QPushButton#registerButton:hover {
            background-color: #1D4ED8;
        }

        QPushButton#registerButton:pressed {
            background-color: #1E40AF;
        }

        QPushButton#registerButton:disabled {
            background-color: #374151;
            color: #9CA3AF;
        }

        QFrame#separator {
            color: #374151;
        }
    )");
}


// ============================================================================
// Input validation
// ============================================================================

bool AdministratorWindow::validateInput()
{
    const QString firstName = firstNameEdit->text().trimmed();
    const QString lastName = lastNameEdit->text().trimmed();
    const QString email = emailEdit->text().trimmed();
    const QString login = loginEdit->text().trimmed();

    const QString password = passwordEdit->text();
    const QString confirmPassword = confirmPasswordEdit->text();

    if (firstName.isEmpty())
    {
        QMessageBox::warning(
            this,
            "Invalid Input",
            "Please enter the administrator's first name."
            );

        firstNameEdit->setFocus();
        return false;
    }

    if (lastName.isEmpty())
    {
        QMessageBox::warning(
            this,
            "Invalid Input",
            "Please enter the administrator's last name."
            );

        lastNameEdit->setFocus();
        return false;
    }

    if (email.isEmpty())
    {
        QMessageBox::warning(
            this,
            "Invalid Input",
            "Please enter an email address."
            );

        emailEdit->setFocus();
        return false;
    }

    const QRegularExpression emailRegex(
        R"(^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$)"
        );

    if (!emailRegex.match(email).hasMatch())
    {
        QMessageBox::warning(
            this,
            "Invalid Email",
            "Please enter a valid email address."
            );

        emailEdit->setFocus();
        return false;
    }

    if (login.isEmpty())
    {
        QMessageBox::warning(
            this,
            "Invalid Input",
            "Please enter a login."
            );

        loginEdit->setFocus();
        return false;
    }

    const QRegularExpression loginRegex(
        R"(^[A-Za-z0-9_.-]{3,64}$)"
        );

    if (!loginRegex.match(login).hasMatch())
    {
        QMessageBox::warning(
            this,
            "Invalid Login",
            "Login must contain 3-64 characters.\n"
            "Allowed characters: letters, numbers, underscore, dot and hyphen."
            );

        loginEdit->setFocus();
        return false;
    }

    if (password.length() < 12)
    {
        QMessageBox::warning(
            this,
            "Weak Password",
            "The password must contain at least 12 characters."
            );

        passwordEdit->setFocus();
        return false;
    }

    if (confirmPassword.isEmpty())
    {
        QMessageBox::warning(
            this,
            "Password Confirmation",
            "Please confirm the password."
            );

        confirmPasswordEdit->setFocus();
        return false;
    }

    if (password != confirmPassword)
    {
        QMessageBox::warning(
            this,
            "Password Mismatch",
            "The passwords do not match."
            );

        confirmPasswordEdit->clear();
        confirmPasswordEdit->setFocus();

        return false;
    }

    return true;
}


// ============================================================================
// SSH remote command
// ============================================================================

bool AdministratorWindow::executeRemoteCommand(
    const QString& command,
    const QByteArray& stdinData,
    QString& stdoutData,
    QString& stderrData,
    int& exitCode,
    QString& errorMessage
    )
{
    stdoutData.clear();
    stderrData.clear();
    exitCode = -1;

    SshSessionPtr session(ssh_new());

    if (!session)
    {
        errorMessage = "Could not initialize SSH session.";
        return false;
    }

    const QByteArray hostBytes = serverHost.toUtf8();
    const QByteArray userBytes = serverUsername.toUtf8();

    unsigned int port = serverPort;
    long connectTimeoutSeconds = 30;

    int optionResult = SSH_OK;

    optionResult |= ssh_options_set(
        session.get(),
        SSH_OPTIONS_HOST,
        hostBytes.constData()
        );

    optionResult |= ssh_options_set(
        session.get(),
        SSH_OPTIONS_USER,
        userBytes.constData()
        );

    optionResult |= ssh_options_set(
        session.get(),
        SSH_OPTIONS_PORT,
        &port
        );

    optionResult |= ssh_options_set(
        session.get(),
        SSH_OPTIONS_TIMEOUT,
        &connectTimeoutSeconds
        );

    if (optionResult != SSH_OK)
    {
        errorMessage = "Could not configure SSH session.";
        return false;
    }

    if (ssh_connect(session.get()) != SSH_OK)
    {
        errorMessage = QString::fromUtf8(
            ssh_get_error(session.get())
            );

        return false;
    }

    const QByteArray passwordBytes = serverPassword.toUtf8();

    if (ssh_userauth_password(
            session.get(),
            nullptr,
            passwordBytes.constData()
            ) != SSH_AUTH_SUCCESS)
    {
        errorMessage = QString::fromUtf8(
            ssh_get_error(session.get())
            );

        return false;
    }

    SshChannelPtr channel(ssh_channel_new(session.get()));

    if (!channel)
    {
        errorMessage = "Could not create SSH channel.";
        return false;
    }

    if (ssh_channel_open_session(channel.get()) != SSH_OK)
    {
        errorMessage = "Could not open SSH channel.";
        return false;
    }

    const QByteArray commandBytes = command.toUtf8();

    if (ssh_channel_request_exec(
            channel.get(),
            commandBytes.constData()
            ) != SSH_OK)
    {
        errorMessage = QString::fromUtf8(
            ssh_get_error(session.get())
            );

        return false;
    }

    if (!stdinData.isEmpty())
    {
        qint64 offset = 0;

        while (offset < stdinData.size())
        {
            const int written = ssh_channel_write(
                channel.get(),
                stdinData.constData() + offset,
                static_cast<uint32_t>(stdinData.size() - offset)
                );

            if (written <= 0)
            {
                errorMessage = "Failed to send registration data.";
                return false;
            }

            offset += written;
        }
    }

    ssh_channel_send_eof(channel.get());

    QElapsedTimer timer;
    timer.start();

    constexpr qint64 timeoutMs = 300000;

    char buffer[4096];

    QByteArray rawStdout;
    QByteArray rawStderr;

    bool readError = false;
    bool timedOut = false;

    while (true)
    {
        const int outBytes = ssh_channel_read_nonblocking(
            channel.get(),
            buffer,
            sizeof(buffer),
            0
            );

        if (outBytes > 0)
            rawStdout.append(buffer, outBytes);

        const int errBytes = ssh_channel_read_nonblocking(
            channel.get(),
            buffer,
            sizeof(buffer),
            1
            );

        if (errBytes > 0)
            rawStderr.append(buffer, errBytes);

        if (outBytes == SSH_ERROR || errBytes == SSH_ERROR)
        {
            readError = true;
            break;
        }

        const bool receivedData = outBytes > 0 || errBytes > 0;

        // Stop only when a read pass returned nothing AND EOF was reached:
        // this guarantees that all buffered output has been collected.
        if (!receivedData && ssh_channel_is_eof(channel.get()))
            break;

        if (timer.elapsed() > timeoutMs)
        {
            timedOut = true;
            break;
        }

        QCoreApplication::processEvents();

        if (!receivedData)
            QThread::msleep(20);
    }

    stdoutData = QString::fromUtf8(rawStdout);
    stderrData = QString::fromUtf8(rawStderr);

    if (timedOut)
    {
        errorMessage = "SSH command timed out.";
        return false;
    }

    if (readError)
    {
        errorMessage =
            "Error while reading the SSH command output:\n"
            + QString::fromUtf8(ssh_get_error(session.get()));

        return false;
    }

    exitCode = ssh_channel_get_exit_status(channel.get());

    if (exitCode < 0)
    {
        errorMessage =
            "The VPS did not report an exit status.\n"
            "The connection may have been interrupted.";

        return false;
    }

    return true;
}


// ============================================================================
// Python environment
// ============================================================================
//
// The virtual environment is normally created by setup_https.py in stage 1.
// This step only checks that it can import everything server.py needs and
// repairs the environment if it cannot. Nothing is reinstalled when the
// environment is already healthy.

bool AdministratorWindow::preparePythonEnvironment(
    QString& errorMessage
    )
{
    QString stdoutData;
    QString stderrData;

    int exitCode = -1;

    const QString venvDirectory =
        shellQuote(pythonEnvironmentPath());

    const QString venvPython =
        shellQuote(pythonExecutablePath());

    const QString prepareCommand =
        "set -e; "
        "export DEBIAN_FRONTEND=noninteractive; "
        "if [ -x " + venvPython + " ] && " + venvPython +
        " -c 'import fastapi, uvicorn, psycopg, argon2, pydantic' "
        ">/dev/null 2>&1; then exit 0; fi; "
        "if ! python3 -m venv " + venvDirectory + " >/dev/null 2>&1; then "
                          "apt-get update; "
                          "apt-get install -y python3-venv python3-pip; "
                          "python3 -m venv " + venvDirectory + "; "
                          "fi; " +
        venvPython + " -m pip install --upgrade pip; " +
        venvPython +
        " -m pip install fastapi uvicorn 'psycopg[binary]' argon2-cffi pydantic";

    if (!executeRemoteCommand(
            prepareCommand,
            {},
            stdoutData,
            stderrData,
            exitCode,
            errorMessage
            ))
    {
        errorMessage += "\n" + stderrData;
        return false;
    }

    if (exitCode != 0)
    {
        errorMessage =
            "Python environment preparation failed.\n"
            + stderrData
            + "\n"
            + stdoutData;

        return false;
    }

    return true;
}


// ============================================================================
// Download Central configuration from VPS
// ============================================================================

bool AdministratorWindow::downloadCentralConfig(
    QString& errorMessage
    )
{
    QString stdoutData;
    QString stderrData;

    int exitCode = -1;

    const QString command =
        "cat -- " + shellQuote(CENTRAL_CONFIG_REMOTE_PATH);

    if (!executeRemoteCommand(
            command,
            {},
            stdoutData,
            stderrData,
            exitCode,
            errorMessage
            ))
    {
        errorMessage =
            "Could not download Central configuration through SSH.\n"
            + errorMessage
            + "\n"
            + stderrData;

        return false;
    }

    if (exitCode != 0)
    {
        errorMessage =
            "Could not read the configuration file from VPS.\n"
            + stderrData;

        return false;
    }

    const QByteArray configData = stdoutData.toUtf8();

    QJsonParseError parseError;

    const QJsonDocument document =
        QJsonDocument::fromJson(configData, &parseError);

    if (parseError.error != QJsonParseError::NoError ||
        !document.isObject())
    {
        errorMessage =
            "The VPS returned an invalid central_config.dat file.\n"
            + parseError.errorString();

        return false;
    }

    const QJsonObject config = document.object();

    if (config.value("config_version").toInt() != 1)
    {
        errorMessage = "Unsupported Central configuration version.";
        return false;
    }

    const QString apiUrl =
        config.value("api_base_url").toString();

    const QUrl parsedUrl(apiUrl);

    if (!parsedUrl.isValid() ||
        parsedUrl.scheme() != "https" ||
        parsedUrl.host().isEmpty() ||
        parsedUrl.port() != CENTRAL_API_PORT)
    {
        errorMessage =
            "The API address in central_config.dat is invalid.";

        return false;
    }

    // Ensure the downloaded configuration points to the VPS
    // used during the current SSH setup.
    QString expectedHost = serverHost;

    if (expectedHost.startsWith("[") && expectedHost.endsWith("]"))
    {
        expectedHost = expectedHost.mid(
            1,
            expectedHost.length() - 2
            );
    }

    if (parsedUrl.host().compare(
            expectedHost,
            Qt::CaseInsensitive
            ) != 0)
    {
        errorMessage =
            "The API address in the downloaded configuration "
            "does not match the SSH server address.";

        return false;
    }

    const QString destination = localCentralConfigPath();

    if (destination.isEmpty())
    {
        errorMessage =
            "Windows APPDATA directory could not be determined.";

        return false;
    }

    // The file is written only in encrypted form (AES-256-GCM, key wrapped by DPAPI).
    QString saveError;

    if (!SecureConfig::saveEncrypted(destination, configData, saveError))
    {
        errorMessage =
            "Could not save encrypted Central configuration:\n"
            + saveError;

        return false;
    }

    qDebug() << "Encrypted Central configuration saved to:"
             << destination;

    return true;
}


// ============================================================================
// Registration
// ============================================================================

bool AdministratorWindow::performRegistration(
    QString& resultMessage,
    QString& errorMessage
    )
{
    QString stdoutData;
    QString stderrData;

    int exitCode = -1;

    // server.py must have been deployed by setup_https.py (stage 1).
    const QString checkScript =
        "test -f " + shellQuote(pythonScriptPath());

    if (!executeRemoteCommand(
            checkScript,
            {},
            stdoutData,
            stderrData,
            exitCode,
            errorMessage
            ))
    {
        return false;
    }

    if (exitCode != 0)
    {
        errorMessage =
            "Registration script was not found:\n"
            + pythonScriptPath()
            + "\n\nRun the server installation stage first.";

        return false;
    }

    if (!preparePythonEnvironment(errorMessage))
    {
        return false;
    }

    const QString command =
        "cd " + shellQuote(pythonDirectory()) +
        " && " +
        shellQuote(pythonExecutablePath()) +
        " " +
        shellQuote(pythonScriptPath()) +
        " --register-stdin"
        " --api-host " + shellQuote(serverHost) +
        " --api-port " + QString::number(CENTRAL_API_PORT);

    QJsonObject payload;

    payload["first_name"] = firstNameEdit->text().trimmed();
    payload["last_name"] = lastNameEdit->text().trimmed();
    payload["email"] = emailEdit->text().trimmed().toLower();
    payload["username"] = loginEdit->text().trimmed();
    payload["password"] = passwordEdit->text();

    const QByteArray jsonData =
        QJsonDocument(payload).toJson(
            QJsonDocument::Compact
            );

    stdoutData.clear();
    stderrData.clear();
    exitCode = -1;

    if (!executeRemoteCommand(
            command,
            jsonData,
            stdoutData,
            stderrData,
            exitCode,
            errorMessage
            ))
    {
        errorMessage += "\n" + stderrData;
        return false;
    }

    bool responseOk = false;

    const QJsonObject response =
        parseJsonObjectResponse(stdoutData, responseOk);

    if (!responseOk)
    {
        errorMessage =
            "The VPS returned an invalid registration response.\n\n"
            + stdoutData
            + "\n"
            + stderrData;

        return false;
    }

    if (!response.value("success").toBool())
    {
        const bool administratorCreated =
            response.value("administrator_created").toBool();

        if (administratorCreated)
        {
            errorMessage =
                response.value("message").toString(
                    "Administrator was created, but configuration creation failed."
                    );

            errorMessage +=
                "\n\nDo not repeat the initial administrator registration.";

            return false;
        }

        errorMessage = response.value("message").toString(
            "Registration failed."
            );

        if (!stderrData.isEmpty())
            errorMessage += "\n\n" + stderrData;

        return false;
    }

    if (exitCode != 0)
    {
        errorMessage =
            "The registration script returned an unexpected exit code.\n"
            + stdoutData
            + "\n"
            + stderrData;

        return false;
    }

    if (!response.value("config_created").toBool())
    {
        errorMessage =
            "Administrator registration succeeded, but the VPS "
            "did not confirm creation of central_config.dat.";

        return false;
    }

    resultMessage = response.value("message").toString(
        "Super Administrator registered successfully."
        );

    return true;
}


// ============================================================================
// Registration button
// ============================================================================

void AdministratorWindow::registerAdministrator()
{
    if (!validateInput())
        return;

    registerButton->setEnabled(false);
    registerButton->setText("Registering...");

    QCoreApplication::processEvents();

    QString resultMessage;
    QString errorMessage;

    bool success = performRegistration(
        resultMessage,
        errorMessage
        );

    if (success)
    {
        registerButton->setText("Downloading configuration...");
        QCoreApplication::processEvents();

        success = downloadCentralConfig(errorMessage);
    }

    registerButton->setEnabled(true);
    registerButton->setText("Register Super Administrator");

    if (success)
    {
        passwordEdit->clear();
        confirmPasswordEdit->clear();

        QMessageBox::information(
            this,
            "Registration Successful",
            resultMessage +
                "\n\nCentral configuration downloaded and encrypted.\n\n"
                "Saved to:\n" +
                localCentralConfigPath()
            );

        LoginWindow *loginWindow =
            new LoginWindow(
                serverHost,
                serverPort,
                serverUsername,
                serverPassword
                );

        loginWindow->setAttribute(Qt::WA_DeleteOnClose);
        loginWindow->show();

        close();
        return;
    }

    QMessageBox::critical(
        this,
        "Registration Failed",
        errorMessage
        );
}