#include "loginwindow.h"
#include "ui_loginwindow.h"
#include "super_admin/window/mainwindow.h"
#include "viewer/viewerwindow.h"
#include "common/secureconfig.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QJsonValue>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QPushButton>
#include <QSslCertificate>
#include <QSslConfiguration>
#include <QSslError>
#include <QStringList>
#include <QUrl>

namespace
{

constexpr int CONFIG_VERSION = 1;

const QString LOGIN_API_PATH = QStringLiteral("/api/v1/auth/login");
const QString HEALTH_API_PATH = QStringLiteral("/health");
const QString ROLE_VIEWER = QStringLiteral("viewer");

QString normalizeFingerprint(QString fingerprint)
{
    fingerprint.remove(':');
    fingerprint.remove(' ');
    fingerprint.remove('\n');
    fingerprint.remove('\r');
    return fingerprint.trimmed().toUpper();
}

QString certificateFingerprint(const QSslCertificate &certificate)
{
    if (certificate.isNull())
        return {};

    return QString::fromLatin1(certificate.digest(QCryptographicHash::Sha256).toHex()).toUpper();
}

bool isValidFingerprint(const QString &fingerprint)
{
    if (fingerprint.size() != 64)
        return false;

    for (const QChar character : fingerprint)
    {
        const bool isHexDigit = character.isDigit()
        || (character >= QLatin1Char('A') && character <= QLatin1Char('F'));

        if (!isHexDigit)
            return false;
    }
    return true;
}

QByteArray stripUtf8Bom(QByteArray data)
{
    if (data.startsWith("\xEF\xBB\xBF"))
        data.remove(0, 3);
    return data;
}

QJsonValue findConfigValue(const QJsonObject &object, const QString &key)
{
    for (auto it = object.constBegin(); it != object.constEnd(); ++it)
    {
        if (it.key().trimmed().compare(key, Qt::CaseInsensitive) == 0)
            return it.value();
    }
    return QJsonValue();
}

QString listKeys(const QJsonObject &object)
{
    const QStringList keys = object.keys();

    if (keys.isEmpty())
        return QStringLiteral("(no keys found)");

    return keys.join(QStringLiteral(", "));
}

void configureCertificatePinning(QNetworkReply *reply, const QString &expectedFingerprint,
                                 QObject *context)
{
    if (!reply)
        return;

    const QString normalizedExpected = normalizeFingerprint(expectedFingerprint);
    reply->setProperty("expectedCertificateFingerprint", normalizedExpected);

    QObject::connect(reply, &QNetworkReply::sslErrors, context,
                     [reply, normalizedExpected](const QList<QSslError> &errors)
                     {
                         Q_UNUSED(errors);

                         const QString actualFingerprint =
                             certificateFingerprint(reply->sslConfiguration().peerCertificate());

                         if (!actualFingerprint.isEmpty() && actualFingerprint == normalizedExpected)
                         {
                             reply->ignoreSslErrors();
                             return;
                         }
                         reply->abort();
                     });
}

}

LoginWindow::LoginWindow(QWidget *parent)
    : LoginWindow(QString(), 22, QString(), QString(), parent)
{
}

LoginWindow::LoginWindow(
    const QString& serverHostValue,
    unsigned int serverPortValue,
    const QString& serverUsernameValue,
    const QString& serverPasswordValue,
    QWidget *parent)
    : QMainWindow(parent),
    serverHost(serverHostValue),
    serverPort(serverPortValue),
    serverUsername(serverUsernameValue),
    serverPassword(serverPasswordValue)
{
    networkManager = new QNetworkAccessManager(this);

    setupUi();

    connect(networkManager, &QNetworkAccessManager::finished,
            this, &LoginWindow::handleLoginResponse);

    if (!loadConfiguration())
    {
        loginButton->setEnabled(false);
        return;
    }

    statusLabel->setText(QStringLiteral("Central server configured."));
}

bool LoginWindow::loadConfiguration()
{
    const QString appDataPath = qEnvironmentVariable("APPDATA").trimmed();

    if (appDataPath.isEmpty())
    {
        QMessageBox::critical(this, QStringLiteral("Configuration Error"),
                              QStringLiteral("Windows APPDATA directory could not be determined."));
        return false;
    }

    const QString configDirectory =
        QDir(appDataPath).filePath(QStringLiteral("ServerGuard/Central"));

    const QString configPath =
        QDir(configDirectory).filePath(QStringLiteral("central_config.dat"));

    QByteArray configData;
    QString decryptError;

    if (!SecureConfig::loadDecrypted(configPath, configData, decryptError))
    {
        QMessageBox::critical(this, QStringLiteral("Configuration Error"),
                              QStringLiteral("Could not read central_config.dat:\n\n") + decryptError
                                  + QStringLiteral("\n\nPath:\n") + QDir::toNativeSeparators(configPath));
        return false;
    }

    configData = stripUtf8Bom(configData);

    QJsonParseError parseError;
    const QJsonDocument document = QJsonDocument::fromJson(configData, &parseError);

    if (parseError.error != QJsonParseError::NoError || !document.isObject())
    {
        QMessageBox::critical(this, QStringLiteral("Configuration Error"),
                              QStringLiteral("central_config.dat contains invalid JSON:\n")
                                  + parseError.errorString() + QStringLiteral("\n\nFile starts with:\n")
                                  + QString::fromUtf8(configData.left(200)));
        return false;
    }

    const QJsonObject config = document.object();

    const QJsonValue versionValue = findConfigValue(config, QStringLiteral("config_version"));

    if (versionValue.toInt(-1) != CONFIG_VERSION)
    {
        QMessageBox::critical(this, QStringLiteral("Configuration Error"),
                              QStringLiteral("Unsupported or missing config_version in central_config.dat.\n\n"
                                             "Expected: 1\nKeys found: ") + listKeys(config));
        return false;
    }

    const QJsonValue apiValue = findConfigValue(config, QStringLiteral("api_base_url"));

    if (apiValue.isUndefined() || apiValue.isNull())
    {
        QMessageBox::critical(this, QStringLiteral("Configuration Error"),
                              QStringLiteral("api_base_url was not found in central_config.dat.\n\nKeys found: ")
                                  + listKeys(config) + QStringLiteral("\n\nPath:\n")
                                  + QDir::toNativeSeparators(configPath));
        return false;
    }

    apiBaseUrl = apiValue.toString().trimmed();

    while (apiBaseUrl.endsWith(QLatin1Char('/')))
        apiBaseUrl.chop(1);

    if (apiBaseUrl.isEmpty())
    {
        QMessageBox::critical(this, QStringLiteral("Configuration Error"),
                              QStringLiteral("api_base_url is empty in central_config.dat."));
        return false;
    }

    const QUrl url(apiBaseUrl);

    if (!url.isValid()
        || url.scheme().compare(QStringLiteral("https"), Qt::CaseInsensitive) != 0
        || url.host().isEmpty()
        || !url.userInfo().isEmpty())
    {
        QMessageBox::critical(this, QStringLiteral("Configuration Error"),
                              QStringLiteral("Invalid api_base_url in central_config.dat:\n\n") + apiBaseUrl
                                  + QStringLiteral("\n\nExpected a value like https://host:8000"));
        return false;
    }

    const QJsonValue fingerprintValue =
        findConfigValue(config, QStringLiteral("certificate_sha256"));

    const QString normalizedFingerprint =
        normalizeFingerprint(fingerprintValue.toString().trimmed());

    if (!isValidFingerprint(normalizedFingerprint))
    {
        QMessageBox::critical(this, QStringLiteral("Certificate Configuration Error"),
                              QStringLiteral("A valid SHA-256 certificate_sha256 is required "
                                             "in central_config.dat.\n\nKeys found: ") + listKeys(config));
        return false;
    }

    serverHost = url.host();
    serverPort = 22;

    setProperty("centralCertificateFingerprint", normalizedFingerprint);
    return true;
}

void LoginWindow::setupUi()
{
    Ui::LoginWindow ui;
    ui.setupUi(this);

    usernameEdit = ui.usernameEdit;
    passwordEdit = ui.passwordEdit;
    loginButton = ui.loginButton;
    statusLabel = ui.statusLabel;

    connect(loginButton, &QPushButton::clicked, this, &LoginWindow::login);
    connect(passwordEdit, &QLineEdit::returnPressed, this, &LoginWindow::login);
    connect(usernameEdit, &QLineEdit::returnPressed, this, [this]() { passwordEdit->setFocus(); });
}

void LoginWindow::login()
{
    const QString username = usernameEdit->text().trimmed();
    const QString password = passwordEdit->text();

    if (username.isEmpty())
    {
        QMessageBox::warning(this, QStringLiteral("Login"),
                             QStringLiteral("Enter administrator username."));
        usernameEdit->setFocus();
        return;
    }

    if (password.isEmpty())
    {
        QMessageBox::warning(this, QStringLiteral("Login"),
                             QStringLiteral("Enter administrator password."));
        passwordEdit->setFocus();
        return;
    }

    pendingUsername = username;
    pendingPassword = password;

    setLoginEnabled(false);
    statusLabel->setText(QStringLiteral("Checking Central API..."));

    QNetworkRequest request(QUrl(apiBaseUrl + HEALTH_API_PATH));
    request.setTransferTimeout(10000);
    request.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));

    QNetworkReply *reply = networkManager->get(request);

    configureCertificatePinning(reply, property("centralCertificateFingerprint").toString(), this);

    reply->setProperty("healthCheck", true);
}

void LoginWindow::sendLoginRequest()
{
    QJsonObject payload;
    payload.insert(QStringLiteral("username"), pendingUsername);
    payload.insert(QStringLiteral("password"), pendingPassword);

    const QByteArray requestData = QJsonDocument(payload).toJson(QJsonDocument::Compact);

    QNetworkRequest request(QUrl(apiBaseUrl + LOGIN_API_PATH));
    request.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));
    request.setRawHeader("Accept", "application/json");
    request.setTransferTimeout(15000);

    QNetworkReply *reply = networkManager->post(request, requestData);

    configureCertificatePinning(reply, property("centralCertificateFingerprint").toString(), this);

    reply->setProperty("healthCheck", false);
    statusLabel->setText(QStringLiteral("Authenticating administrator..."));
}

void LoginWindow::handleLoginResponse(QNetworkReply *reply)
{
    if (!reply)
    {
        setLoginEnabled(true);
        return;
    }

    const bool healthCheck = reply->property("healthCheck").toBool();
    const QByteArray responseData = reply->readAll();
    const QNetworkReply::NetworkError networkError = reply->error();
    const QString errorText = reply->errorString();
    const int httpStatus = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();

    const QString expectedFingerprint =
        normalizeFingerprint(reply->property("expectedCertificateFingerprint").toString());

    const QString actualFingerprint =
        certificateFingerprint(reply->sslConfiguration().peerCertificate());

    const bool certificateMatches = !actualFingerprint.isEmpty()
                                    && isValidFingerprint(expectedFingerprint)
                                    && actualFingerprint == expectedFingerprint;

    reply->deleteLater();

    if (!certificateMatches)
    {
        setLoginEnabled(true);
        pendingPassword.clear();
        passwordEdit->clear();

        QMessageBox::critical(this, QStringLiteral("TLS Certificate Error"),
                              QStringLiteral("The Central API certificate does not match "
                                             "the trusted ServerGuard certificate.\n\nConnection rejected."));

        statusLabel->setText(QStringLiteral("Certificate verification failed."));
        return;
    }

    if (healthCheck)
    {
        if (networkError != QNetworkReply::NoError || httpStatus != 200)
        {
            setLoginEnabled(true);
            pendingPassword.clear();

            QMessageBox::critical(this, QStringLiteral("Central API Error"),
                                  QStringLiteral("The authentication API is not responding.\n\n") + errorText
                                      + QStringLiteral("\n\nCheck the Central API service."));

            statusLabel->setText(QStringLiteral("Central API unavailable."));
            return;
        }

        sendLoginRequest();
        return;
    }

    setLoginEnabled(true);
    pendingPassword.clear();

    if (networkError != QNetworkReply::NoError && httpStatus == 0)
    {
        QMessageBox::critical(this, QStringLiteral("Connection Error"),
                              QStringLiteral("Could not communicate with Central API.\n\n") + errorText);

        passwordEdit->clear();
        statusLabel->setText(QStringLiteral("Connection error."));
        return;
    }

    QJsonParseError parseError;
    const QJsonDocument document = QJsonDocument::fromJson(responseData, &parseError);

    if (parseError.error != QJsonParseError::NoError || !document.isObject())
    {
        QMessageBox::critical(this, QStringLiteral("Server Response"),
                              QStringLiteral("Central API returned invalid JSON."));

        passwordEdit->clear();
        statusLabel->setText(QStringLiteral("Invalid API response."));
        return;
    }

    const QJsonObject response = document.object();
    const bool success = response.value(QStringLiteral("success")).toBool(false);
    const QString message = response.value(QStringLiteral("message")).toString();

    if (httpStatus != 200 || !success)
    {
        QMessageBox::warning(this, QStringLiteral("Login Failed"),
                             message.isEmpty() ? QStringLiteral("Invalid username or password.") : message);

        passwordEdit->clear();
        passwordEdit->setFocus();
        statusLabel->setText(QStringLiteral("Authentication failed."));
        return;
    }

    const QString token = response.value(QStringLiteral("token")).toString();

    if (token.isEmpty())
    {
        QMessageBox::critical(this, QStringLiteral("Authentication Error"),
                              QStringLiteral("Central API did not return an authentication token."));

        statusLabel->setText(QStringLiteral("Missing authentication token."));
        return;
    }

    const QJsonObject administrator = response.value(QStringLiteral("administrator")).toObject();
    const QString authenticatedUsername = administrator.value(QStringLiteral("username")).toString();

    const QString role =
        administrator.value(QStringLiteral("role")).toString().trimmed().toLower();

    if (role.isEmpty())
    {
        QMessageBox::critical(this, QStringLiteral("Authentication Error"),
                              QStringLiteral("Central API did not return the administrator role.\n\n"
                                             "Access denied. Check that the server is up to date."));

        passwordEdit->clear();
        statusLabel->setText(QStringLiteral("Missing administrator role."));
        return;
    }

    const bool mustChangePassword =
        administrator.value(QStringLiteral("must_change_password")).toBool(false);

    passwordEdit->clear();
    statusLabel->setText(QStringLiteral("Authentication successful."));

    emit authenticationSucceeded(authenticatedUsername, token);

    QWidget *mainWindow = nullptr;

    if (role == ROLE_VIEWER)
    {
        mainWindow = new ViewerWindow(apiBaseUrl, token, authenticatedUsername);
    }
    else
    {
        mainWindow = new MainWindow(serverHost, serverPort, serverUsername,
                                    serverPassword, authenticatedUsername, token);
    }

    mainWindow->setAttribute(Qt::WA_DeleteOnClose);

    connect(mainWindow, &QObject::destroyed, this, [this]()
            {
                show();
                raise();
                activateWindow();
                setLoginEnabled(true);
            });

    hide();
    mainWindow->show();
    mainWindow->raise();
    mainWindow->activateWindow();

    if (mustChangePassword)
    {
        QMessageBox::warning(this, QStringLiteral("Password Change Required"),
                             QStringLiteral("The server requires you to change your password."));
    }
}

void LoginWindow::setLoginEnabled(bool enabled)
{
    loginButton->setEnabled(enabled);
    usernameEdit->setEnabled(enabled);
    passwordEdit->setEnabled(enabled);
    loginButton->setText(enabled ? QStringLiteral("Sign In") : QStringLiteral("Connecting..."));
}