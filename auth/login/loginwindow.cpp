#include "loginwindow.h"
#include "ui_loginwindow.h"
#include "auth/backbutton.h"
#include "auth/invitation/changepassworddialog.h"
#include "common/authsession.h"
#include "super_admin/window/mainwindow.h"
#include "viewer/viewerwindow.h"

#include <QDir>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QObject>
#include <QPushButton>
#include <QUrl>

LoginWindow::LoginWindow(QWidget *parent)
    : LoginWindow(QString(), 22, QString(), parent)
{
}

LoginWindow::LoginWindow(const QString& sshHost, unsigned int sshPort, const QString& sshUsername,
                         QWidget *parent)
    : QMainWindow(parent),
    sshHost_(sshHost),
    sshPort_(sshPort),
    sshUsername_(sshUsername)
{
    setupUi();

    if (!loadConfiguration())
    {
        loginButton->setEnabled(false);
        statusLabel->setText(ConnectionStates::text(ConnectionState::ConfigError));
        return;
    }

    api_ = new ApiClient(config_.apiBaseUrl, config_.trusted(), this);
    if (sshHost_.isEmpty())
        sshHost_ = QUrl(config_.apiBaseUrl).host();
    statusLabel->setText(QObject::tr("Central server configured."));
}

bool LoginWindow::loadConfiguration()
{
    QString error;
    const SecureConfig::LoadState state = SecureConfig::loadCentral(config_, error);

    if (state == SecureConfig::LoadState::Loaded)
        return true;

    if (state == SecureConfig::LoadState::Unprotected)
    {
        // Anybody who can write to the disk could have made this file, so only
        // the user can say whether it is right.
        const auto answer = QMessageBox::warning(
            this, QObject::tr("Unprotected configuration"),
            QObject::tr("The file central_config.dat is not encrypted, so anyone could have changed it.\n\nCentral: "
                        "%1\nCertificate fingerprint:\n%2\n\nCompare them with the administrator of Central. Trust "
                        "this data and encrypt the file?")
                .arg(config_.apiBaseUrl, config_.certificate),
            QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
        if (answer != QMessageBox::Yes)
            return false;
        if (SecureConfig::saveCentral(config_, error))
            return true;
    }

    QMessageBox::critical(this, QObject::tr("Configuration Error"),
                          QObject::tr("Could not use central_config.dat:\n\n%1\n\nPath:\n%2")
                              .arg(error, QDir::toNativeSeparators(SecureConfig::centralConfigPath())));
    return false;
}

void LoginWindow::setupUi()
{
    Ui::LoginWindow ui;
    ui.setupUi(this);
    addBackButton(this, ui.loginLayout);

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
    if (!api_ || !loginButton->isEnabled())
        return;

    if (usernameEdit->text().trimmed().isEmpty())
    {
        QMessageBox::warning(this, QObject::tr("Login", "title"), QObject::tr("Enter administrator username."));
        usernameEdit->setFocus();
        return;
    }

    if (passwordEdit->text().isEmpty())
    {
        QMessageBox::warning(this, QObject::tr("Login", "title"), QObject::tr("Enter administrator password."));
        passwordEdit->setFocus();
        return;
    }

    setLoginEnabled(false);
    statusLabel->setText(ConnectionStates::text(ConnectionState::Connecting));

    // The certificate is checked before the password leaves this computer.
    api_->request("POST", QStringLiteral("/api/v1/auth/login"),
                  [this](const ApiClient::Response& response) { handleLogin(response); },
                  QJsonObject{{"username", usernameEdit->text().trimmed()},
                              {"password", passwordEdit->text()},
                              {"device", AuthSession::device()}},
                  ApiClient::Auth::None);
}

void LoginWindow::showFailure(const QString& title, const QString& text)
{
    AuthSession::instance().finish();
    setLoginEnabled(true);
    passwordEdit->clear();
    statusLabel->setText(title);
    QMessageBox::critical(this, title, text);
}

void LoginWindow::handleLogin(const ApiClient::Response& response)
{
    if (!response.ok)
    {
        const bool answered = response.statusCode == 401 || response.statusCode == 403 || response.statusCode == 429;
        showFailure(answered ? QObject::tr("Login Failed")
                             : QStringLiteral("Central: ") + ConnectionStates::code(response.state),
                    response.error);
        return;
    }

    const QJsonObject administrator = response.object.value("administrator").toObject();
    const QString username = administrator.value("username").toString();
    const QString role = administrator.value("role").toString().trimmed().toLower();

    if (response.object.value("token").toString().isEmpty() || role.isEmpty())
    {
        showFailure(QObject::tr("Authentication Error"),
                    QObject::tr("Central API did not return a token or the administrator role.\n\nAccess denied. Check that "
                                "the server is up to date."));
        return;
    }

    AuthSession::instance().start(config_, response.object);

    if (!administrator.value("must_change_password").toBool())
    {
        passwordEdit->clear();
        openMainWindow(role, username);
        return;
    }

    // Until the password is changed Central refuses everything else.
    QDialog *dialog = ChangePasswordDialog::start(api_, passwordEdit->text(), this);
    passwordEdit->clear();
    connect(dialog, &QDialog::accepted, this, [this, role, username]() { openMainWindow(role, username); });
    connect(dialog, &QDialog::rejected, this, [this]()
            {
                AuthSession::instance().finish();
                setLoginEnabled(true);
                statusLabel->setText(QObject::tr("The server requires you to change your password."));
            });
}

void LoginWindow::openMainWindow(const QString& role, const QString& username)
{
    statusLabel->setText(QObject::tr("Authentication successful."));
    AuthSession::instance().updateTrustedCertificates();

    QWidget *mainWindow = nullptr;
    if (role == QLatin1String("viewer"))
        mainWindow = new ViewerWindow(config_, username);
    else
        mainWindow = new MainWindow(config_, username, sshHost_, sshPort_, sshUsername_);

    mainWindow->setAttribute(Qt::WA_DeleteOnClose);
    AuthSession::instance().bind(mainWindow);

    connect(mainWindow, &QObject::destroyed, this, [this]()
            {
                show();
                raise();
                activateWindow();
                setLoginEnabled(true);
                statusLabel->setText(AuthSession::instance().endReason());

                // The certificate may have been replaced as planned meanwhile.
                QString error;
                CentralConfig config;
                if (SecureConfig::loadCentral(config, error) == SecureConfig::LoadState::Loaded
                    && config.trusted() != config_.trusted())
                {
                    config_ = config;
                    api_->deleteLater();
                    api_ = new ApiClient(config_.apiBaseUrl, config_.trusted(), this);
                }
            });

    hide();
    mainWindow->show();
    mainWindow->raise();
    mainWindow->activateWindow();
}

void LoginWindow::setLoginEnabled(bool enabled)
{
    loginButton->setEnabled(enabled);
    usernameEdit->setEnabled(enabled);
    passwordEdit->setEnabled(enabled);
    loginButton->setText(enabled ? QObject::tr("Sign In") : QObject::tr("Connecting..."));
}
