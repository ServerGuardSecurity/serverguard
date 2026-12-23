#include "invitationwindow.h"
#include "ui_invitationwindow.h"
#include "changepassworddialog.h"
#include "auth/backbutton.h"
#include "common/authsession.h"
#include "common/certificatepinning.h"
#include "super_admin/window/mainwindow.h"
#include "viewer/viewerwindow.h"

#include <QJsonDocument>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QObject>
#include <QPushButton>
#include <QUrl>
#include <QUrlQuery>

InvitationWindow::InvitationWindow(QWidget *parent)
    : QWidget(parent, Qt::Window)
    , ui(new Ui::InvitationWindow)
{
    ui->setupUi(this);
    addBackButton(this, ui->contentLayout);
    setAttribute(Qt::WA_StyledBackground, true);
    connect(ui->m_continueButton, &QPushButton::clicked, this, &InvitationWindow::onContinueClicked);
    connect(ui->m_passwordEdit, &QLineEdit::returnPressed, this, &InvitationWindow::onContinueClicked);
}

InvitationWindow::~InvitationWindow() { delete ui; }

void InvitationWindow::onContinueClicked()
{
    const QUrl link(ui->m_linkEdit->text().trimmed());
    if (!link.isValid() || link.scheme() != "serverguard" || link.host() != "invite")
        return setBusy(false, QObject::tr("Invalid invitation link."));

    const QUrlQuery query(link);
    const QString token = query.queryItemValue("token", QUrl::FullyDecoded).trimmed();
    if (token.isEmpty())
        return setBusy(false, QObject::tr("Invitation link is incomplete."));
    if (ui->m_passwordEdit->text().isEmpty())
        return setBusy(false, QObject::tr("Enter your temporary password."));

    // The same checks as for the configuration file.
    const QByteArray json = QJsonDocument(QJsonObject{
        {"config_version", 1},
        {"api_base_url", query.queryItemValue("api", QUrl::FullyDecoded).trimmed()},
        {"certificate_sha256", query.queryItemValue("pin", QUrl::FullyDecoded).trimmed()}}).toJson();
    QString error;
    if (!SecureConfig::parseCentral(json, m_config, error))
        return setBusy(false, error);
    if (!mayReplaceConfiguration())
        return setBusy(false, QObject::tr("Invitation declined: the Central settings were not changed."));

    if (m_api)
        m_api->deleteLater();
    m_api = new ApiClient(m_config.apiBaseUrl, m_config.trusted(), this);

    setBusy(true, QObject::tr("Checking invitation..."));
    verifyInvitation(token);
}

// A link from a message must not silently move the program to another Central.
bool InvitationWindow::mayReplaceConfiguration()
{
    CentralConfig existing;
    QString error;
    const SecureConfig::LoadState state = SecureConfig::loadCentral(existing, error);
    if (state == SecureConfig::LoadState::Missing)
        return true;

    if (state == SecureConfig::LoadState::Loaded && existing.apiBaseUrl == m_config.apiBaseUrl
        && ServerGuardNet::trustedFingerprints(existing.trusted()).contains(m_config.certificate))
    {
        m_config = existing;
        return true;
    }

    const QString current = existing.apiBaseUrl.isEmpty() ? QObject::tr("the file is damaged") : existing.apiBaseUrl;
    return QMessageBox::warning(
               this, QObject::tr("Replace Central"),
               QObject::tr("The program is already set up for another Central or another certificate.\n\nNow: %1\n%2\n\n"
                           "In the invitation: %3\n%4\n\nReplace it only if the invitation came from your "
                           "administrator. Replace?")
                   .arg(current, existing.certificate, m_config.apiBaseUrl, m_config.certificate),
               QMessageBox::Yes | QMessageBox::No, QMessageBox::No)
           == QMessageBox::Yes;
}

void InvitationWindow::verifyInvitation(const QString &token)
{
    m_api->request("POST", "/api/v1/auth/invitation/verify", [this](const ApiClient::Response &response)
                   {
                       if (!response.ok)
                           return setBusy(false, response.error);
                       const QJsonObject admin = response.object.value("administrator").toObject();
                       const QString username = admin.value("username").toString().trimmed();
                       if (username.isEmpty())
                           return setBusy(false, QObject::tr("Server did not return the username."));
                       login(username);
                   },
                   QJsonObject{{"token", token}}, ApiClient::Auth::None);
}

void InvitationWindow::login(const QString &username)
{
    setBusy(true, QObject::tr("Signing in..."));
    m_api->request("POST", "/api/v1/auth/login", [this, username](const ApiClient::Response &response)
                   {
                       if (!response.ok)
                           return setBusy(false, response.error);
                       if (response.object.value("token").toString().isEmpty())
                           return setBusy(false, QObject::tr("Server did not return an authorization token."));
                       const QJsonObject admin = response.object.value("administrator").toObject();
                       const QString role = admin.value("role").toString().trimmed().toLower();
                       if (role.isEmpty())
                           return setBusy(false, QObject::tr("Server did not return the administrator role."));

                       AuthSession::instance().start(m_config, response.object);
                       if (!admin.value("must_change_password").toBool())
                           return openMainWindow(role, username);

                       QDialog *dialog = ChangePasswordDialog::start(m_api, ui->m_passwordEdit->text(), this);
                       connect(dialog, &QDialog::accepted, this, [this, role, username]() { openMainWindow(role, username); });
                       connect(dialog, &QDialog::rejected, this, [this]()
                               {
                                   AuthSession::instance().finish();
                                   setBusy(false, QObject::tr("The temporary password must be changed."));
                               });
                   },
                   QJsonObject{{"username", username},
                               {"password", ui->m_passwordEdit->text()},
                               {"device", AuthSession::device()}},
                   ApiClient::Auth::None);
}

void InvitationWindow::openMainWindow(const QString &role, const QString &username)
{
    ui->m_passwordEdit->clear();

    QString error;
    if (SecureConfig::saveCentral(m_config, error))
        AuthSession::instance().updateTrustedCertificates();
    else
        QMessageBox::critical(this, QObject::tr("Configuration Error"),
                              QObject::tr(
                                        "You are signed in, but the Central configuration could not be saved:\n%1\n\nAutomatic "
                                        "connection on the next launch may not work.").arg(error));

    // The same windows as after signing in (LoginWindow).
    QWidget *mainWindow = nullptr;
    if (role == QLatin1String("viewer"))
        mainWindow = new ViewerWindow(m_config, username);
    else
        mainWindow = new MainWindow(m_config, username, QUrl(m_config.apiBaseUrl).host(), 22, QString());
    mainWindow->setAttribute(Qt::WA_DeleteOnClose);
    AuthSession::instance().bind(mainWindow);
    connect(&AuthSession::instance(), &AuthSession::ended, mainWindow, [](const QString &reason)
            {
                auto *box = new QMessageBox(QMessageBox::Warning, QStringLiteral("ServerGuard"), reason);
                box->setAttribute(Qt::WA_DeleteOnClose);
                box->setModal(false);
                box->show();
            });
    // This window goes only after the main one: then StartWindow returns.
    connect(mainWindow, &QObject::destroyed, this, &QObject::deleteLater);
    mainWindow->show();
    hide();
}

void InvitationWindow::setBusy(bool busy, const QString &message)
{
    ui->m_continueButton->setEnabled(!busy);
    ui->m_linkEdit->setEnabled(!busy);
    ui->m_passwordEdit->setEnabled(!busy);
    ui->m_statusLabel->setStyleSheet(QStringLiteral("color: %1; font-size: 11px; background: transparent;")
                                         .arg(busy ? QStringLiteral("#77736C") : QStringLiteral("#B94335")));
    ui->m_statusLabel->setText(message);
}
