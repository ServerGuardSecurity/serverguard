#include "invitationwindow.h"
#include "ui_invitationwindow.h"
#include "changepassworddialog.h"
#include "viewer/viewerwindow.h"
#include "common/certificatepinning.h"
#include <QFileInfo>
#include <QDebug>
#include <QDir>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMessageBox>
#include <QPointer>
#include <QLineEdit>
#include <QLabel>
#include <QPushButton>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QSaveFile>
#include <QSslError>
#include <QUrl>
#include <QUrlQuery>
namespace {
constexpr int CONFIG_VERSION = 1;
QString centralConfigurationPath() {
    const QString appDataPath = qEnvironmentVariable("APPDATA").trimmed();
    if (appDataPath.isEmpty()) return {};
    return QDir(appDataPath).filePath(QStringLiteral("ServerGuard/Central/central_config.dat"));
}
}
InvitationWindow::InvitationWindow(QWidget *parent)
    : QWidget(parent, Qt::Window)
    , ui(new Ui::InvitationWindow)
    , m_network(new QNetworkAccessManager(this))
{
    ui->setupUi(this);
    setAttribute(Qt::WA_StyledBackground, true);
    connect(ui->m_continueButton, &QPushButton::clicked, this, &InvitationWindow::onContinueClicked);
    connect(ui->m_passwordEdit, &QLineEdit::returnPressed, this, &InvitationWindow::onContinueClicked);
}
InvitationWindow::~InvitationWindow() { delete ui; }
bool InvitationWindow::saveCentralConfiguration() {
    const QString configPath = centralConfigurationPath();
    if (configPath.isEmpty()) { qWarning() << "[Invitation] APPDATA directory is unavailable."; return false; }
    if (m_apiUrl.isEmpty() || m_certificatePin.isEmpty() || !ServerGuardNet::isValidFingerprint(m_certificatePin)) { qWarning() << "[Invitation] Invalid API configuration."; return false; }
    const QFileInfo configInfo(configPath);
    const QString configDirectory = configInfo.absolutePath();
    if (!QDir().mkpath(configDirectory)) { qWarning() << "[Invitation] Failed to create configuration directory:" << configDirectory; return false; }
    QJsonObject config;
    config.insert(QStringLiteral("config_version"), CONFIG_VERSION);
    config.insert(QStringLiteral("api_base_url"), m_apiUrl);
    config.insert(QStringLiteral("certificate_sha256"), ServerGuardNet::normalizeFingerprint(m_certificatePin));
    const QByteArray data = QJsonDocument(config).toJson(QJsonDocument::Indented);
    QSaveFile file(configPath);
    if (!file.open(QIODevice::WriteOnly)) { qWarning() << "[Invitation] Cannot open configuration file:" << file.errorString(); return false; }
    const qint64 written = file.write(data);
    if (written != data.size()) { qWarning() << "[Invitation] Configuration write failed:" << file.errorString(); file.cancelWriting(); return false; }
    if (!file.commit()) { qWarning() << "[Invitation] Configuration commit failed:" << file.errorString(); return false; }
    qDebug() << "[Invitation] Central configuration saved:" << configPath;
    return true;
}
void InvitationWindow::onContinueClicked() {
    const QString linkText = ui->m_linkEdit->text().trimmed();
    const QString password = ui->m_passwordEdit->text();
    const QUrl link(linkText);
    if (!link.isValid() || link.scheme() != "serverguard" || link.host() != "invite") { setBusy(false, "Invalid invitation link."); return; }
    const QUrlQuery query(link);
    const QString apiUrl = query.queryItemValue("api", QUrl::FullyDecoded).trimmed();
    const QString token = query.queryItemValue("token", QUrl::FullyDecoded).trimmed();
    const QString pin = query.queryItemValue("pin", QUrl::FullyDecoded).trimmed();
    if (apiUrl.isEmpty() || token.isEmpty() || pin.isEmpty()) { setBusy(false, "Invitation link is incomplete."); return; }
    if (password.isEmpty()) { setBusy(false, "Enter your temporary password."); return; }
    const QUrl api(apiUrl);
    if (!api.isValid() || api.scheme() != "https" || api.host().isEmpty() || api.port(-1) == 0 || !api.userInfo().isEmpty()) { setBusy(false, "Invalid or insecure API address."); return; }
    if (!ServerGuardNet::isValidFingerprint(pin)) { setBusy(false, "Invalid server certificate fingerprint."); return; }
    m_apiUrl = apiUrl;
    while (m_apiUrl.endsWith('/')) m_apiUrl.chop(1);
    m_invitationToken = token;
    m_certificatePin = ServerGuardNet::normalizeFingerprint(pin);
    setBusy(true, "Checking invitation...");
    verifyInvitation(token, password);
}
void InvitationWindow::verifyInvitation(const QString &token, const QString &password) {
    QJsonObject body;
    body["token"] = token;
    postJson("/api/v1/auth/invitation/verify", body, [this, password](int status, const QJsonObject &json) {
        if (status == 0) { setBusy(false, "Connection failed or certificate PIN verification failed."); return; }
        if (status != 200) { setBusy(false, json.value("message").toString("Invitation is invalid or has expired.")); return; }
        const QJsonObject admin = json.value("administrator").toObject();
        const QString username = admin.value("username").toString().trimmed();
        const QString role = admin.value("role").toString().trimmed().toLower();
        if (username.isEmpty()) { setBusy(false, "Server did not return the username."); return; }
        if (role != "viewer") { setBusy(false, "This invitation is not intended for a Viewer account."); return; }
        login(username, password);
    });
}
void InvitationWindow::login(const QString &username, const QString &password) {
    QJsonObject body;
    body["username"] = username;
    body["password"] = password;
    setBusy(true, "Signing in...");
    postJson("/api/v1/auth/login", body, [this, username, password](int status, const QJsonObject &json) {
        if (status == 0) { setBusy(false, "Connection failed or certificate PIN verification failed."); return; }
        if (status != 200 || !json.value("success").toBool()) { setBusy(false, json.value("message").toString("Login failed.")); return; }
        const QString accessToken = json.value("token").toString();
        if (accessToken.isEmpty()) { setBusy(false, "Server did not return an authorization token."); return; }
        const QJsonObject admin = json.value("administrator").toObject();
        const bool mustChangePassword = admin.value("must_change_password").toBool(false);
        if (mustChangePassword) { qDebug() << "[Invitation] Temporary password change is required."; showPasswordChangeDialog(accessToken, username, password); return; }
        if (!saveCentralConfiguration()) {
            QMessageBox::critical(this, QStringLiteral("Configuration Error"), QStringLiteral("Authentication succeeded, but the Central configuration could not be saved.\n\nThe Viewer will still be opened, but automatic connection on the next launch may not work."));
        }
        openViewer(accessToken, username);
    });
}
void InvitationWindow::showPasswordChangeDialog(const QString &accessToken, const QString &username, const QString &temporaryPassword) {
    auto *dialog = new ChangePasswordDialog(this);
    QLineEdit *newPasswordEdit = dialog->newPasswordEdit();
    QLineEdit *confirmPasswordEdit = dialog->confirmPasswordEdit();
    QLabel *statusLabel = dialog->statusLabel();
    QPushButton *changeButton = dialog->changeButton();
    connect(confirmPasswordEdit, &QLineEdit::returnPressed, changeButton, &QPushButton::click);
    connect(changeButton, &QPushButton::clicked, dialog, [this, dialog, newPasswordEdit, confirmPasswordEdit, statusLabel, changeButton, accessToken, username, temporaryPassword]() {
        const QString newPassword = newPasswordEdit->text();
        const QString confirmation = confirmPasswordEdit->text();
        if (newPassword.size() < 12) { statusLabel->setStyleSheet("color: #B94335; font-size: 11px; background: transparent;"); statusLabel->setText("The new password must contain at least 12 characters."); return; }
        if (newPassword != confirmation) { statusLabel->setStyleSheet("color: #B94335; font-size: 11px; background: transparent;"); statusLabel->setText("The passwords do not match."); return; }
        if (newPassword == temporaryPassword) { statusLabel->setStyleSheet("color: #B94335; font-size: 11px; background: transparent;"); statusLabel->setText("The new password must differ from the temporary password."); return; }
        QJsonObject body;
        body["current_password"] = temporaryPassword;
        body["new_password"] = newPassword;
        body["confirm_new_password"] = confirmation;
        newPasswordEdit->setEnabled(false);
        confirmPasswordEdit->setEnabled(false);
        changeButton->setEnabled(false);
        statusLabel->setStyleSheet("color: #77736C; font-size: 11px; background: transparent;");
        statusLabel->setText("Updating password...");
        QPointer<QDialog> guardedDialog(dialog);
        QPointer<QLabel> guardedStatus(statusLabel);
        QPointer<QLineEdit> guardedNewPassword(newPasswordEdit);
        QPointer<QLineEdit> guardedConfirmation(confirmPasswordEdit);
        QPointer<QPushButton> guardedButton(changeButton);
        postJson("/api/v1/auth/change-password", body, [this, guardedDialog, guardedStatus, guardedNewPassword, guardedConfirmation, guardedButton, accessToken, username](int status, const QJsonObject &json) {
            const bool success = status == 200 && json.value("success").toBool();
            if (!success) {
                if (guardedStatus) { guardedStatus->setStyleSheet("color: #B94335; font-size: 11px; background: transparent;"); guardedStatus->setText(json.value("message").toString(status == 0 ? "Connection failed or certificate PIN verification failed." : "Password change failed.")); }
                if (guardedNewPassword) guardedNewPassword->setEnabled(true);
                if (guardedConfirmation) guardedConfirmation->setEnabled(true);
                if (guardedButton) guardedButton->setEnabled(true);
                return;
            }
            qDebug() << "[Invitation] Password changed successfully.";
            const bool configSaved = saveCentralConfiguration();
            if (!configSaved) {
                QMessageBox::critical(this, QStringLiteral("Configuration Error"), QStringLiteral("Your password was changed successfully, but the Central configuration could not be saved.\n\nThe Viewer will be opened for this session. Automatic connection on the next launch may not work."));
            }
            if (guardedDialog) guardedDialog->accept();
            openViewer(accessToken, username);
        }, accessToken);
    });
    dialog->show();
    newPasswordEdit->setFocus();
}
void InvitationWindow::openViewer(const QString &accessToken, const QString &username) {
    auto *viewer = new ViewerWindow(m_apiUrl, accessToken, username);
    viewer->setAttribute(Qt::WA_DeleteOnClose);
    viewer->show();
    close();
}
void InvitationWindow::postJson(const QString &path, const QJsonObject &body, ResponseHandler handler, const QString &accessToken) {
    QUrl url(m_apiUrl);
    QString basePath = url.path();
    while (basePath.endsWith('/')) basePath.chop(1);
    url.setPath(basePath + path);
    url.setQuery(QString());
    QNetworkRequest request(url);
    request.setHeader(QNetworkRequest::ContentTypeHeader, "application/json");
    request.setRawHeader("Accept", "application/json");
    if (!accessToken.isEmpty()) request.setRawHeader("Authorization", QByteArray("Bearer ") + accessToken.toUtf8());
    request.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
    request.setTransferTimeout(15000);
    QNetworkReply *reply = m_network->post(request, QJsonDocument(body).toJson(QJsonDocument::Compact));
    const QString expectedPin = m_certificatePin;
    ServerGuardNet::configureCertificatePinning(reply, expectedPin, this);
    connect(reply, &QNetworkReply::encrypted, this, [reply]() {
        qDebug() << "[Invitation] TLS encrypted";
        qDebug() << "[Invitation] Handshake PIN property:" << reply->property("serverguardPinVerified").toBool();
    });
    connect(reply, &QNetworkReply::sslErrors, this, [](const QList<QSslError> &errors) {
        for (const QSslError &error : errors) qWarning() << "[Invitation] SSL:" << error.errorString();
    });
    connect(reply, &QNetworkReply::finished, this, [reply, handler, expectedPin]() {
        const int httpStatus = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        const QNetworkReply::NetworkError networkError = reply->error();
        const QString errorString = reply->errorString();
        const bool pinVerified = ServerGuardNet::isReplyCertificatePinned(reply, expectedPin);
        const QByteArray responseData = reply->readAll();
        const QJsonDocument document = QJsonDocument::fromJson(responseData);
        const QJsonObject json = document.isObject() ? document.object() : QJsonObject();
        qDebug() << "[Invitation] HTTP:" << httpStatus;
        if (networkError != QNetworkReply::NoError) qWarning() << "[Invitation] Network error:" << networkError << errorString;
        else qDebug() << "[Invitation] Network request completed successfully";
        qDebug() << "[Invitation] Response certificate PIN:" << (pinVerified ? "VERIFIED" : "NOT VERIFIED");
        reply->deleteLater();
        if (!pinVerified) { qWarning() << "[Invitation] Request rejected: certificate PIN check failed."; handler(0, QJsonObject()); return; }
        if (httpStatus == 0) { qWarning() << "[Invitation] Request failed without HTTP response."; handler(0, QJsonObject()); return; }
        handler(httpStatus, json);
    });
}
void InvitationWindow::setBusy(bool busy, const QString &message) {
    ui->m_continueButton->setEnabled(!busy);
    ui->m_linkEdit->setEnabled(!busy);
    ui->m_passwordEdit->setEnabled(!busy);
    ui->m_statusLabel->setStyleSheet(busy ? "color: #77736C; font-size: 11px; background: transparent;" : "color: #B94335; font-size: 11px; background: transparent;");
    ui->m_statusLabel->setText(message);
}