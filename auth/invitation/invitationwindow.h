#ifndef INVITATIONWINDOW_H
#define INVITATIONWINDOW_H

#include <QWidget>
#include <QJsonObject>
#include <QString>

#include <functional>

namespace Ui { class InvitationWindow; }
class QNetworkAccessManager;

class InvitationWindow : public QWidget
{
    Q_OBJECT

public:
    explicit InvitationWindow(QWidget *parent = nullptr);
    ~InvitationWindow() override;

private slots:
    void onContinueClicked();

private:
    using ResponseHandler =
        std::function<void(int status, const QJsonObject &json)>;

    bool saveCentralConfiguration();

    void postJson(
        const QString &path,
        const QJsonObject &body,
        ResponseHandler handler,
        const QString &accessToken = QString()
        );

    void verifyInvitation(
        const QString &token,
        const QString &password
        );

    void login(
        const QString &username,
        const QString &password
        );

    void showPasswordChangeDialog(
        const QString &accessToken,
        const QString &username,
        const QString &temporaryPassword
        );

    void openViewer(
        const QString &accessToken,
        const QString &username
        );

    void setBusy(
        bool busy,
        const QString &message = QString()
        );

    Ui::InvitationWindow *ui;
    QNetworkAccessManager *m_network = nullptr;

    QString m_apiUrl;
    QString m_invitationToken;
    QString m_certificatePin;
};

#endif // INVITATIONWINDOW_H