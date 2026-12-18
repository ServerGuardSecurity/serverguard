#ifndef INVITATIONWINDOW_H
#define INVITATIONWINDOW_H

#include "common/secureconfig.h"

#include <QString>
#include <QWidget>

namespace Ui { class InvitationWindow; }
class ApiClient;

class InvitationWindow : public QWidget
{
    Q_OBJECT

public:
    explicit InvitationWindow(QWidget *parent = nullptr);
    ~InvitationWindow() override;

private:
    void onContinueClicked();
    bool mayReplaceConfiguration();
    void verifyInvitation(const QString &token);
    void login(const QString &username);
    void openMainWindow(const QString &role, const QString &username);
    void setBusy(bool busy, const QString &message = QString());

    Ui::InvitationWindow *ui;
    ApiClient *m_api = nullptr;
    CentralConfig m_config;
};

#endif // INVITATIONWINDOW_H
