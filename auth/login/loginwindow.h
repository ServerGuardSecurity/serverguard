#ifndef LOGINWINDOW_H
#define LOGINWINDOW_H

#include "common/apiclient.h"
#include "common/secureconfig.h"

#include <QMainWindow>
#include <QString>

class QLabel;
class QLineEdit;
class QPushButton;

class LoginWindow : public QMainWindow
{
    Q_OBJECT

public:
    explicit LoginWindow(QWidget *parent = nullptr);

    // After the registration of the first administrator: the SSH address and
    // user of Central are known. The SSH password is never passed on.
    LoginWindow(const QString& sshHost, unsigned int sshPort, const QString& sshUsername,
                QWidget *parent = nullptr);

private:
    void setupUi();
    bool loadConfiguration();
    void login();
    void handleLogin(const ApiClient::Response& response);
    void openMainWindow(const QString& role, const QString& username);
    void showFailure(const QString& title, const QString& text);
    void setLoginEnabled(bool enabled);

    ApiClient *api_ = nullptr;
    CentralConfig config_;

    QLineEdit *usernameEdit = nullptr;
    QLineEdit *passwordEdit = nullptr;
    QPushButton *loginButton = nullptr;
    QLabel *statusLabel = nullptr;

    QString sshHost_;
    unsigned int sshPort_ = 22;
    QString sshUsername_;
};

#endif // LOGINWINDOW_H
