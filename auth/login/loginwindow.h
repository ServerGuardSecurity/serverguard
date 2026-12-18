#ifndef LOGINWINDOW_H
#define LOGINWINDOW_H

#include <QMainWindow>
#include <QString>

class QLabel;
class QLineEdit;
class QPushButton;
class QNetworkAccessManager;
class QNetworkReply;

class LoginWindow : public QMainWindow
{
    Q_OBJECT

public:
    explicit LoginWindow(QWidget *parent = nullptr);

    explicit LoginWindow(
        const QString& serverHost,
        unsigned int serverPort,
        const QString& serverUsername,
        const QString& serverPassword,
        QWidget *parent = nullptr
        );

    ~LoginWindow() override = default;

signals:
    void authenticationSucceeded(
        const QString& username,
        const QString& token
        );

private slots:
    void login();
    void handleLoginResponse(QNetworkReply *reply);

private:
    void setupUi();
    void applyStyle();
    bool loadConfiguration();
    void sendLoginRequest();
    void setLoginEnabled(bool enabled);

    QNetworkAccessManager *networkManager = nullptr;
    QLineEdit *usernameEdit = nullptr;
    QLineEdit *passwordEdit = nullptr;
    QPushButton *loginButton = nullptr;
    QLabel *statusLabel = nullptr;

    QString apiBaseUrl;
    QString pendingUsername;
    QString pendingPassword;

    QString serverHost;
    unsigned int serverPort = 22;
    QString serverUsername;
    QString serverPassword;
};

#endif // LOGINWINDOW_H