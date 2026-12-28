
#pragma once

#include "sshlogin.h"

#include <QMainWindow>
#include <QString>
#include <QByteArray>

class QLineEdit;
class QPushButton;

class AdministratorWindow : public QMainWindow
{
    Q_OBJECT

public:
    explicit AdministratorWindow(
        const QString& host,
        unsigned int port,
        const QString& username,
        const SshLogin& sshLogin,
        QWidget *parent = nullptr
        );

signals:
    // The administrator is registered, the login window replaces this one.
    void loginOpened(QWidget *loginWindow);

private slots:
    void registerAdministrator();

private:
    void setupUi();
    void applyStyle();

    bool validateInput();

    bool executeRemoteCommand(
        const QString& command,
        const QByteArray& stdinData,
        QString& stdoutData,
        QString& stderrData,
        int& exitCode,
        QString& errorMessage
        );

    bool preparePythonEnvironment(QString& errorMessage);

    bool performRegistration(
        QString& resultMessage,
        QString& errorMessage
        );

    bool downloadCentralConfig(QString& errorMessage);

    QLineEdit *firstNameEdit;
    QLineEdit *lastNameEdit;
    QLineEdit *emailEdit;
    QLineEdit *loginEdit;
    QLineEdit *passwordEdit;
    QLineEdit *confirmPasswordEdit;

    QPushButton *registerButton;

    QString serverHost;
    unsigned int serverPort;
    QString serverUsername;
    SshLogin serverLogin;

    // The account exists on the server; only the configuration is missing.
    bool administratorRegistered = false;
};
