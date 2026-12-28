
#ifndef REGISTRATIONWINDOW_H
#define REGISTRATIONWINDOW_H

#include <QStringList>
#include <QMainWindow>
#include <QString>
#include <libssh/libssh.h>

QT_BEGIN_NAMESPACE
namespace Ui {
class RegistrationWindow;
}
QT_END_NAMESPACE

class ConsoleWindow;
class QComboBox;
class QLabel;
class QLineEdit;

class RegistrationWindow : public QMainWindow
{
    Q_OBJECT

public:
    explicit RegistrationWindow(QWidget *parent = nullptr);
    ~RegistrationWindow() override;

protected:
    void closeEvent(QCloseEvent *event) override;

private slots:
    void connectToServer();

private:
    void addSignInChoice();

private:
    Ui::RegistrationWindow *ui;
    // Password or key file (sshlogin.h): chosen above the password field.
    QComboBox *signInMethod_ = nullptr;
    QLineEdit *keyFileEdit_ = nullptr;
    QWidget *keyFileRow_ = nullptr;
    QLabel *passwordLabel_ = nullptr;

    bool uploadPythonScript(
        ssh_session session,
        const QString& localPath,
        const QString& remotePath,
        QString& errorMessage
        );

    bool executePythonScript(
        ssh_session session,
        ConsoleWindow *console,
        const QString& remoteScriptPath,
        const QStringList& arguments,
        int& exitCode,
        QString& errorMessage
        );
};

#endif // REGISTRATIONWINDOW_H
