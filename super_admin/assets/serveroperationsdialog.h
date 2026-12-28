#ifndef SERVEROPERATIONSDIALOG_H
#define SERVEROPERATIONSDIALOG_H

#include "common/apiclient.h"

#include <QDialog>
#include <QJsonArray>
#include <QJsonObject>

class QComboBox;
class QFormLayout;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class SshSessionManager;

// Administrative operations on one server (stage 9) and its databases (stage 10):
// only what Central allows this administrator there, with the parameters
// Central checks. Central makes the command; the program shows it before the
// run and the output after it. Changes ask for the password again; dangerous
// ones wait for a second administrator.
class ServerOperationsDialog : public QDialog
{
public:
    ServerOperationsDialog(ApiClient* api, SshSessionManager* sessions, const QString& serverId,
                           const QString& serverName, const QString& defaultUser, QWidget* parent = nullptr);

    // The body of POST /servers/{id}/operations for the operation and the typed values.
    static QJsonObject requestBody(const QJsonObject& operation, const QHash<QString, QString>& values,
                                   const QString& login);

private:
    void load();
    void showOperation();
    void run();

    ApiClient* api_;
    SshSessionManager* sessions_;
    QString serverId_;
    QComboBox* operations_ = nullptr;
    QFormLayout* parameters_ = nullptr;
    QHash<QString, QWidget*> fields_;
    QLineEdit* login_ = nullptr;
    QPlainTextEdit* query_ = nullptr;
    QPlainTextEdit* output_ = nullptr;
    QPushButton* runButton_ = nullptr;
    QLabel* status_ = nullptr;
    QJsonArray catalog_;
};

#endif // SERVEROPERATIONSDIALOG_H
