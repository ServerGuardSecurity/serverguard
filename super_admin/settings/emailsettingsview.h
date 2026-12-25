#ifndef EMAILSETTINGSVIEW_H
#define EMAILSETTINGSVIEW_H

#include <QByteArray>
#include <QJsonObject>
#include <QWidget>

#include <functional>

#include "common/apiclient.h"

class QComboBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QSpinBox;

// Settings → Email: the mail server of a company and messages to its
// administrators. Only for Super Administrators; Central checks every request.
class EmailSettingsView final : public QWidget
{
public:
    // "settings" is the answer of GET /api/v1/admin/mail/settings.
    EmailSettingsView(ApiClient *api, const QJsonObject& settings, QWidget *parent = nullptr);

    // Central no longer permits this account to use mail.
    std::function<void()> onRefused;

private:
    void show(const QJsonObject& answer);
    void load();
    void loadRecipients();
    void save();
    void send(const QByteArray& method, const QString& path, QJsonObject payload, QLabel *status,
              const QString& progress, const std::function<void(const ApiClient::Response&)>& done);
    void updateButtons();
    QJsonObject form() const;
    QString organization() const;
    static QString failure(const ApiClient::Response& response);

    ApiClient *api_ = nullptr;

    QWidget *companyRow_ = nullptr;
    QComboBox *company_ = nullptr;
    QWidget *serverBox_ = nullptr;
    QLineEdit *sender_ = nullptr;
    QLineEdit *host_ = nullptr;
    QSpinBox *port_ = nullptr;
    QComboBox *security_ = nullptr;
    QLineEdit *login_ = nullptr;
    QLineEdit *password_ = nullptr;
    QPushButton *save_ = nullptr;
    QPushButton *check_ = nullptr;
    QPushButton *test_ = nullptr;
    QLabel *serverStatus_ = nullptr;

    QWidget *messageBox_ = nullptr;
    QComboBox *recipient_ = nullptr;
    QLineEdit *subject_ = nullptr;
    QPlainTextEdit *body_ = nullptr;
    QPushButton *send_ = nullptr;
    QLabel *messageStatus_ = nullptr;

    QJsonObject saved_;   // the form as Central has it; empty while nothing is saved
    bool busy_ = false;
};

#endif // EMAILSETTINGSVIEW_H
