#ifndef EMAILSETTINGSVIEW_H
#define EMAILSETTINGSVIEW_H

#include <QByteArray>
#include <QJsonArray>
#include <QJsonObject>
#include <QWidget>

#include <functional>

#include "common/apiclient.h"

class QComboBox;
class QFormLayout;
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
    void showTargets();
    void showHelp();
    void applyService();
    QStringList recipientNames() const;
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
    QComboBox *service_ = nullptr;
    QPushButton *helpButton_ = nullptr;
    QLabel *help_ = nullptr;
    QLabel *warning_ = nullptr;  // a setting that the chosen service will not accept
    QString previousSender_;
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
    QFormLayout *messageForm_ = nullptr;
    QComboBox *mode_ = nullptr;       // one administrator, a role or everyone
    QComboBox *recipient_ = nullptr;  // the administrator or the role
    QLabel *chosen_ = nullptr;        // who will receive the message
    QJsonArray people_;
    QJsonArray roles_;
    QLineEdit *subject_ = nullptr;
    QPlainTextEdit *body_ = nullptr;
    QPushButton *send_ = nullptr;
    QLabel *messageStatus_ = nullptr;

    QJsonObject saved_;   // the form as Central has it; empty while nothing is saved
    bool busy_ = false;
};

#endif // EMAILSETTINGSVIEW_H
