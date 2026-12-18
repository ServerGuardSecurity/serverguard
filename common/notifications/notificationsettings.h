#ifndef NOTIFICATIONSETTINGS_H
#define NOTIFICATIONSETTINGS_H

#include <QDialog>
#include <QJsonObject>

#include <functional>

class ApiClient;
class QTabWidget;

// Personal notification settings and, for Super Administrators, the rules
// that apply to everybody.
class NotificationSettings final : public QDialog
{
public:
    // Loads the settings from Central and shows the dialog.
    static void open(ApiClient* api, QWidget* parent);

    NotificationSettings(ApiClient* api, const QJsonObject& settings, QWidget* parent);

private:
    void addPersonalPage(QTabWidget* tabs, const QJsonObject& settings);
    void addPolicyPage(QTabWidget* tabs, const QJsonObject& policy);
    void save();

    ApiClient* api_ = nullptr;
    std::function<QJsonObject()> preferences_;
    std::function<QJsonObject()> policy_;  // empty for other administrators
    QJsonObject shownPolicy_;
};

#endif // NOTIFICATIONSETTINGS_H
