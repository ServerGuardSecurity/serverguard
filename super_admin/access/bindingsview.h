#ifndef BINDINGSVIEW_H
#define BINDINGSVIEW_H

#include "common/access/permissionmanager.h"
#include "common/apiclient.h"

#include <QHash>
#include <QJsonArray>
#include <QJsonObject>
#include <QWidget>

#include <functional>

class QComboBox;
class QLabel;
class QPushButton;
class QTreeWidget;

// Access of one administrator since 1.13.0: what each role may reach, the
// exceptions (deny), temporary access and conditions, with their history.
// Changes need access.bindings.manage; Central checks every one of them and
// refuses what the person changing them does not have.
class BindingsView : public QWidget
{
public:
    struct Rights
    {
        bool manage = false;  // access.bindings.manage
        bool invite = false;  // users.invite: the wizard
    };

    BindingsView(ApiClient* api, Rights rights, QWidget* parent = nullptr);

    void reload();
    std::function<void()> openWizard;  // set by the window that has the wizard

    // The body of POST .../bindings for the choices of the dialog.
    struct Choice
    {
        QString scope;
        QString targetId;
        QString effect = QStringLiteral("allow");
        QString assignment;          // empty: every role
        QStringList permissions;     // empty: every permission of the role
        QStringList clientNetworks;  // condition client_networks
        QString windowFrom, windowTo;  // condition time_window (HH:MM), both or none
        QList<int> windowDays;
        QString timeZone;
        QString startsAt, expiresAt;  // ISO 8601 with offset, or empty
        QString reason;

        QJsonObject toJson() const;
    };

private:
    void showPerson();
    void add();
    void revoke();
    void whoHasAccess();

    ApiClient* api_;
    Rights rights_;
    PermissionManager registry_;
    QComboBox* people_ = nullptr;
    QTreeWidget* bindings_ = nullptr;
    QPushButton* addButton_ = nullptr;
    QPushButton* revokeButton_ = nullptr;
    QLabel* status_ = nullptr;
    QHash<QString, QJsonObject> peopleById_;
};

#endif // BINDINGSVIEW_H
