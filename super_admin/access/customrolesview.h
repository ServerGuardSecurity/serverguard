#ifndef CUSTOMROLESVIEW_H
#define CUSTOMROLESVIEW_H

#include "common/access/permissionmanager.h"
#include "common/apiclient.h"

#include <QHash>
#include <QJsonObject>
#include <QStringList>
#include <QWidget>

class QLabel;
class QPushButton;
class QTreeWidget;

// Roles of Central (1.13.0): the eight system roles, which nobody changes, and
// custom roles made of registered permissions. A Super Administrator creates,
// changes and archives custom roles here (roles.custom.manage); others see.
class CustomRolesView : public QWidget
{
public:
    CustomRolesView(ApiClient* api, bool canManage, QWidget* parent = nullptr);

    void reload();

    // The role a dialog of the editor describes, as Central takes it.
    struct Definition
    {
        QString code;
        QString name;
        QString description;
        QString domain = QStringLiteral("all");
        int maxDays = 0;  // 0: no limit
        QStringList permissions;

        QJsonObject toJson() const;
        // Problems the program sees before asking Central; empty when none.
        QStringList problems(const PermissionManager& registry) const;
    };

private:
    void showRole();
    void edit(bool creating);
    void archive();

    ApiClient* api_;
    bool canManage_;
    PermissionManager registry_;
    QTreeWidget* roles_ = nullptr;
    QTreeWidget* permissions_ = nullptr;
    QPushButton* createButton_ = nullptr;
    QPushButton* editButton_ = nullptr;
    QPushButton* archiveButton_ = nullptr;
    QLabel* status_ = nullptr;
    QHash<QString, QJsonObject> byCode_;
};

#endif // CUSTOMROLESVIEW_H
