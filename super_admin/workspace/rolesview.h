#ifndef ROLESVIEW_H
#define ROLESVIEW_H

#include "common/apiclient.h"

#include <QHash>
#include <QJsonObject>
#include <QSet>
#include <QWidget>

class QComboBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QTreeWidget;

// Administrators and their roles: who has which role, since and until when,
// why, and everything that was given and taken back. A Super Administrator
// assigns, revokes and blocks here; Security Administrators and Auditors see.
class RolesView : public QWidget
{
public:
    RolesView(ApiClient* api, bool canManage, QWidget* parent = nullptr);

    void reload();

private:
    void loadCatalog();
    void showPerson(const QString& publicId);
    void assign();
    void revoke();
    void block(bool blocking);
    void send(const QString& path, const QJsonObject& body, const QString& done);
    QSet<QString> permissionsOf(const QStringList& roleCodes) const;

    ApiClient* api_;
    bool canManage_;
    QLineEdit* search_ = nullptr;
    QComboBox* roleFilter_ = nullptr;
    QComboBox* statusFilter_ = nullptr;
    QTreeWidget* people_ = nullptr;
    QLabel* profile_ = nullptr;
    QTreeWidget* assignments_ = nullptr;
    QPushButton* assignButton_ = nullptr;
    QPushButton* revokeButton_ = nullptr;
    QPushButton* blockButton_ = nullptr;
    QPushButton* unblockButton_ = nullptr;
    QLabel* status_ = nullptr;

    QHash<QString, QJsonObject> roles_;        // catalog by code
    QHash<QString, QString> permissionNames_;  // code -> name
    QHash<QString, QJsonObject> people_by_id_;
    QString current_;
};

#endif // ROLESVIEW_H
