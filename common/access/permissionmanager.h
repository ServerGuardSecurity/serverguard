#ifndef PERMISSIONMANAGER_H
#define PERMISSIONMANAGER_H

#include <QHash>
#include <QJsonObject>
#include <QList>
#include <QString>
#include <QStringList>

#include <functional>

class ApiClient;

// The Permission Registry of Central (GET /api/v1/access/permissions, 1.13.0):
// names, categories, risk and the "dangerous" mark of every permission, for
// the editors of roles and access. Only for showing: Central decides.
class PermissionManager
{
public:
    struct Permission
    {
        QString code;
        QString name;
        QString category;
        QString risk;      // low, medium, high, critical
        bool scoped = true;
        bool readOnly = false;
        bool dangerous = false;
        QStringList levels;
    };

    // Fills the registry from an answer of Central; false if it is not one.
    bool load(const QJsonObject& answer);
    void fetch(ApiClient* api, const std::function<void(bool ok, const QString& error)>& done);

    bool loaded() const { return !byCode_.isEmpty(); }
    bool contains(const QString& code) const { return byCode_.contains(code); }
    Permission get(const QString& code) const { return byCode_.value(code); }
    QList<Permission> all() const { return ordered_; }
    QStringList categories() const;
    QList<Permission> inCategory(const QString& category) const;
    QStringList dangerousOf(const QStringList& codes) const;

    // The name of a permission for people; the code if unknown.
    QString nameOf(const QString& code) const;
    static QString categoryName(const QString& category);
    static QString riskName(const QString& risk);

private:
    QHash<QString, Permission> byCode_;
    QList<Permission> ordered_;
};

#endif // PERMISSIONMANAGER_H
