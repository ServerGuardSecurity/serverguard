#include "permissionmanager.h"

#include "common/apiclient.h"
#include "common/uistrings.h"

#include <QJsonArray>
#include <QObject>

bool PermissionManager::load(const QJsonObject& answer)
{
    const QJsonArray items = answer.value("permissions"_s).toArray();
    if (items.isEmpty())
        return false;
    byCode_.clear();
    ordered_.clear();
    for (const auto& value : items)
    {
        const QJsonObject item = value.toObject();
        Permission permission;
        permission.code = item.value("code"_s).toString();
        if (permission.code.isEmpty())
            continue;
        permission.name = item.value("name"_s).toString(permission.code);
        permission.category = item.value("category"_s).toString();
        permission.risk = item.value("risk"_s).toString("low"_s);
        permission.scoped = item.value("scoped"_s).toBool(true);
        permission.readOnly = item.value("read_only"_s).toBool();
        permission.dangerous = item.value("dangerous"_s).toBool();
        for (const auto& level : item.value("levels"_s).toArray())
            permission.levels << level.toString();
        byCode_.insert(permission.code, permission);
        ordered_ << permission;
    }
    return !byCode_.isEmpty();
}

void PermissionManager::fetch(ApiClient* api, const std::function<void(bool, const QString&)>& done)
{
    api->request("GET", "/api/v1/access/permissions"_s, [this, done](const ApiClient::Response& response)
                 {
                     if (!response.ok)
                     {
                         done(false, response.statusCode == 404
                                         ? QObject::tr("Central is older than 1.13.0: update Central first.")
                                         : response.error);
                         return;
                     }
                     const bool ok = load(response.object);
                     done(ok, ok ? QString() : QObject::tr("Central sent no permissions."));
                 });
}

QStringList PermissionManager::categories() const
{
    QStringList result;
    for (const Permission& permission : ordered_)
        if (!result.contains(permission.category))
            result << permission.category;
    return result;
}

QList<PermissionManager::Permission> PermissionManager::inCategory(const QString& category) const
{
    QList<Permission> result;
    for (const Permission& permission : ordered_)
        if (permission.category == category)
            result << permission;
    return result;
}

QStringList PermissionManager::dangerousOf(const QStringList& codes) const
{
    QStringList result;
    for (const QString& code : codes)
        if (byCode_.value(code).dangerous)
            result << code;
    return result;
}

QString PermissionManager::nameOf(const QString& code) const
{
    const auto found = byCode_.constFind(code);
    return found == byCode_.constEnd() ? code : found->name;
}

QString PermissionManager::categoryName(const QString& category)
{
    static const QHash<QString, const char*> names = {
        {"infrastructure", QT_TRANSLATE_NOOP("PermissionManager", "Infrastructure")},
        {"map", QT_TRANSLATE_NOOP("PermissionManager", "Map")},
        {"agents", QT_TRANSLATE_NOOP("PermissionManager", "Agents")},
        {"security", QT_TRANSLATE_NOOP("PermissionManager", "Security")},
        {"reports", QT_TRANSLATE_NOOP("PermissionManager", "Reports")},
        {"audit", QT_TRANSLATE_NOOP("PermissionManager", "Audit")},
        {"users", QT_TRANSLATE_NOOP("PermissionManager", "Administrators")},
        {"system", QT_TRANSLATE_NOOP("PermissionManager", "Central")},
        {"notifications", QT_TRANSLATE_NOOP("PermissionManager", "Notifications")},
        {"maintenance", QT_TRANSLATE_NOOP("PermissionManager", "Maintenance")},
        {"access", QT_TRANSLATE_NOOP("PermissionManager", "Access")},
        {"roles", QT_TRANSLATE_NOOP("PermissionManager", "Roles")},
        {"ssh", QT_TRANSLATE_NOOP("PermissionManager", "SSH")},
        {"databases", QT_TRANSLATE_NOOP("PermissionManager", "Databases")},
    };
    const auto found = names.constFind(category);
    return found == names.constEnd() ? category : QObject::tr(found.value());
}

QString PermissionManager::riskName(const QString& risk)
{
    if (risk == "critical"_s)
        return QObject::tr("critical");
    if (risk == "high"_s)
        return QObject::tr("high");
    if (risk == "medium"_s)
        return QObject::tr("medium");
    return QObject::tr("low");
}
