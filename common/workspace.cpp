#include "workspace.h"

#include "uistrings.h"

#include <QCoreApplication>
#include <QJsonArray>
#include <QObject>

#include <algorithm>

namespace
{

QDateTime moment(const QJsonValue& value)
{
    return value.isString() ? QDateTime::fromString(value.toString(), Qt::ISODate) : QDateTime();
}

}

Workspace Workspace::fromJson(const QJsonObject& object)
{
    Workspace workspace;
    workspace.known = true;
    const QJsonObject space = object.value("workspace"_s).toObject();
    workspace.code = space.value("code"_s).toString();
    workspace.title = space.value("title"_s).toString();
    workspace.home = space.value("home"_s).toString();
    for (const QJsonValue& value : object.value("sections"_s).toArray())
        workspace.sections.insert(value.toString());
    for (const QJsonValue& value : object.value("permissions"_s).toArray())
        workspace.permissions.insert(value.toString());
    for (const QJsonValue& value : object.value("roles"_s).toArray())
    {
        const QJsonObject role = value.toObject();
        workspace.roles.append({role.value("code"_s).toString(), role.value("name"_s).toString(),
                                moment(role.value("starts_at"_s)), moment(role.value("expires_at"_s))});
    }
    workspace.readOnly = object.value("read_only"_s).toBool();
    workspace.superAdmin = object.value("user"_s).toObject().value("is_super_admin"_s).toBool();
    workspace.noRoleReason = object.value("no_role_reason"_s).toString();
    return workspace;
}

QDateTime Workspace::accessEndsAt() const
{
    QDateTime earliest;
    for (const Role& role : roles)
        if (role.expiresAt.isValid() && (!earliest.isValid() || role.expiresAt < earliest))
            earliest = role.expiresAt;
    return earliest;
}

QString Workspace::roleName(const QString& code)
{
    if (code == "super_admin"_s)
        return QObject::tr("Super Administrator");
    if (code == "viewer"_s)
        return QObject::tr("Viewer");
    // Roles retired in 1.19.0: they appear only in the history (assignments, audit).
    if (code == "infrastructure_admin"_s)
        return QObject::tr("Infrastructure Administrator (retired)");
    if (code == "security_admin"_s)
        return QObject::tr("Security Administrator (retired)");
    if (code == "ot_admin"_s)
        return QObject::tr("OT Administrator (retired)");
    if (code == "operator"_s)
        return QObject::tr("Operator (retired)");
    if (code == "auditor"_s)
        return QObject::tr("Auditor (retired)");
    if (code == "maintenance_support"_s)
        return QObject::tr("Maintenance / Support (retired)");
    return code;  // a custom role: Central sends its name where it matters
}

bool Workspace::isBuiltInRole(const QString& code)
{
    return code == "super_admin"_s || code == "viewer"_s;
}

QString Workspace::workspaceTitle(const QString& code)
{
    if (code == "super_admin"_s)
        return QObject::tr("Administration");
    if (code == "viewer"_s)
        return QObject::tr("Observation");
    return QObject::tr("Workspace");
}

QString refusalText(const QString& code)
{
    if (code == "permission_denied"_s || code == "not_permitted"_s)
        return QObject::tr("Insufficient permissions.");
    if (code == "scope_denied"_s)
        return QObject::tr("This object is outside your access area.");
    if (code == "role_expired"_s)
        return QObject::tr("Your role has expired.");
    if (code == "role_not_started"_s)
        return QObject::tr("Your role is not valid yet.");
    if (code == "access_revoked"_s)
        return QObject::tr("Your access was revoked.");
    if (code == "policy_denied"_s)
        return QObject::tr("The operation is forbidden by the security policy.");
    if (code == "account_inactive"_s)
        return QObject::tr("Your account is blocked or no longer active.");
    if (code == "database_outdated"_s)
        return QObject::tr("Central has not been updated to version 1.10.0 yet.");
    return {};
}

QString timeLeftText(const QDateTime& until)
{
    const qint64 seconds = QDateTime::currentDateTimeUtc().secsTo(until.toUTC());
    if (seconds <= 0)
        return QObject::tr("expired");
    const qint64 days = seconds / 86400;
    const qint64 hours = (seconds % 86400) / 3600;
    const qint64 minutes = std::max<qint64>(1, (seconds % 3600) / 60);
    if (days > 0)
        return QObject::tr("%1 d %2 h").arg(days).arg(hours);
    if (hours > 0)
        return QObject::tr("%1 h %2 min").arg(hours).arg(minutes);
    return QObject::tr("%1 min").arg(minutes);
}
