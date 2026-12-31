#ifndef WORKSPACE_H
#define WORKSPACE_H

#include <QDateTime>
#include <QJsonObject>
#include <QSet>
#include <QString>
#include <QVector>

// What the signed-in administrator may do, as Central says it
// (GET /api/v1/auth/workspace). The program shows sections and buttons from
// it; Central checks every request again, so nothing here protects anything.
struct Workspace
{
    struct Role
    {
        QString code;
        QString name;
        QDateTime startsAt;
        QDateTime expiresAt;  // invalid: no end
    };

    bool known = false;   // false: Central before 1.10.0, everything is shown as before
    QString code;         // super_admin, viewer or a custom role
    QString title;
    QString home;         // section opened after signing in
    QSet<QString> sections;
    QSet<QString> permissions;
    QVector<Role> roles;
    bool readOnly = false;
    bool superAdmin = false;
    QString noRoleReason; // role_expired, access_revoked, ... when there is no valid role

    static Workspace fromJson(const QJsonObject& object);

    bool has(const QString& section) const { return !known || sections.contains(section); }
    bool can(const QString& permission) const { return !known || superAdmin || permissions.contains(permission); }

    // The earliest end of a role, for the timer of temporary access.
    QDateTime accessEndsAt() const;

    // The workspace and role names in the language of the program.
    static QString roleName(const QString& code);
    // Super Administrator and Viewer: the only roles built into Central since 1.19.0.
    static bool isBuiltInRole(const QString& code);
    static QString workspaceTitle(const QString& code);
};

// The text for a refusal code of Central (permission_denied, scope_denied,
// role_expired, access_revoked, policy_denied, ...). Empty for unknown codes.
QString refusalText(const QString& code);

// "2 h 15 min" until the moment; "expired" when it is over.
QString timeLeftText(const QDateTime& until);

#endif // WORKSPACE_H
