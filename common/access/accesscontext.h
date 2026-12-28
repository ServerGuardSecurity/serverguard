#ifndef ACCESSCONTEXT_H
#define ACCESSCONTEXT_H

#include "common/access/permissionmanager.h"
#include "common/workspace.h"

#include <QDateTime>
#include <QHash>
#include <QString>

#include <functional>

class ApiClient;

// What the signed-in administrator may do, for showing and hiding parts of the
// windows: the workspace of Central (roles, permissions, sections), the
// Permission Registry, and answers of GET /api/v1/access/check for single
// objects. Nothing here protects anything: Central checks every request.
class AccessContext
{
public:
    struct Answer
    {
        bool allowed = false;
        QString code;  // allowed, permission_denied, scope_denied, condition_not_met, not_found, ...
        QString text() const;  // the reason in words of the program; empty when allowed
    };

    void setWorkspace(const Workspace& workspace) { workspace_ = workspace; cache_.clear(); }
    const Workspace& workspace() const { return workspace_; }
    PermissionManager& registry() { return registry_; }

    bool has(const QString& section) const { return workspace_.has(section); }
    bool can(const QString& permission) const { return workspace_.can(permission); }

    // The answer of Central for one object, kept for a short time.
    void check(ApiClient* api, const QString& permission, const QString& scope, const QString& targetId,
               const std::function<void(const Answer&)>& done);
    void forget() { cache_.clear(); }

    static constexpr int KeepSeconds = 30;

private:
    struct Kept
    {
        Answer answer;
        QDateTime at;
    };

    Workspace workspace_;
    PermissionManager registry_;
    QHash<QString, Kept> cache_;
};

#endif // ACCESSCONTEXT_H
