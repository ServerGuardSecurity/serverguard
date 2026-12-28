#include "accesscontext.h"

#include "common/apiclient.h"
#include "common/uistrings.h"

#include <QObject>
#include <QUrlQuery>

QString AccessContext::Answer::text() const
{
    if (allowed)
        return QString();
    if (code == "condition_not_met"_s)
        return QObject::tr("Your access to this object has a condition that does not hold now (time, network).");
    if (code == "not_found"_s)
        return QObject::tr("This object is outside your access.");
    const QString known = refusalText(code);
    return known.isEmpty() ? QObject::tr("Not permitted.") : known;
}

void AccessContext::check(ApiClient* api, const QString& permission, const QString& scope, const QString& targetId,
                          const std::function<void(const Answer&)>& done)
{
    if (workspace_.superAdmin)
    {
        done(Answer{true, "allowed"_s});
        return;
    }
    if (workspace_.known && !workspace_.permissions.contains(permission))
    {
        done(Answer{false, "permission_denied"_s});  // no role has it: no need to ask
        return;
    }
    const QString key = permission + u'|' + scope + u'|' + targetId;
    const auto found = cache_.constFind(key);
    if (found != cache_.constEnd() && found->at.secsTo(QDateTime::currentDateTimeUtc()) < KeepSeconds)
    {
        done(found->answer);
        return;
    }
    QUrlQuery query;
    query.addQueryItem("permission"_s, permission);
    query.addQueryItem("scope_type"_s, scope);
    if (!targetId.isEmpty())
        query.addQueryItem("target_id"_s, targetId);
    api->request("GET", "/api/v1/access/check?"_s + query.toString(QUrl::FullyEncoded),
                 [this, key, done](const ApiClient::Response& response)
                 {
                     Answer answer;
                     if (response.ok)
                     {
                         const QJsonObject decision = response.object.value("decision"_s).toObject();
                         answer.allowed = decision.value("allowed"_s).toBool();
                         answer.code = decision.value("code"_s).toString();
                         cache_.insert(key, Kept{answer, QDateTime::currentDateTimeUtc()});
                     }
                     else
                     {
                         answer.code = response.statusCode == 404 ? "not_found"_s : response.code;
                     }
                     done(answer);
                 });
}
