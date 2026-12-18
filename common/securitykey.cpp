#include "securitykey.h"

#include <QPointer>
#include <QWidget>

void SecurityKey::run(ApiClient *api, Action action, const QString& beginPath, const QString& finishPath,
                      const QJsonObject& payload, QWidget *window, const ApiClient::Callback& done)
{
    QPointer<ApiClient> client(api);
    QPointer<QWidget> owner(window);
    api->request("POST", beginPath, [=](const ApiClient::Response& question)
                 {
                     if (!owner)
                         return;
                     if (!question.ok)
                     {
                         done(question);
                         return;
                     }
                     ask(question.object, action, owner, [=](const Answer& answer)
                         {
                             if (!client)
                                 return;
                             if (answer.body.isEmpty())
                             {
                                 ApiClient::Response failed;
                                 failed.state = ConnectionState::Online;
                                 failed.error = answer.error;
                                 done(failed);
                                 return;
                             }
                             client->request("POST", finishPath, [=](const ApiClient::Response& response)
                                             {
                                                 if (owner)
                                                     done(response);
                                             }, answer.body);
                         });
                 }, payload);
}

void SecurityKey::confirm(ApiClient *api, const QString& beginPath, const QString& finishPath, QWidget *window,
                          const ApiClient::Callback& done)
{
    QPointer<ApiClient> client(api);
    QPointer<QWidget> owner(window);
    api->request("POST", finishPath, [=](const ApiClient::Response& response)
                 {
                     if (!owner)
                         return;
                     if (client && response.code == QLatin1String("security_key_required"))
                         run(client, Action::Sign, beginPath, finishPath, {}, owner, done);
                     else
                         done(response);
                 });
}
