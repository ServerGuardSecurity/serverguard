#ifndef SECURITYKEY_H
#define SECURITYKEY_H

#include "apiclient.h"

#include <QJsonObject>
#include <QString>

#include <functional>

class QWidget;

// Physical security keys (FIDO2). Windows talks to the device and asks for the
// PIN; this program never sees the PIN or the private key. Central makes the
// question and checks the answer, so nothing here decides about access.
namespace SecurityKey
{

struct Answer
{
    QJsonObject body;  // for Central; empty when there is no answer
    QString error;     // text for the user
};

enum class Action { Register, Sign };

// Asks the device. "question" is the answer of a ".../begin" request. Calls back
// in the thread of "window", and not at all once the window is gone.
void ask(const QJsonObject& question, Action action, QWidget *window,
         const std::function<void(const Answer&)>& done);

// The whole way: question of Central, device, answer to Central. The result is
// the answer to the last request, or the reason why it was not sent.
void run(ApiClient *api, Action action, const QString& beginPath, const QString& finishPath,
         const QJsonObject& payload, QWidget *window, const ApiClient::Callback& done);

// Confirms an action: Central takes the password if that is enough (ApiClient
// asks for it) and says so if it needs a key as well; then "run" follows. So this
// program works with both and does not decide which is needed.
void confirm(ApiClient *api, const QString& beginPath, const QString& finishPath, QWidget *window,
             const ApiClient::Callback& done);

} // namespace SecurityKey

#endif // SECURITYKEY_H
