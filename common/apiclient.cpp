#include "apiclient.h"

#include "authsession.h"
#include "certificatepinning.h"
#include "i18n/centraltexts.h"

#include <QApplication>
#include <QInputDialog>
#include <QJsonDocument>
#include <QLineEdit>
#include <QNetworkAccessManager>
#include <QNetworkRequest>
#include <QObject>
#include <QPointer>
#include <QTimer>
#include <QUrl>
#include <QUuid>

#include <utility>

namespace
{

// A refusal of these endpoints is about the password that was sent, not about
// the session.
bool isAboutPassword(const QString& path)
{
    return path == QLatin1String("/api/v1/auth/login")
           || path == QLatin1String("/api/v1/auth/change-password");
}

} // namespace

ApiClient::ApiClient(QString baseUrl, QString trustedFingerprints, QObject *parent)
    : QObject(parent),
    network_(new QNetworkAccessManager(this)),
    baseUrl_(std::move(baseUrl)),
    trusted_(std::move(trustedFingerprints))
{
    while (baseUrl_.endsWith('/'))
        baseUrl_.chop(1);
}

void ApiClient::request(const QByteArray& method, const QString& path, const Callback& callback,
                        const QJsonObject& payload, Auth auth)
{
    Request request;
    request.method = method;
    request.path = path;
    request.payload = payload;
    request.callback = callback;
    request.auth = auth;
    request.key = QUuid::createUuid().toByteArray(QUuid::WithoutBraces);
    send(request);
}

void ApiClient::refuse(const Request& request, ConnectionState state)
{
    // Never call back before request() has returned.
    QTimer::singleShot(0, this, [callback = request.callback, state]()
                       {
                           Response response;
                           response.state = state;
                           response.error = ConnectionStates::text(state);
                           callback(response);
                       });
}

void ApiClient::send(const Request& request)
{
    const QUrl url(baseUrl_ + request.path);
    if (!url.isValid() || url.scheme() != QLatin1String("https")
        || ServerGuardNet::trustedFingerprints(trusted_).isEmpty())
    {
        refuse(request, ConnectionState::ConfigError);
        return;
    }

    QNetworkRequest networkRequest(url);
    networkRequest.setRawHeader("Accept", "application/json");
    networkRequest.setTransferTimeout(timeout_);
    networkRequest.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);

    if (request.auth == Auth::Session)
    {
        const QByteArray authorization = AuthSession::instance().authorization(baseUrl_);
        if (authorization.isEmpty())
        {
            refuse(request, ConnectionState::AuthFailed);
            return;
        }
        networkRequest.setRawHeader("Authorization", authorization);
    }

    QByteArray body;
    if (request.method != "GET")
    {
        networkRequest.setRawHeader("Idempotency-Key", request.key);
        networkRequest.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));
        if (request.method != "DELETE" || !request.payload.isEmpty())
            body = QJsonDocument(request.payload).toJson(QJsonDocument::Compact);
    }

    QNetworkReply *reply = network_->sendCustomRequest(networkRequest, request.method, body);
    ServerGuardNet::configureCertificatePinning(reply, trusted_);
    connect(reply, &QNetworkReply::finished, this, [this, request, reply]() { handle(request, reply); });
}

void ApiClient::handle(const Request& request, QNetworkReply *reply)
{
    reply->deleteLater();

    Response response;
    response.statusCode = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
    response.state = ServerGuardNet::failureOf(reply, trusted_);

    if (response.state != ConnectionState::Unknown)
    {
        const QString reason = reply->property("serverguardReason").toString();
        response.statusCode = 0;
        response.error = ConnectionStates::text(response.state);
        if (response.state != ConnectionState::Timeout)
            response.error += QStringLiteral("\n") + (reason.isEmpty() ? reply->errorString() : reason);
        request.callback(response);
        return;
    }

    const QByteArray data = reply->readAll();
    const bool success = response.statusCode / 100 == 2;
    response.object = QJsonDocument::fromJson(data).object();
    response.code = response.object.value("code").toString();
    response.ok = success && (response.object.value("success").toBool() || data.trimmed().isEmpty());

    if (response.ok)
    {
        // Only a protected endpoint proves that the whole chain works.
        response.state = request.auth == Auth::Session ? ConnectionState::Online : ConnectionState::Connecting;
        request.callback(response);
        return;
    }

    response.state = ConnectionState::ApiError;
    response.error = centralText(response.object.value("message").toString());
    if (response.error.isEmpty())
        response.error = response.statusCode == 429
                             ? QObject::tr("Too many requests. Try again later.")
                             : QObject::tr("Central returned an error (HTTP %1).").arg(response.statusCode);

    if (request.auth == Auth::Session && response.statusCode == 401 && !isAboutPassword(request.path))
    {
        response.state = ConnectionState::AuthFailed;
        if (request.renewed)
        {
            AuthSession::instance().expire(response.error);
            request.callback(response);
            return;
        }
        // The access token is short-lived, for example the computer was asleep.
        AuthSession::instance().renew(this, [this, request](const Response& renewal)
                                      {
                                          if (!renewal.ok)
                                          {
                                              request.callback(renewal);
                                              return;
                                          }
                                          Request again = request;
                                          again.renewed = true;
                                          send(again);
                                      });
        return;
    }

    if (response.code == QLatin1String("confirmation_required") && !request.confirmed)
    {
        askPassword(request, response);
        return;
    }

    request.callback(response);
}

void ApiClient::askPassword(const Request& request, Response refused, const QString& hint)
{
    static bool asking = false;
    if (asking)
    {
        request.callback(refused);
        return;
    }

    QPointer<ApiClient> self(this);
    bool accepted = false;
    asking = true;
    QString password = QInputDialog::getText(
        QApplication::activeWindow(), QObject::tr("Confirm the action"),
        hint + QObject::tr("Enter the password of your ServerGuard account:"),
        QLineEdit::Password, QString(), &accepted);
    asking = false;
    if (!self)
        return;

    if (!accepted || password.isEmpty())
    {
        refused.error = QObject::tr("Action cancelled: no password was entered.");
        request.callback(refused);
        return;
    }

    this->request("POST", QStringLiteral("/api/v1/auth/confirm"),
                  [this, request, refused](const Response& response)
                  {
                      if (response.ok)
                      {
                          Request again = request;
                          again.confirmed = true;
                          send(again);
                      }
                      else if (response.code == QLatin1String("wrong_password"))
                          askPassword(request, refused, QObject::tr("Wrong password. "));
                      else
                          request.callback(response);
                  },
                  QJsonObject{{"password", password}});
    password.fill(QChar());
}
