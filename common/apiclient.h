#ifndef APICLIENT_H
#define APICLIENT_H

#include "connectionstate.h"

#include <QByteArray>
#include <QJsonObject>
#include <QObject>
#include <QString>

#include <functional>

class QNetworkAccessManager;
class QNetworkReply;

// JSON requests to Central, the same way for all windows: pinned certificate,
// token of the current session (renewed when needed), protection against a
// request being carried out twice, and the password question before critical
// actions. Callbacks are not called after the client is deleted.
class ApiClient final : public QObject
{
public:
    struct Response
    {
        bool ok = false;
        int statusCode = 0;
        QJsonObject object;
        QString code;   // machine-readable reason given by Central
        QString error;  // text for the user
        ConnectionState state = ConnectionState::Unknown;
    };
    using Callback = std::function<void(const Response&)>;

    enum class Auth { Session, None };

    ApiClient(QString baseUrl, QString trustedFingerprints, QObject *parent = nullptr);

    // For requests that Central needs longer than usual to answer.
    void setTransferTimeout(int milliseconds) { timeout_ = milliseconds; }

    void request(const QByteArray& method, const QString& path, const Callback& callback,
                 const QJsonObject& payload = QJsonObject(), Auth auth = Auth::Session);

private:
    struct Request
    {
        QByteArray method;
        QString path;
        QJsonObject payload;
        Callback callback;
        Auth auth = Auth::Session;
        QByteArray key;         // the same for all attempts of one action
        bool renewed = false;
        bool confirmed = false;
    };

    void send(const Request& request);
    void handle(const Request& request, QNetworkReply *reply);
    void refuse(const Request& request, ConnectionState state);
    void askPassword(const Request& request, Response refused, const QString& hint = QString());

    QNetworkAccessManager *network_ = nullptr;
    QString baseUrl_;
    QString trusted_;
    int timeout_ = 15000;
};

#endif // APICLIENT_H
