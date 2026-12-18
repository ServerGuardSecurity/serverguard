#include "apiclient.h"

#include "certificatepinning.h"

#include <QJsonDocument>
#include <QNetworkAccessManager>
#include <QNetworkRequest>
#include <QUrl>

#include <utility>

ApiClient::ApiClient(QString baseUrl, QString token, const QString& certificateFingerprint, QObject *parent)
    : QObject(parent),
    network_(new QNetworkAccessManager(this)),
    baseUrl_(std::move(baseUrl)),
    token_(std::move(token)),
    fingerprint_(ServerGuardNet::normalizeFingerprint(certificateFingerprint))
{
    while (baseUrl_.endsWith('/'))
        baseUrl_.chop(1);
}

void ApiClient::request(const QByteArray& method, const QString& path, const Callback& callback,
                        const QJsonObject& payload)
{
    QNetworkRequest request{QUrl(baseUrl_ + path)};
    request.setRawHeader("Authorization", "Bearer " + token_.toUtf8());
    request.setRawHeader("Accept", "application/json");
    request.setTransferTimeout(15000);

    QByteArray body;
    if (method != "GET")
    {
        request.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));
        body = QJsonDocument(payload).toJson(QJsonDocument::Compact);
    }

    QNetworkReply *reply = network_->sendCustomRequest(request, method, body);
    const QString expected = fingerprint_;

    connect(reply, &QNetworkReply::sslErrors, this, [reply, expected](const QList<QSslError>&)
            {
                if (ServerGuardNet::isReplyCertificatePinned(reply, expected))
                    reply->ignoreSslErrors();
                else
                    reply->abort();
            });
    // A certificate Windows trusts does not cause sslErrors: check it as well.
    connect(reply, &QNetworkReply::encrypted, this, [reply, expected]()
            {
                if (!ServerGuardNet::isReplyCertificatePinned(reply, expected))
                    reply->abort();
            });
    connect(reply, &QNetworkReply::finished, this, [reply, expected, callback]()
            {
                reply->deleteLater();
                Response response;
                response.statusCode = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
                if (response.statusCode == 0)
                    response.error = QStringLiteral("Central недоступен: ") + reply->errorString();
                else if (!ServerGuardNet::isReplyCertificatePinned(reply, expected))
                    response.error = QStringLiteral("Сертификат Central не совпадает с доверенным.");
                else
                {
                    response.object = QJsonDocument::fromJson(reply->readAll()).object();
                    response.ok = response.statusCode / 100 == 2 && response.object.value("success").toBool();
                    if (!response.ok)
                        response.error = response.object.value("message")
                                             .toString(QStringLiteral("HTTP %1").arg(response.statusCode));
                }
                callback(response);
            });
}
