#ifndef APICLIENT_H
#define APICLIENT_H

#include <QJsonObject>
#include <QObject>
#include <QString>

#include <functional>

class QNetworkAccessManager;

// JSON requests to Central with certificate pinning, for code that is shared
// by all windows. Callbacks are not called after the client is deleted.
class ApiClient final : public QObject
{
public:
    struct Response
    {
        bool ok = false;
        int statusCode = 0;
        QJsonObject object;
        QString error;
    };
    using Callback = std::function<void(const Response&)>;

    ApiClient(QString baseUrl, QString token, const QString& certificateFingerprint,
              QObject *parent = nullptr);

    void request(const QByteArray& method, const QString& path, const Callback& callback,
                 const QJsonObject& payload = QJsonObject());

private:
    QNetworkAccessManager *network_ = nullptr;
    QString baseUrl_;
    QString token_;
    QString fingerprint_;
};

#endif // APICLIENT_H
