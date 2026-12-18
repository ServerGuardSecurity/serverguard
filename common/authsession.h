#ifndef AUTHSESSION_H
#define AUTHSESSION_H

#include "apiclient.h"
#include "secureconfig.h"

#include <QDateTime>
#include <QList>
#include <QObject>
#include <QPointer>
#include <QString>

class QTimer;
class QWidget;

// The session of the signed-in user. The tokens exist only here and only in
// memory: they are not copied to windows, files or logs. The access token lives
// for minutes and is renewed in the background.
class AuthSession final : public QObject
{
    Q_OBJECT

public:
    static AuthSession& instance();

    // Describes this computer in the list of sessions.
    static QJsonObject device();

    // loginAnswer is the successful answer of /api/v1/auth/login.
    void start(const CentralConfig& config, const QJsonObject& loginAnswer);
    bool isActive() const { return !accessToken_.isEmpty(); }

    // The Authorization header, or nothing for another server or without a session.
    QByteArray authorization(const QString& baseUrl) const;

    // Central was replaced by its announced certificate, or has announced one:
    // remember it. Works over a verified connection only.
    void updateTrustedCertificates();

    void renew(QObject *context, const ApiClient::Callback& done);

    // Signs out on Central as well.
    void finish();
    // Central does not accept the session any more.
    void expire(const QString& reason);
    QString endReason() const { return endReason_; }

    // Closes the window when the session ends, and ends the session when the
    // window is closed.
    void bind(QWidget *window);

signals:
    void ended(const QString& reason);

private:
    struct Waiting
    {
        QPointer<QObject> context;
        ApiClient::Callback done;
    };

    explicit AuthSession(QObject *parent);
    void accept(const QJsonObject& answer);
    void forget();
    void renewInTime();

    CentralConfig config_;
    ApiClient *api_ = nullptr;
    QTimer *timer_ = nullptr;
    QString accessToken_;
    QString refreshToken_;
    QDateTime renewAt_;
    QString endReason_;
    QList<Waiting> waiting_;
    bool renewing_ = false;
    int generation_ = 0;
};

#endif // AUTHSESSION_H
