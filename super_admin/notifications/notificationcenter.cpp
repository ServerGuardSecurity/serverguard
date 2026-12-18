#include "notificationcenter.h"

#include <QApplication>
#include <QCryptographicHash>
#include <QDebug>
#include <QIcon>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QStyle>
#include <QSslCertificate>
#include <QSslConfiguration>
#include <QSslError>
#include <QSystemTrayIcon>
#include <QTimer>
#include <QUrl>
#include <QUrlQuery>
#include <QWidget>

#include <utility>

namespace
{

constexpr int kPollIntervalMs = 2000;
constexpr int kRequestTimeoutMs = 10000;

QString normalizedFingerprint(QString fingerprint)
{
    fingerprint.remove(':');
    fingerprint.remove(' ');
    fingerprint.remove('\n');
    fingerprint.remove('\r');
    return fingerprint.toUpper();
}

QString certificateFingerprint(const QSslCertificate& certificate)
{
    return QString::fromLatin1(
               certificate.digest(QCryptographicHash::Sha256).toHex())
        .toUpper();
}

bool replyCertificateMatches(
    QNetworkReply* reply,
    const QString& expectedFingerprint)
{
    if (!reply || expectedFingerprint.isEmpty())
        return false;

    const QSslConfiguration ssl = reply->sslConfiguration();
    const QList<QSslCertificate> chain = ssl.peerCertificateChain();

    QSslCertificate leaf;
    if (!chain.isEmpty())
        leaf = chain.first();
    else
        leaf = ssl.peerCertificate();

    if (leaf.isNull())
        return false;

    return certificateFingerprint(leaf) == expectedFingerprint;
}

void configureCertificatePinning(
    QNetworkReply* reply,
    const QString& expectedFingerprint,
    QObject* context,
    const QString& logPrefix)
{
    if (!reply || expectedFingerprint.isEmpty())
        return;

    // Проверяем сертификат даже тогда, когда Windows доверяет ему
    // и sslErrors вообще не возникает.
    QObject::connect(
        reply,
        &QNetworkReply::encrypted,
        context,
        [reply, expectedFingerprint, logPrefix]()
        {
            if (!replyCertificateMatches(reply, expectedFingerprint))
            {
                qCritical().noquote()
                << logPrefix
                << "TLS certificate fingerprint mismatch. Request aborted.";
                reply->abort();
            }
        });

    QObject::connect(
        reply,
        &QNetworkReply::sslErrors,
        context,
        [reply, expectedFingerprint, logPrefix](
            const QList<QSslError>& errors)
        {
            if (replyCertificateMatches(reply, expectedFingerprint))
            {
                qWarning().noquote()
                << logPrefix
                << "TLS validation errors accepted because the SHA-256 "
                   "certificate pin matches.";
                reply->ignoreSslErrors(errors);
            }
            else
            {
                qCritical().noquote()
                << logPrefix
                << "TLS validation failed and certificate pin does not match.";
                reply->abort();
            }
        });
}


QString userFriendlyNotificationMessage(const QJsonObject& item)
{
    const QString eventType = item.value(QStringLiteral("event_type")).toString();
    if (eventType == QStringLiteral("login_success"))
        return QStringLiteral("Пользователь успешно вошёл в систему.");
    if (eventType == QStringLiteral("login_failed"))
        return QStringLiteral("Зарегистрирована неудачная попытка входа.");

    QString message = item.value(QStringLiteral("message")).toString().trimmed();
    if (message.isEmpty())
        return QStringLiteral("Получено новое системное событие.");

    QJsonParseError error;
    const QJsonDocument embedded = QJsonDocument::fromJson(message.toUtf8(), &error);
    if (error.error == QJsonParseError::NoError && embedded.isObject())
    {
        const QJsonObject object = embedded.object();
        for (const QString& key : {QStringLiteral("message"),
                                   QStringLiteral("description"),
                                   QStringLiteral("detail"),
                                   QStringLiteral("reason")})
        {
            const QString value = object.value(key).toString().trimmed();
            if (!value.isEmpty())
                return value;
        }
        return QStringLiteral("Получено системное событие.");
    }
    return message;
}

} // namespace

NotificationCenter::NotificationCenter(
    QString apiBaseUrl,
    QString token,
    QString trustedCertificateFingerprint,
    QWidget* trayParent,
    QObject* parent)
    : QObject(parent),
    apiBaseUrl_(std::move(apiBaseUrl)),
    token_(std::move(token)),
    trustedCertificateFingerprint_(
        normalizedFingerprint(std::move(trustedCertificateFingerprint)))
{
    while (apiBaseUrl_.endsWith('/'))
        apiBaseUrl_.chop(1);

    network_ = new QNetworkAccessManager(this);

    timer_ = new QTimer(this);
    timer_->setInterval(kPollIntervalMs);

    connect(timer_, &QTimer::timeout, this, &NotificationCenter::poll);

    if (!QSystemTrayIcon::isSystemTrayAvailable())
    {
        qWarning() << "[NotificationCenter] System tray is unavailable.";
        return;
    }

    tray_ = new QSystemTrayIcon(this);

    QIcon icon;
    if (trayParent)
        icon = trayParent->windowIcon();

    if (icon.isNull())
        icon = QApplication::windowIcon();

    if (icon.isNull() && trayParent)
        icon = trayParent->style()->standardIcon(QStyle::SP_ComputerIcon);

    if (icon.isNull())
        icon = QApplication::style()->standardIcon(QStyle::SP_ComputerIcon);

    tray_->setIcon(icon);
    tray_->setToolTip("ServerGuard Central");

    connect(
        tray_,
        &QSystemTrayIcon::messageClicked,
        this,
        []()
        {
            qDebug() << "[NotificationCenter] Tray notification clicked.";
        });

    tray_->show();

    qDebug() << "[NotificationCenter] Initialized. Tray visible:"
             << tray_->isVisible()
             << "Messages supported:"
             << QSystemTrayIcon::supportsMessages();
}

NotificationCenter::~NotificationCenter()
{
    stop();
}

void NotificationCenter::start()
{
    qDebug() << "[NotificationCenter] Starting.";

    if (token_.isEmpty())
    {
        qWarning() << "[NotificationCenter] Cannot start: token is empty.";
        return;
    }

    poll();

    if (timer_ && !timer_->isActive())
        timer_->start();
}

void NotificationCenter::stop()
{
    if (timer_)
        timer_->stop();
}

void NotificationCenter::refreshNow()
{
    poll();
}

void NotificationCenter::poll()
{
    if (apiBaseUrl_.isEmpty() || token_.isEmpty())
    {
        qWarning() << "[NotificationCenter] API URL or token is empty.";
        return;
    }

    if (requestInProgress_)
        return;

    QUrl url(apiBaseUrl_ + "/api/v1/admin/notifications");

    QUrlQuery query;
    query.addQueryItem("unread_only", "true");
    query.addQueryItem("limit", "50");
    url.setQuery(query);

    QNetworkRequest request(url);
    request.setRawHeader("Authorization", "Bearer " + token_.toUtf8());
    request.setHeader(
        QNetworkRequest::ContentTypeHeader,
        QStringLiteral("application/json"));
    request.setTransferTimeout(kRequestTimeoutMs);

    requestInProgress_ = true;

    QNetworkReply* reply = network_->get(request);

    configureCertificatePinning(
        reply,
        trustedCertificateFingerprint_,
        this,
        QStringLiteral("[NotificationCenter]"));

    connect(
        reply,
        &QNetworkReply::finished,
        this,
        [this, reply]()
        {
            handleListReply(reply);
        });
}

void NotificationCenter::handleListReply(QNetworkReply* reply)
{
    requestInProgress_ = false;

    const QNetworkReply::NetworkError networkError = reply->error();
    const QString networkErrorText = reply->errorString();
    const int httpStatus =
        reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
    const QByteArray responseData = reply->readAll();

    reply->deleteLater();

    if (networkError != QNetworkReply::NoError)
    {
        qWarning() << "[NotificationCenter] Request failed. HTTP:"
                   << httpStatus << "Error:" << networkErrorText;
        return;
    }

    QJsonParseError parseError;
    const QJsonDocument document =
        QJsonDocument::fromJson(responseData, &parseError);

    if (parseError.error != QJsonParseError::NoError || !document.isObject())
    {
        qWarning() << "[NotificationCenter] Invalid JSON response:"
                   << parseError.errorString();
        return;
    }

    const QJsonObject root = document.object();

    if (!root.value(QStringLiteral("success")).toBool())
    {
        qWarning() << "[NotificationCenter] API rejected request:"
                   << root.value(QStringLiteral("message")).toString();
        return;
    }

    const QJsonArray notifications =
        root.value(QStringLiteral("notifications")).toArray();

    emit unreadCountChanged(notifications.size());

    QSet<QString> currentIds;

    struct Balloon
    {
        QString message;
        bool successfulLogin = false;
    };

    QList<Balloon> newNotifications;

    for (const QJsonValue& value : notifications)
    {
        if (!value.isObject())
            continue;

        const QJsonObject item = value.toObject();
        const QString publicId =
            item.value(QStringLiteral("public_id")).toString();

        if (publicId.isEmpty())
            continue;

        currentIds.insert(publicId);

        if (firstPollDone_ && !seenPublicIds_.contains(publicId))
        {
            const QString eventType =
                item.value(QStringLiteral("event_type")).toString();

            QString message = userFriendlyNotificationMessage(item);

            const bool successfulLogin = (eventType == "login_success");

            newNotifications.append({message, successfulLogin});
        }
    }

    seenPublicIds_ = currentIds;
    firstPollDone_ = true;

    for (const Balloon& notification : newNotifications)
        showBalloon(notification.message, notification.successfulLogin);
}

void NotificationCenter::showBalloon(
    const QString& message,
    bool successfulLogin)
{
    if (!tray_ || !QSystemTrayIcon::isSystemTrayAvailable())
        return;

    if (!QSystemTrayIcon::supportsMessages())
        return;

    if (!tray_->isVisible())
        tray_->show();

    const QString title = successfulLogin
                              ? QStringLiteral("ServerGuard — УСПЕШНЫЙ ВХОД")
                              : QStringLiteral("ServerGuard — НЕУДАЧНЫЙ ВХОД");

    const QString formattedMessage = successfulLogin
                                         ? QStringLiteral("Вход в систему выполнен успешно.\n%1").arg(message)
                                         : QStringLiteral("Обнаружена неудачная попытка входа.\n%1").arg(message);

    tray_->showMessage(
        title,
        formattedMessage,
        successfulLogin
            ? QSystemTrayIcon::Information
            : QSystemTrayIcon::Warning,
        10000);
}
