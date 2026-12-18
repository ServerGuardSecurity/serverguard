#include "overviewcontroller.h"

#include "common/uistrings.h"

#include <QCryptographicHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonValue>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QSslCertificate>
#include <QSslConfiguration>
#include <QSslError>
#include <QTime>
#include <QTimer>
#include <QUrl>

namespace
{

QString certificateFingerprint(const QSslCertificate& cert)
{
    if (cert.isNull())
        return {};
    return QString::fromLatin1(cert.digest(QCryptographicHash::Sha256).toHex()).toUpper();
}

qint64 jsonBytes(const QJsonObject& object, const QString& key)
{
    return static_cast<qint64>(object.value(key).toDouble(0));
}

} // namespace

// ==================================================================== construction

OverviewController::OverviewController(const QString& apiBaseUrl,
                                       const QString& token,
                                       const QString& trustedCertificateFingerprint,
                                       const QString& username,
                                       QObject *parent)
    : QObject(parent),
    apiBaseUrl_(apiBaseUrl),
    token_(token),
    trustedCertificateFingerprint_(trustedCertificateFingerprint),
    username_(username),
    networkManager_(new QNetworkAccessManager(this)),
    networkTimer_(new QTimer(this)),
    slowTimer_(new QTimer(this))
{
    networkTimer_->setInterval(500);
    connect(networkTimer_, &QTimer::timeout, this, &OverviewController::loadNetworkStatistics);

    slowTimer_->setInterval(15000);
    connect(slowTimer_, &QTimer::timeout, this, &OverviewController::refreshNow);
}

void OverviewController::start()
{
    stopped_ = false;
    QTimer::singleShot(0, this, &OverviewController::refreshNow);
    networkTimer_->start();
    slowTimer_->start();
}

void OverviewController::stop()
{
    stopped_ = true;
    networkTimer_->stop();
    slowTimer_->stop();
    token_.clear();
}

void OverviewController::refreshNow()
{
    loadStatistics();
    loadManagedServers();
}

// ==================================================================== requests

QNetworkReply *OverviewController::pinnedGet(const QString& path, int timeoutMs)
{
    QNetworkRequest request{QUrl(apiBaseUrl_ + path)};
    request.setRawHeader("Authorization", QByteArray("Bearer ") + token_.toUtf8());
    request.setRawHeader("Accept", "application/json");
    request.setTransferTimeout(timeoutMs);

    QNetworkReply *reply = networkManager_->get(request);
    const QString expected = trustedCertificateFingerprint_;

    // Accept a self-signed certificate only if its SHA-256 matches central_config.dat.
    connect(reply, &QNetworkReply::sslErrors, this,
            [reply, expected](const QList<QSslError>&)
            {
                if (!expected.isEmpty()
                    && certificateFingerprint(reply->sslConfiguration().peerCertificate()) == expected)
                    reply->ignoreSslErrors();
                else
                    reply->abort();
            });
    return reply;
}

bool OverviewController::certificateMatches(QNetworkReply *reply) const
{
    return !trustedCertificateFingerprint_.isEmpty()
    && certificateFingerprint(reply->sslConfiguration().peerCertificate())
        == trustedCertificateFingerprint_;
}

void OverviewController::loadStatistics()
{
    if (stopped_)
        return;

    if (token_.isEmpty())
    {
        emit errorRaised("Authentication token is empty."_s);
        return;
    }

    if (!statisticsLoaded_)
        emit statusChanged("Loading server statistics..."_s);

    QNetworkReply *reply = pinnedGet("/api/v1/server/statistics", 15000);
    connect(reply, &QNetworkReply::finished, this,
            [this, reply]() { handleStatisticsResponse(reply); });
}

void OverviewController::loadNetworkStatistics()
{
    if (stopped_ || token_.isEmpty() || apiBaseUrl_.isEmpty() || networkRequestInFlight_)
        return;

    networkRequestInFlight_ = true;
    QNetworkReply *reply = pinnedGet("/api/v1/server/network", 4000);
    connect(reply, &QNetworkReply::finished, this,
            [this, reply]() { handleNetworkResponse(reply); });
}

void OverviewController::loadManagedServers()
{
    if (stopped_ || token_.isEmpty())
        return;

    QNetworkReply *reply = pinnedGet("/api/v1/infrastructure/servers", 10000);
    connect(reply, &QNetworkReply::finished, this,
            [this, reply]() { handleServersResponse(reply); });
}

// ==================================================================== responses

void OverviewController::handleStatisticsResponse(QNetworkReply *reply)
{
    const int status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
    const bool networkOk = reply->error() == QNetworkReply::NoError;
    const QString errorText = reply->errorString();
    const QByteArray data = reply->readAll();
    const bool certOk = certificateMatches(reply);
    reply->deleteLater();

    if (stopped_)
        return;

    if (!certOk)
    {
        reportStatisticsFailure("The Central API certificate does not match the trusted ServerGuard certificate."_s);
        return;
    }
    if (status == 401)
    {
        expireSession();
        return;
    }
    if (!networkOk || status != 200)
    {
        reportStatisticsFailure("Could not load server statistics:\n\n" + errorText);
        return;
    }

    const QJsonObject root = QJsonDocument::fromJson(data).object();
    if (!root.value("success"_s).toBool(false))
    {
        reportStatisticsFailure(root.value("message"_s).toString("Statistics request failed."_s));
        return;
    }

    const QJsonObject user = root.value("user"_s).toObject();
    const QJsonObject server = root.value("server"_s).toObject();
    const QString unknown = "Unknown"_s;

    MainServerSnapshot snapshot;
    snapshot.username = user.value("username"_s).toString(username_);
    snapshot.email = user.value("email"_s).toString("Not specified"_s);
    snapshot.role = user.value("is_super_admin"_s).toBool(false)
                        ? "Super administrator"_s
                        : "Administrator"_s;
    snapshot.osVersion = server.value("os_version"_s).toString(unknown);
    snapshot.hostname = server.value("hostname"_s).toString(unknown);
    snapshot.kernel = server.value("kernel"_s).toString(unknown);
    snapshot.cpuCount = server.value("cpu_count"_s).toInt(0);

    const QJsonObject ram = server.value("ram"_s).toObject();
    snapshot.ramTotal = jsonBytes(ram, "total_bytes"_s);
    snapshot.ramUsed = jsonBytes(ram, "used_bytes"_s);
    snapshot.ramFree = jsonBytes(ram, "free_bytes"_s);

    const QJsonObject disk = server.value("disk"_s).toObject();
    snapshot.diskTotal = jsonBytes(disk, "total_bytes"_s);
    snapshot.diskUsed = jsonBytes(disk, "used_bytes"_s);
    snapshot.diskFree = jsonBytes(disk, "free_bytes"_s);

    mainServer_ = snapshot;
    statisticsLoaded_ = true;
    emit mainServerChanged(mainServer_);
}

void OverviewController::handleNetworkResponse(QNetworkReply *reply)
{
    networkRequestInFlight_ = false;

    const int status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
    const bool networkOk = reply->error() == QNetworkReply::NoError;
    const QByteArray data = reply->readAll();
    const bool certOk = certificateMatches(reply);
    reply->deleteLater();

    if (stopped_ || !certOk)
        return;
    if (status == 401)
    {
        expireSession();
        return;
    }
    if (!networkOk || status != 200)
        return;

    const QJsonObject root = QJsonDocument::fromJson(data).object();
    const QJsonObject total = root.value("network"_s).toObject().value("total"_s).toObject();
    if (!root.value("success"_s).toBool(false) || total.isEmpty())
        return;

    const QJsonObject resources = root.value("resources"_s).toObject();
    const QJsonObject ram = resources.value("ram"_s).toObject();
    const QJsonObject disk = resources.value("disk"_s).toObject();

    if (jsonBytes(ram, "total_bytes"_s) > 0)
    {
        mainServer_.ramTotal = jsonBytes(ram, "total_bytes"_s);
        mainServer_.ramUsed = jsonBytes(ram, "used_bytes"_s);
        mainServer_.ramFree = mainServer_.ramTotal - mainServer_.ramUsed;
    }
    if (jsonBytes(disk, "total_bytes"_s) > 0)
    {
        mainServer_.diskTotal = jsonBytes(disk, "total_bytes"_s);
        mainServer_.diskUsed = jsonBytes(disk, "used_bytes"_s);
        mainServer_.diskFree = mainServer_.diskTotal - mainServer_.diskUsed;
    }

    emit mainServerChanged(mainServer_);
    emit networkSampled(total.value("rx_bytes_per_second"_s).toDouble(0.0),
                        total.value("tx_bytes_per_second"_s).toDouble(0.0));
}

void OverviewController::handleServersResponse(QNetworkReply *reply)
{
    const int status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
    const bool networkOk = reply->error() == QNetworkReply::NoError;
    const QByteArray data = reply->readAll();
    const bool certOk = certificateMatches(reply);
    reply->deleteLater();

    if (stopped_ || !certOk)
        return;
    if (status == 401)
    {
        expireSession();
        return;
    }
    if (!networkOk || status != 200)
    {
        emit statusChanged("Could not load managed servers."_s);
        return;
    }

    const QJsonObject root = QJsonDocument::fromJson(data).object();
    if (!root.value("success"_s).toBool(false))
    {
        emit statusChanged(root.value("message"_s).toString("Managed servers request failed."_s));
        return;
    }

    QList<ManagedServer> servers;
    for (const QJsonValue& value : root.value("servers"_s).toArray())
    {
        const QJsonObject o = value.toObject();

        ManagedServer server;
        server.publicId = o.value("public_id"_s).toString().trimmed();
        if (server.publicId.isEmpty())
            continue;

        server.name = o.value("name"_s).toString();
        server.hostname = o.value("hostname"_s).toString();
        server.status = o.value("status"_s).toString("pending"_s);
        server.managementIp = o.value("management_ip"_s).toString();
        server.managementUsername = o.value("management_username"_s).toString();
        server.managementPort = static_cast<unsigned int>(qMax(1, o.value("management_port"_s).toInt(22)));
        server.publicIp = o.value("public_ip"_s).toString();
        server.description = o.value("description"_s).toString();
        const QString networkName = o.value("network_name"_s).toString();
        if (!networkName.isEmpty())
            server.network = o.value("data_center_name"_s).toString() + " / "_s + networkName;
        servers.append(server);
    }

    emit managedServersChanged(servers);
    emit statusChanged("Last update: %1"_s.arg(QTime::currentTime().toString("HH:mm:ss"_s)));
}

// ==================================================================== failures

void OverviewController::reportStatisticsFailure(const QString& message)
{
    // Before the first successful load the user must see the problem.
    // Later failures are only shown in the status line, so the message box
    // does not pop up every 15 seconds.
    if (statisticsLoaded_)
        emit statusChanged(message);
    else
        emit errorRaised(message);
}

void OverviewController::expireSession()
{
    stop();
    emit errorRaised("The session has expired. Please sign in again."_s);
}