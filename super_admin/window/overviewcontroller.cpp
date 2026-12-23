#include "overviewcontroller.h"

#include "common/uistrings.h"

#include <QJsonArray>
#include <QJsonObject>
#include <QJsonValue>
#include <QObject>
#include <QTime>
#include <QTimer>

namespace
{

qint64 jsonBytes(const QJsonObject& object, const QString& key)
{
    return static_cast<qint64>(object.value(key).toDouble(0));
}

} // namespace

// ==================================================================== construction

OverviewController::OverviewController(const QString& apiBaseUrl,
                                       const QString& trustedFingerprints,
                                       const QString& username,
                                       QObject *parent)
    : QObject(parent),
    api_(new ApiClient(apiBaseUrl, trustedFingerprints, this)),
    username_(username),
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
    setState(ConnectionState::Connecting);
    QTimer::singleShot(0, this, &OverviewController::refreshNow);
    networkTimer_->start();
    slowTimer_->start();
}

void OverviewController::stop()
{
    stopped_ = true;
    networkTimer_->stop();
    slowTimer_->stop();
}

void OverviewController::refreshNow()
{
    loadStatistics();
    loadManagedServers();
}

void OverviewController::setState(ConnectionState state)
{
    if (state == state_)
        return;
    state_ = state;
    emit connectionChanged(state);
}

// ==================================================================== requests

void OverviewController::loadStatistics()
{
    if (!stopped_)
        api_->request("GET", "/api/v1/server/statistics"_s,
                      [this](const ApiClient::Response& response) { handleStatistics(response); });
}

void OverviewController::loadNetworkStatistics()
{
    if (stopped_ || networkRequestInFlight_)
        return;

    networkRequestInFlight_ = true;
    api_->request("GET", "/api/v1/server/network"_s,
                  [this](const ApiClient::Response& response) { handleNetwork(response); });
}

void OverviewController::loadManagedServers()
{
    if (!stopped_)
        api_->request("GET", "/api/v1/infrastructure/servers"_s,
                      [this](const ApiClient::Response& response) { handleServers(response); });
}

// ==================================================================== responses

void OverviewController::handleStatistics(const ApiClient::Response& response)
{
    if (stopped_)
        return;

    setState(response.state);

    if (!response.ok)
    {
        // A message box once, then only the status line: it must not pop up
        // every 15 seconds.
        emit statusChanged(response.error);
        if (!errorShown_ && response.state != ConnectionState::AuthFailed)
        {
            errorShown_ = true;
            emit errorRaised(response.error);
        }
        return;
    }
    errorShown_ = true;

    const QJsonObject user = response.object.value("user"_s).toObject();
    const QJsonObject server = response.object.value("server"_s).toObject();
    const QString unknown = QObject::tr("Unknown");

    MainServerSnapshot snapshot;
    snapshot.username = user.value("username"_s).toString(username_);
    snapshot.email = user.value("email"_s).toString("Not specified"_s);
    snapshot.role = user.value("is_super_admin"_s).toBool(false)
                        ? QObject::tr("Super administrator")
                        : QObject::tr("Administrator");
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
    emit mainServerChanged(mainServer_);
}

void OverviewController::handleNetwork(const ApiClient::Response& response)
{
    networkRequestInFlight_ = false;
    if (stopped_)
        return;

    if (!response.ok)
    {
        // Asked twice a second, so this notices a lost connection first.
        if (ConnectionStates::isTransportFailure(response.state) || response.state == ConnectionState::AuthFailed)
        {
            if (response.state != state_)
                emit statusChanged(response.error);
            setState(response.state);
        }
        return;
    }
    if (state_ != ConnectionState::Online && state_ != ConnectionState::Connecting
        && state_ != ConnectionState::ApiError)
    {
        setState(ConnectionState::Connecting);
        refreshNow();
    }

    const QJsonObject total =
        response.object.value("network"_s).toObject().value("total"_s).toObject();
    if (total.isEmpty())
        return;

    const QJsonObject resources = response.object.value("resources"_s).toObject();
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

void OverviewController::handleServers(const ApiClient::Response& response)
{
    if (stopped_)
        return;
    if (!response.ok)
    {
        emit statusChanged(response.error);
        return;
    }

    QList<ManagedServer> servers;
    for (const QJsonValue& value : response.object.value("servers"_s).toArray())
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
    emit statusChanged(QObject::tr("Last update: %1").arg(QTime::currentTime().toString("HH:mm:ss"_s)));
}
