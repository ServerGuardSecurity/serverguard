#ifndef OVERVIEWCONTROLLER_H
#define OVERVIEWCONTROLLER_H

#include "common/apiclient.h"
#include "common/serverdata.h"

#include <QList>
#include <QObject>
#include <QString>

class QTimer;

// Data source for the dashboard. Polls the central server statistics,
// live telemetry and the list of managed servers. Owns no widgets.
class OverviewController : public QObject
{
    Q_OBJECT

public:
    OverviewController(const QString& apiBaseUrl,
                       const QString& trustedFingerprints,
                       const QString& username,
                       QObject *parent = nullptr);

    void start();      // first load + polling
    void stop();       // logout: stop polling
    void refreshNow(); // statistics and managed servers, right now

    const MainServerSnapshot& mainServer() const { return mainServer_; }

signals:
    void mainServerChanged(const MainServerSnapshot& snapshot);
    void networkSampled(double rxBytesPerSecond, double txBytesPerSecond);
    void managedServersChanged(const QList<ManagedServer>& servers);
    void connectionChanged(ConnectionState state);
    void statusChanged(const QString& message);
    void errorRaised(const QString& message);

private:
    void loadStatistics();
    void loadNetworkStatistics();
    void loadManagedServers();

    void handleStatistics(const ApiClient::Response& response);
    void handleNetwork(const ApiClient::Response& response);
    void handleServers(const ApiClient::Response& response);
    void setState(ConnectionState state);

    ApiClient *api_ = nullptr;
    QString username_;
    QTimer *networkTimer_ = nullptr;
    QTimer *slowTimer_ = nullptr;

    ConnectionState state_ = ConnectionState::Unknown;
    bool networkRequestInFlight_ = false;
    bool errorShown_ = false;
    bool stopped_ = false;

    MainServerSnapshot mainServer_;
};

#endif // OVERVIEWCONTROLLER_H
