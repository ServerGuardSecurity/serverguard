#ifndef OVERVIEWCONTROLLER_H
#define OVERVIEWCONTROLLER_H

#include "common/serverdata.h"

#include <QList>
#include <QObject>
#include <QString>

class QNetworkAccessManager;
class QNetworkReply;
class QTimer;

// Data source for the dashboard. Polls the central server statistics,
// live telemetry and the list of managed servers. Owns no widgets.
class OverviewController : public QObject
{
    Q_OBJECT

public:
    OverviewController(const QString& apiBaseUrl,
                       const QString& token,
                       const QString& trustedCertificateFingerprint,
                       const QString& username,
                       QObject *parent = nullptr);

    void start();      // first load + polling
    void stop();       // logout or expired session: stop polling, forget the token
    void refreshNow(); // statistics and managed servers, right now

    const MainServerSnapshot& mainServer() const { return mainServer_; }

signals:
    void mainServerChanged(const MainServerSnapshot& snapshot);
    void networkSampled(double rxBytesPerSecond, double txBytesPerSecond);
    void managedServersChanged(const QList<ManagedServer>& servers);
    void statusChanged(const QString& message);
    void errorRaised(const QString& message);

private:
    void loadStatistics();
    void loadNetworkStatistics();
    void loadManagedServers();

    void handleStatisticsResponse(QNetworkReply *reply);
    void handleNetworkResponse(QNetworkReply *reply);
    void handleServersResponse(QNetworkReply *reply);

    void reportStatisticsFailure(const QString& message);
    void expireSession();

    QNetworkReply *pinnedGet(const QString& path, int timeoutMs);
    bool certificateMatches(QNetworkReply *reply) const;

    QString apiBaseUrl_;
    QString token_;
    QString trustedCertificateFingerprint_;
    QString username_;

    QNetworkAccessManager *networkManager_ = nullptr;
    QTimer *networkTimer_ = nullptr;
    QTimer *slowTimer_ = nullptr;

    bool networkRequestInFlight_ = false;
    bool statisticsLoaded_ = false;
    bool stopped_ = false;

    MainServerSnapshot mainServer_;
};

#endif // OVERVIEWCONTROLLER_H