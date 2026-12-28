#ifndef SERVERDETAILDIALOG_H
#define SERVERDETAILDIALOG_H

#include "common/apiclient.h"

#include <QDialog>
#include <QString>

#include <functional>

class QLabel;
class QPushButton;
class QTimer;
class CircularGaugeWidget;
class NetworkGraphWidget;

class ServerDetailDialog : public QDialog
{
    Q_OBJECT

public:
    explicit ServerDetailDialog(
        const QString& serverName,
        const QString& serverHostname,
        const QString& publicId,
        const QString& managementIp,
        const QString& publicIp,
        const QString& managementUsername,
        unsigned int managementPort,
        const QString& apiBaseUrl,
        const QString& trustedFingerprints,
        QWidget *parent = nullptr
        );
    ~ServerDetailDialog() override;

    // Shows "Terminal (SSH)..." (the workspace has ssh.connect; Central decides per server).
    void setTerminalAction(const std::function<void()>& open);
    // Shows "Trust ServerGuard certificates..." (stage 7, ssh.connect.privileged).
    void setCertificatesAction(const std::function<void()>& prepare);
    // Shows "Operations..." (stage 9: the workspace has a servers.* or databases.* permission).
    void setOperationsAction(const std::function<void()>& open);

signals:
    void logMessage(const QString& message);
    void installAgentRequested(const QString& publicId,
                               const QString& managementIp,
                               const QString& publicIp,
                               const QString& managementUsername,
                               unsigned int managementPort,
                               const QString& enrollmentToken);

private:
    void onInstallAgentClicked();
    void onEnrollmentTokenReceived(const ApiClient::Response& response);
    void onTelemetryLoaded(const ApiClient::Response& response);
    void loadAgentState();
    void checkNetwork();
    void showStates();
    void setupUi();
    void loadTelemetry();
    QString formatDateTime(const QString& isoString) const;
    QString formatBytes(qint64 bytes) const;

    QPushButton* m_terminalButton = nullptr;
    QPushButton* m_certificatesButton = nullptr;
    QPushButton* m_operationsButton = nullptr;
    QString m_serverName;
    QString m_serverHostname;
    QString m_publicId;
    QString m_managementIp;
    QString m_publicIp;
    QString m_managementUsername;
    unsigned int m_managementPort = 22;
    QString m_apiBaseUrl;
    QString m_trustedFingerprints;
    ApiClient *m_api = nullptr;

    ConnectionState m_central = ConnectionState::Connecting;
    QString m_agent;
    QString m_network;
    QLabel *m_states = nullptr;

    CircularGaugeWidget *m_ramGauge = nullptr;
    CircularGaugeWidget *m_diskGauge = nullptr;
    NetworkGraphWidget *m_networkGraph = nullptr;
    QPushButton *m_installButton = nullptr;

    QLabel *m_agentVersionValue = nullptr;
    QLabel *m_osValue = nullptr;
    QLabel *m_kernelValue = nullptr;
    QLabel *m_cpuValue = nullptr;
    QLabel *m_collectedAtValue = nullptr;
    QLabel *m_receivedAtValue = nullptr;
    qint64 m_lastRx = 0;
    qint64 m_lastTx = 0;
    qint64 m_lastNetMs = 0;
    QTimer *m_telemetryTimer = nullptr;
};

#endif // SERVERDETAILDIALOG_H