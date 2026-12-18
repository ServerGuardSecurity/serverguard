#ifndef SERVERDETAILDIALOG_H
#define SERVERDETAILDIALOG_H

#include <QDialog>
#include <QNetworkRequest>
#include <QString>

class QLabel;
class QPushButton;
class QNetworkAccessManager;
class QNetworkReply;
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
        const QString& token,
        const QString& trustedCertificateFingerprint,
        QWidget *parent = nullptr
        );
    ~ServerDetailDialog() override;

signals:
    void logMessage(const QString& message);
    void installAgentRequested(const QString& publicId,
                               const QString& managementIp,
                               const QString& publicIp,
                               const QString& managementUsername,
                               unsigned int managementPort,
                               const QString& enrollmentToken);

private slots:
    void onInstallAgentClicked();
    void onEnrollmentTokenReceived(QNetworkReply *reply);
    void onTelemetryLoaded(QNetworkReply *reply);

private:
    void setupUi();
    void loadTelemetry();
    QString formatDateTime(const QString& isoString) const;
    QString formatBytes(qint64 bytes) const;

    QNetworkRequest createRequest(const QString& path) const;
    void pinCertificate(QNetworkReply *reply);
    bool certificateMatches(QNetworkReply *reply) const;

    QString m_serverName;
    QString m_serverHostname;
    QString m_publicId;
    QString m_managementIp;
    QString m_publicIp;
    QString m_managementUsername;
    unsigned int m_managementPort = 22;
    QString m_apiBaseUrl;
    QString m_token;
    QString m_trustedCertificateFingerprint;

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
    QNetworkAccessManager *m_networkManager = nullptr;
};

#endif // SERVERDETAILDIALOG_H