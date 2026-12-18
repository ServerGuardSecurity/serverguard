#include "serverdetaildialog.h"
#include "agentcontrolpanel.h"
#include "super_admin/overview/servergaugewidgets.h"

#include <QColor>
#include <QCryptographicHash>
#include <QDateTime>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonValue>
#include <QLabel>
#include <QMessageBox>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QPushButton>
#include <QSslCertificate>
#include <QSslConfiguration>
#include <QSslError>
#include <QStringList>
#include <QTabWidget>
#include <QTimer>
#include <QUrl>
#include <QVBoxLayout>

namespace
{

QString normalizeFp(QString fp)
{
    fp.remove(QLatin1Char(':'));
    fp.remove(QLatin1Char(' '));
    fp.remove(QLatin1Char('\n'));
    fp.remove(QLatin1Char('\r'));
    return fp.trimmed().toUpper();
}

QString certFp(const QSslCertificate& cert)
{
    if (cert.isNull())
        return {};
    return QString::fromLatin1(
               cert.digest(QCryptographicHash::Sha256).toHex()).toUpper();
}

// The agent sends collected_at as a Unix timestamp (number); Central may
// return either that number or an ISO string. Accept both.
QString timeValueToIso(const QJsonValue& value)
{
    if (value.isDouble())
    {
        const qint64 secs = static_cast<qint64>(value.toDouble());
        return QDateTime::fromSecsSinceEpoch(secs, Qt::UTC)
            .toString(Qt::ISODate);
    }

    return value.toString();
}

// Same as above, but as milliseconds since epoch (0 if unparsable).
qint64 timeValueToMs(const QJsonValue& value)
{
    if (value.isDouble())
        return static_cast<qint64>(value.toDouble() * 1000.0);

    QDateTime dt = QDateTime::fromString(value.toString(), Qt::ISODateWithMs);

    if (!dt.isValid())
        dt = QDateTime::fromString(value.toString(), Qt::ISODate);

    return dt.isValid() ? dt.toMSecsSinceEpoch() : 0;
}

} // namespace

ServerDetailDialog::ServerDetailDialog(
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
    QWidget *parent)
    : QDialog(parent),
    m_serverName(serverName),
    m_serverHostname(serverHostname),
    m_publicId(publicId),
    m_managementIp(managementIp),
    m_publicIp(publicIp),
    m_managementUsername(managementUsername),
    m_managementPort(managementPort),
    m_apiBaseUrl(apiBaseUrl),
    m_token(token),
    m_trustedCertificateFingerprint(trustedCertificateFingerprint)
{
    setAttribute(Qt::WA_DeleteOnClose);
    setWindowTitle(QStringLiteral("Server • %1").arg(m_serverName));
    resize(900, 700);
    setMinimumSize(800, 600);

    m_networkManager = new QNetworkAccessManager(this);

    setupUi();

    m_telemetryTimer = new QTimer(this);
    m_telemetryTimer->setInterval(5000);
    connect(m_telemetryTimer, &QTimer::timeout, this, &ServerDetailDialog::loadTelemetry);
    connect(this, &QDialog::finished, m_telemetryTimer, &QTimer::stop);
    m_telemetryTimer->start();

    loadTelemetry();

    show();
    raise();
    activateWindow();
}

ServerDetailDialog::~ServerDetailDialog() = default;

QNetworkRequest ServerDetailDialog::createRequest(const QString& path) const
{
    QNetworkRequest request{QUrl(m_apiBaseUrl + path)};
    request.setRawHeader("Authorization", QByteArray("Bearer ") + m_token.toUtf8());
    request.setRawHeader("Accept", "application/json");
    request.setTransferTimeout(15000);
    return request;
}

void ServerDetailDialog::pinCertificate(QNetworkReply *reply)
{
    if (!reply)
        return;

    const QString expected = normalizeFp(m_trustedCertificateFingerprint);

    connect(reply, &QNetworkReply::sslErrors, this,
            [reply, expected](const QList<QSslError>&)
            {
                if (!expected.isEmpty()
                    && certFp(reply->sslConfiguration().peerCertificate()) == expected)
                {
                    reply->ignoreSslErrors();
                    return;
                }
                reply->abort();
            });
}

bool ServerDetailDialog::certificateMatches(QNetworkReply *reply) const
{
    const QString expected = normalizeFp(m_trustedCertificateFingerprint);
    const QString actual = certFp(reply->sslConfiguration().peerCertificate());
    return !expected.isEmpty() && actual == expected;
}

void ServerDetailDialog::setupUi()
{
    auto *mainLayout = new QVBoxLayout(this);
    mainLayout->setSpacing(16);
    mainLayout->setContentsMargins(24, 24, 24, 24);

    // Header
    auto *headerLayout = new QHBoxLayout();
    auto *title = new QLabel(m_serverName, this);
    title->setStyleSheet(QStringLiteral("font-size: 26px; font-weight: bold; color: #FFFFFF;"));
    headerLayout->addWidget(title);

    auto *subtitle = new QLabel(QStringLiteral("%1 • Agent telemetry").arg(m_serverHostname), this);
    subtitle->setStyleSheet(QStringLiteral("color: #9FB0C5; font-size: 14px;"));
    headerLayout->addWidget(subtitle);
    headerLayout->addStretch();

    m_installButton = new QPushButton(QStringLiteral("Загрузить и запустить новый агент"), this);
    m_installButton->setMinimumHeight(40);
    m_installButton->setToolTip(QStringLiteral("Установка выполняется по SSH. Пароль не сохраняется в Central."));
    headerLayout->addWidget(m_installButton);

    auto *closeButton = new QPushButton(QStringLiteral("Закрыть"), this);
    closeButton->setMinimumHeight(40);
    connect(closeButton, &QPushButton::clicked, this, &QDialog::close);
    headerLayout->addWidget(closeButton);

    mainLayout->addLayout(headerLayout);

    auto *tabs = new QTabWidget(this);
    mainLayout->addWidget(tabs, 1);

    auto *overview = new QWidget(tabs);
    auto *overviewLayout = new QVBoxLayout(overview);
    overviewLayout->setSpacing(16);
    overviewLayout->setContentsMargins(0, 16, 0, 0);
    tabs->addTab(overview, QStringLiteral("Обзор"));

    tabs->addTab(
        new AgentControlPanel(m_apiBaseUrl, m_token, m_trustedCertificateFingerprint,
                              m_publicId, tabs),
        QStringLiteral("Управление агентом"));

    // Gauges
    auto *gaugesLayout = new QHBoxLayout();
    gaugesLayout->setSpacing(16);

    m_ramGauge = new CircularGaugeWidget(QStringLiteral("Memory"), QColor("#35D0BA"), this);
    m_ramGauge->setMinimumSize(180, 180);

    m_diskGauge = new CircularGaugeWidget(QStringLiteral("Storage"), QColor("#5B8CFF"), this);
    m_diskGauge->setMinimumSize(180, 180);

    gaugesLayout->addWidget(m_ramGauge, 1);
    gaugesLayout->addWidget(m_diskGauge, 1);
    overviewLayout->addLayout(gaugesLayout);

    // Network graph
    m_networkGraph = new NetworkGraphWidget(this);
    m_networkGraph->setMinimumHeight(200);
    overviewLayout->addWidget(m_networkGraph);

    // Info grid
    auto *infoGrid = new QGridLayout();
    infoGrid->setSpacing(12);
    infoGrid->setColumnStretch(1, 1);

    auto createInfoRow = [this, infoGrid](int row, const QString& label, QLabel*& valueLabel)
    {
        auto *labelWidget = new QLabel(label, this);
        labelWidget->setStyleSheet(QStringLiteral("color: #9FB0C5; font-size: 13px;"));
        valueLabel = new QLabel(QStringLiteral("Loading..."), this);
        valueLabel->setStyleSheet(QStringLiteral("color: #FFFFFF; font-size: 13px; font-weight: 500;"));
        valueLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
        valueLabel->setWordWrap(true);
        infoGrid->addWidget(labelWidget, row, 0);
        infoGrid->addWidget(valueLabel, row, 1);
    };

    createInfoRow(0, QStringLiteral("Agent version:"), m_agentVersionValue);
    createInfoRow(1, QStringLiteral("Operating system:"), m_osValue);
    createInfoRow(2, QStringLiteral("Kernel:"), m_kernelValue);
    createInfoRow(3, QStringLiteral("CPU:"), m_cpuValue);
    createInfoRow(4, QStringLiteral("Collected at:"), m_collectedAtValue);
    createInfoRow(5, QStringLiteral("Received at:"), m_receivedAtValue);

    overviewLayout->addLayout(infoGrid);

    setStyleSheet(QStringLiteral(R"(
        QDialog { background: #111827; }
        QLabel { color: #D9E2F0; font-size: 13px; }
        QPushButton { background: #1D4269; color: white; border: 1px solid #315C88;
                      border-radius: 6px; padding: 8px 16px; font-size: 13px; }
        QPushButton:hover { background: #285B8F; }
        QPushButton:disabled { background: #1A2A42; color: #718096; border-color: #2A3A52; }
        QTabWidget::pane { border: none; border-top: 1px solid #26364B; }
        QTabBar::tab { background: transparent; color: #9FB0C5; padding: 10px 18px; font-size: 14px;
                       border-bottom: 2px solid transparent; }
        QTabBar::tab:hover { color: #FFFFFF; }
        QTabBar::tab:selected { color: #FFFFFF; border-bottom-color: #35D0BA; }
    )"));

    connect(m_installButton, &QPushButton::clicked, this, &ServerDetailDialog::onInstallAgentClicked);
}

void ServerDetailDialog::loadTelemetry()
{
    QNetworkReply *reply = m_networkManager->get(createRequest(
        QStringLiteral("/api/v1/infrastructure/servers/%1/telemetry").arg(m_publicId)));
    pinCertificate(reply);
    connect(reply, &QNetworkReply::finished, this, [this, reply]() {
        onTelemetryLoaded(reply);
    });
}

void ServerDetailDialog::onTelemetryLoaded(QNetworkReply *reply)
{
    const QByteArray raw = reply->readAll();
    const int httpStatus =
        reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
    const bool certOk = certificateMatches(reply);
    const bool netOk = reply->error() == QNetworkReply::NoError;
    const QString netError = reply->errorString();
    reply->deleteLater();

    const QJsonDocument document = QJsonDocument::fromJson(raw);
    const QJsonObject envelope =
        document.isObject() ? document.object() : QJsonObject();

    // Telemetry may be at the top level or wrapped by Central.
    QJsonObject root = envelope;

    const QStringList wrappers = {
        QStringLiteral("telemetry"),
        QStringLiteral("data"),
        QStringLiteral("latest")
    };

    for (const QString& key : wrappers)
    {
        const QJsonValue wrapped = envelope.value(key);

        if (wrapped.isObject())
        {
            root = wrapped.toObject();
            break;
        }
    }

    // Use the "success" flag if Central sends one; otherwise trust HTTP 2xx.
    const bool httpOk = httpStatus >= 200 && httpStatus < 300;

    const bool apiOk =
        envelope.contains(QStringLiteral("success"))
            ? envelope.value(QStringLiteral("success")).toBool(false)
            : (httpOk && !envelope.isEmpty());

    if (!certOk || !netOk || !apiOk)
    {
        const QString reason =
            !certOk
                ? QStringLiteral("Certificate not trusted")
                : QStringLiteral("No telemetry yet (HTTP %1: %2)")
                      .arg(httpStatus)
                      .arg(envelope.value(QStringLiteral("message"))
                               .toString(netError));

        if (m_agentVersionValue)
            m_agentVersionValue->setText(reason);

        // Visible in the Qt Creator "Application Output" pane.
        emit logMessage(
            QStringLiteral("telemetry request failed: HTTP %1, net='%2', body=%3")
                .arg(httpStatus)
                .arg(netError, QString::fromUtf8(raw.left(500))));

        return;
    }

    const QJsonObject os = root.value(QStringLiteral("operating_system")).toObject();
    const QJsonObject memory = root.value(QStringLiteral("memory")).toObject();
    const QJsonObject storage = root.value(QStringLiteral("storage")).toObject();
    const QJsonObject system = root.value(QStringLiteral("system_info")).toObject();

    const qint64 ramUsed = memory.value(QStringLiteral("used_bytes")).toVariant().toLongLong();
    const qint64 ramTotal = memory.value(QStringLiteral("total_bytes")).toVariant().toLongLong();
    const qint64 diskUsed = storage.value(QStringLiteral("used_bytes")).toVariant().toLongLong();
    const qint64 diskTotal = storage.value(QStringLiteral("total_bytes")).toVariant().toLongLong();

    // The response was accepted but contains no usable metrics: the field
    // names or nesting differ from what this dialog expects.
    if (ramTotal == 0 && diskTotal == 0)
    {
        emit logMessage(
            QStringLiteral("telemetry parsed but empty. keys=%1 body=%2")
                .arg(root.keys().join(QLatin1Char(',')),
                     QString::fromUtf8(raw.left(500))));
    }

    const int ramPercent = ramTotal > 0 ? int((ramUsed * 100) / ramTotal) : 0;
    const int diskPercent = diskTotal > 0 ? int((diskUsed * 100) / diskTotal) : 0;

    if (m_ramGauge)
        m_ramGauge->setValue(ramPercent,
                             QStringLiteral("%1 / %2").arg(formatBytes(ramUsed), formatBytes(ramTotal)));
    if (m_diskGauge)
        m_diskGauge->setValue(diskPercent,
                              QStringLiteral("%1 / %2").arg(formatBytes(diskUsed), formatBytes(diskTotal)));

    // received_at may live next to the telemetry rather than inside it.
    auto field = [&root, &envelope](const QString& name) -> QJsonValue
    {
        return root.contains(name) ? root.value(name) : envelope.value(name);
    };

    // Network: the agent sends cumulative RX/TX byte counters; convert the
    // difference between two samples into a bytes-per-second rate.
    if (m_networkGraph)
    {
        QJsonObject network =
            root.value(QStringLiteral("network")).toObject();

        // Central may persist only known top-level fields; the agent also
        // sends the same block inside system_info.
        if (!network.contains(QStringLiteral("rx_bytes")))
            network = system.value(QStringLiteral("network")).toObject();

        if (!network.contains(QStringLiteral("rx_bytes")))
        {
            // Central did not return network counters (old agent, or the
            // backend drops the field): keep the graph moving at zero.
            m_networkGraph->addSample(0, 0);

            emit logMessage(
                QStringLiteral("telemetry has NO 'network' block. keys=%1 system_info keys=%2")
                    .arg(root.keys().join(QLatin1Char(',')),
                         system.keys().join(QLatin1Char(','))));
        }
        else
        {
            const qint64 rx =
                network.value(QStringLiteral("rx_bytes")).toVariant().toLongLong();
            const qint64 tx =
                network.value(QStringLiteral("tx_bytes")).toVariant().toLongLong();

            qint64 sampleMs = timeValueToMs(field(QStringLiteral("collected_at")));

            if (sampleMs <= 0)
                sampleMs = QDateTime::currentMSecsSinceEpoch();

            // The same sample polled twice carries no new information.
            if (sampleMs != m_lastNetMs)
            {
                if (m_lastNetMs > 0 && sampleMs > m_lastNetMs)
                {
                    const double seconds = (sampleMs - m_lastNetMs) / 1000.0;

                    // A smaller counter means a reboot or counter reset.
                    const double rxRate =
                        rx >= m_lastRx ? (rx - m_lastRx) / seconds : 0.0;

                    const double txRate =
                        tx >= m_lastTx ? (tx - m_lastTx) / seconds : 0.0;

                    emit logMessage(
                        QStringLiteral("network rate: rx=%1 B/s tx=%2 B/s")
                            .arg(rxRate, 0, 'f', 1)
                            .arg(txRate, 0, 'f', 1));

                    m_networkGraph->addSample(rxRate, txRate);
                }

                m_lastRx = rx;
                m_lastTx = tx;
                m_lastNetMs = sampleMs;
            }
        }
    }

    if (m_agentVersionValue)
        m_agentVersionValue->setText(
            field(QStringLiteral("agent_version")).toString(QStringLiteral("—")));
    if (m_osValue)
        m_osValue->setText(os.value(QStringLiteral("pretty_name")).toString());
    if (m_kernelValue)
        m_kernelValue->setText(os.value(QStringLiteral("kernel")).toString());
    if (m_cpuValue)
        m_cpuValue->setText(QStringLiteral("%1 cores, %2")
                                .arg(system.value(QStringLiteral("cpu_count")).toInt())
                                .arg(system.value(QStringLiteral("architecture")).toString()));
    if (m_collectedAtValue)
        m_collectedAtValue->setText(
            formatDateTime(timeValueToIso(field(QStringLiteral("collected_at")))));
    if (m_receivedAtValue)
        m_receivedAtValue->setText(
            formatDateTime(timeValueToIso(field(QStringLiteral("received_at")))));
}

void ServerDetailDialog::onInstallAgentClicked()
{
    QString serverHost = m_managementIp.trimmed();
    if (serverHost.isEmpty())
        serverHost = m_publicIp.trimmed();
    if (serverHost.isEmpty())
        serverHost = m_serverHostname;

    if (serverHost.isEmpty())
    {
        QMessageBox::warning(this, QStringLiteral("Agent installation"),
                             QStringLiteral("The selected server has no management address."));
        return;
    }

    // The SSH password is requested by MainWindow::onInstallAgentRequested,
    // so it is intentionally NOT asked here (it used to be asked twice).
    m_installButton->setEnabled(false);
    m_installButton->setText(QStringLiteral("Получение токена..."));

    QNetworkRequest request = createRequest(
        QStringLiteral("/api/v1/infrastructure/servers/%1/enrollment").arg(m_publicId));
    request.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));

    QNetworkReply *reply = m_networkManager->post(request, QByteArray("{}"));
    pinCertificate(reply);
    connect(reply, &QNetworkReply::finished, this, [this, reply]() {
        onEnrollmentTokenReceived(reply);
    });
}

void ServerDetailDialog::onEnrollmentTokenReceived(QNetworkReply *reply)
{
    const QByteArray data = reply->readAll();
    const bool certOk = certificateMatches(reply);
    const bool netOk = reply->error() == QNetworkReply::NoError;
    const QString netError = reply->errorString();
    reply->deleteLater();

    const QJsonDocument document = QJsonDocument::fromJson(data);
    const QJsonObject root = document.isObject() ? document.object() : QJsonObject();
    const QString apiError = root.value(QStringLiteral("message")).toString(netError);
    const QString enrollmentToken = root.value(QStringLiteral("enrollment_token")).toString();

    m_installButton->setEnabled(true);
    m_installButton->setText(QStringLiteral("Загрузить и запустить новый агент"));

    if (!certOk)
    {
        QMessageBox::critical(this, QStringLiteral("Agent installation"),
                              QStringLiteral("The Central API certificate is not trusted."));
        return;
    }

    if (!netOk || !root.value(QStringLiteral("success")).toBool(false) || enrollmentToken.isEmpty())
    {
        QMessageBox::warning(this, QStringLiteral("Agent installation"),
                             QStringLiteral("Could not obtain enrollment token.\n\n") + apiError);
        return;
    }

    emit installAgentRequested(m_publicId, m_managementIp, m_publicIp,
                               m_managementUsername, m_managementPort, enrollmentToken);
}

QString ServerDetailDialog::formatDateTime(const QString& isoString) const
{
    if (isoString.isEmpty())
        return QStringLiteral("—");
    QDateTime dt = QDateTime::fromString(isoString, Qt::ISODateWithMs);
    if (!dt.isValid())
        dt = QDateTime::fromString(isoString, Qt::ISODate);
    if (!dt.isValid())
        return isoString;
    return dt.toLocalTime().toString(QStringLiteral("dd.MM.yyyy HH:mm:ss"));
}

QString ServerDetailDialog::formatBytes(qint64 bytes) const
{
    if (bytes < 1024) return QStringLiteral("%1 B").arg(bytes);
    if (bytes < 1024 * 1024) return QStringLiteral("%1 KB").arg(bytes / 1024.0, 0, 'f', 1);
    if (bytes < 1024LL * 1024 * 1024) return QStringLiteral("%1 MB").arg(bytes / (1024.0 * 1024.0), 0, 'f', 1);
    return QStringLiteral("%1 GB").arg(bytes / (1024.0 * 1024.0 * 1024.0), 0, 'f', 1);
}