#include "serverdetaildialog.h"
#include "agentcontrolpanel.h"
#include "portsview.h"
#include "super_admin/overview/servergaugewidgets.h"

#include <QColor>
#include <QDateTime>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QJsonObject>
#include <QJsonValue>
#include <QLabel>
#include <QMessageBox>
#include <QObject>
#include <QPushButton>
#include <QScreen>
#include <QScrollArea>
#include <QTabWidget>
#include <QTimeZone>
#include <QTimer>
#include <QTcpSocket>
#include <QVBoxLayout>

namespace
{

// The agent sends collected_at as a Unix timestamp (number); Central may
// return either that number or an ISO string. Accept both.
QString timeValueToIso(const QJsonValue& value)
{
    if (value.isDouble())
    {
        const qint64 secs = static_cast<qint64>(value.toDouble());
        return QDateTime::fromSecsSinceEpoch(secs, QTimeZone::UTC)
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
    const QString& trustedFingerprints,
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
    m_trustedFingerprints(trustedFingerprints),
    m_api(new ApiClient(apiBaseUrl, trustedFingerprints, this))
{
    setAttribute(Qt::WA_DeleteOnClose);
    setWindowTitle(QObject::tr("Server • %1").arg(m_serverName));
    // The title bar must fit too on a screen of 768 pixels.
    resize(900, qMin(760, screen()->availableSize().height() - 40));
    setMinimumSize(800, 640);

    setupUi();

    m_telemetryTimer = new QTimer(this);
    m_telemetryTimer->setInterval(5000);
    connect(m_telemetryTimer, &QTimer::timeout, this, &ServerDetailDialog::loadTelemetry);
    connect(this, &QDialog::finished, m_telemetryTimer, &QTimer::stop);
    m_telemetryTimer->start();

    loadTelemetry();
    checkNetwork();

    show();
    raise();
    activateWindow();
}

ServerDetailDialog::~ServerDetailDialog() = default;

void ServerDetailDialog::setOperationsAction(const std::function<void()>& open)
{
    m_operationsButton->setVisible(static_cast<bool>(open));
    disconnect(m_operationsButton, nullptr, this, nullptr);
    if (open)
        connect(m_operationsButton, &QPushButton::clicked, this, [open]() { open(); });
}

void ServerDetailDialog::setCertificatesAction(const std::function<void()>& prepare)
{
    m_certificatesButton->setVisible(static_cast<bool>(prepare));
    disconnect(m_certificatesButton, nullptr, this, nullptr);
    if (prepare)
        connect(m_certificatesButton, &QPushButton::clicked, this, [prepare]() { prepare(); });
}

void ServerDetailDialog::setTerminalAction(const std::function<void()>& open)
{
    m_terminalButton->setVisible(static_cast<bool>(open));
    disconnect(m_terminalButton, nullptr, this, nullptr);
    if (open)
        connect(m_terminalButton, &QPushButton::clicked, this, [open]() { open(); });
}

// Four separate facts: none of them follows from another.
void ServerDetailDialog::showStates()
{
    const auto line = [](const QString& name, const QString& value)
    {
        return QStringLiteral("%1: <b>%2</b>").arg(name, value.toHtmlEscaped());
    };
    const QString unknown = QObject::tr("unknown");
    m_states->setText(QStringList{
        line(QStringLiteral("Central"), ConnectionStates::code(m_central)),
        line(QObject::tr("Agent (data of Central)"), m_agent.isEmpty() ? unknown : m_agent),
        line(QObject::tr("SSH port from this computer"), m_network.isEmpty() ? unknown : m_network)}
        .join(QStringLiteral(" &nbsp;·&nbsp; ")));
    m_states->setToolTip(ConnectionStates::text(m_central) + QLatin1Char('\n') + ConnectionStates::steps(m_central));
}

void ServerDetailDialog::loadAgentState()
{
    m_api->request("GET", QStringLiteral("/api/v1/infrastructure/servers/%1/agent").arg(m_publicId),
                   [this](const ApiClient::Response& response)
                   {
                       m_agent.clear();
                       if (response.ok)
                           m_agent = response.object.value(QStringLiteral("agent")).toObject()
                                             .value(QStringLiteral("online")).toBool()
                                         ? QObject::tr("connected")
                                         : QObject::tr("not connected");
                       showStates();
                   });
}

// Only opens and closes a TCP connection; nothing is sent.
void ServerDetailDialog::checkNetwork()
{
    const QString host = m_managementIp.trimmed().isEmpty() ? m_publicIp.trimmed() : m_managementIp.trimmed();
    if (host.isEmpty())
    {
        m_network = QObject::tr("no address");
        showStates();
        return;
    }

    auto *socket = new QTcpSocket(this);
    const auto finish = [this, socket](const QString& result)
    {
        socket->disconnect(this);
        socket->abort();
        socket->deleteLater();
        m_network = result;
        showStates();
        QTimer::singleShot(30000, this, &ServerDetailDialog::checkNetwork);
    };
    connect(socket, &QTcpSocket::connected, this, [finish]() { finish(QObject::tr("reachable")); });
    connect(socket, &QTcpSocket::errorOccurred, this, [finish]() { finish(QObject::tr("unreachable")); });
    QTimer::singleShot(5000, socket, [finish]() { finish(QObject::tr("no answer")); });
    socket->connectToHost(host, static_cast<quint16>(m_managementPort));
}

void ServerDetailDialog::setupUi()
{
    auto *mainLayout = new QVBoxLayout(this);
    mainLayout->setSpacing(16);
    mainLayout->setContentsMargins(24, 24, 24, 24);

    // Header
    auto *headerLayout = new QHBoxLayout();
    auto *title = new QLabel(m_serverName, this);
    title->setStyleSheet(QStringLiteral("font-size: 26px; font-weight: bold; color: #20211E;"));
    headerLayout->addWidget(title);

    auto *subtitle = new QLabel(QObject::tr("%1 • Agent telemetry").arg(m_serverHostname), this);
    subtitle->setStyleSheet(QStringLiteral("color: #69675F; font-size: 14px;"));
    headerLayout->addWidget(subtitle);
    headerLayout->addStretch();

    m_installButton = new QPushButton(QObject::tr("Upload and start a new agent"), this);
    m_installButton->setMinimumHeight(40);
    m_installButton->setToolTip(QObject::tr("The installation runs over SSH. The password is not stored in Central."));
    headerLayout->addWidget(m_installButton);

    m_terminalButton = new QPushButton(QObject::tr("Terminal (SSH)..."), this);
    m_terminalButton->setMinimumHeight(40);
    m_terminalButton->setToolTip(QObject::tr("A shell on the server, directly from this computer. Central only checks "
                                             "that you may and keeps the journal; it never sees the session."));
    m_terminalButton->hide();
    headerLayout->addWidget(m_terminalButton);

    m_certificatesButton = new QPushButton(QObject::tr("Trust ServerGuard certificates..."), this);
    m_certificatesButton->setMinimumHeight(40);
    m_certificatesButton->setToolTip(QObject::tr("sshd of the server will accept short SSH certificates signed by "
                                                 "Central: the server itself then refuses whoever has no access."));
    m_certificatesButton->hide();
    headerLayout->addWidget(m_certificatesButton);

    m_operationsButton = new QPushButton(QObject::tr("Operations..."), this);
    m_operationsButton->setMinimumHeight(40);
    m_operationsButton->hide();
    headerLayout->addWidget(m_operationsButton);

    auto *closeButton = new QPushButton(QObject::tr("Close"), this);
    closeButton->setMinimumHeight(40);
    connect(closeButton, &QPushButton::clicked, this, &QDialog::close);
    headerLayout->addWidget(closeButton);

    mainLayout->addLayout(headerLayout);

    m_states = new QLabel(this);
    m_states->setObjectName(QStringLiteral("connectionStates"));
    m_states->setWordWrap(true);
    mainLayout->addWidget(m_states);
    showStates();

    auto *tabs = new QTabWidget(this);
    mainLayout->addWidget(tabs, 1);

    auto *overview = new QWidget(tabs);
    auto *overviewLayout = new QVBoxLayout(overview);
    overviewLayout->setSpacing(16);
    overviewLayout->setContentsMargins(0, 16, 0, 0);

    // On a low screen this tab is scrolled.
    auto *scroll = new QScrollArea(tabs);
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);
    overview->setObjectName(QStringLiteral("overviewTab"));
    scroll->setStyleSheet(QStringLiteral("QScrollArea, QWidget#overviewTab { background: transparent; }"));
    scroll->setWidget(overview);
    tabs->addTab(scroll, QObject::tr("Overview"));

    tabs->addTab(
        new AgentControlPanel(m_apiBaseUrl, m_trustedFingerprints,
                              m_publicId, tabs),
        QObject::tr("Agent control"));

    tabs->addTab(
        new PortsView(m_apiBaseUrl, m_trustedFingerprints, m_publicId, tabs),
        QObject::tr("Ports"));

    // Gauges
    auto *gaugesLayout = new QHBoxLayout();
    gaugesLayout->setSpacing(16);

    m_ramGauge = new CircularGaugeWidget(QObject::tr("Memory"), QColor("#2E9E5B"), this);
    m_ramGauge->setMinimumSize(180, 180);

    m_diskGauge = new CircularGaugeWidget(QObject::tr("Storage"), QColor("#3D6FB0"), this);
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
        labelWidget->setStyleSheet(QStringLiteral("color: #69675F; font-size: 13px;"));
        valueLabel = new QLabel(QObject::tr("Loading..."), this);
        valueLabel->setStyleSheet(QStringLiteral("color: #292A26; font-size: 13px; font-weight: 500;"));
        valueLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
        valueLabel->setWordWrap(true);
        infoGrid->addWidget(labelWidget, row, 0);
        infoGrid->addWidget(valueLabel, row, 1);
    };

    createInfoRow(0, QObject::tr("Agent version:"), m_agentVersionValue);
    createInfoRow(1, QObject::tr("Operating system:"), m_osValue);
    createInfoRow(2, QObject::tr("Kernel:"), m_kernelValue);
    createInfoRow(3, QObject::tr("CPU:"), m_cpuValue);
    createInfoRow(4, QObject::tr("Collected at:"), m_collectedAtValue);
    createInfoRow(5, QObject::tr("Received at:"), m_receivedAtValue);

    overviewLayout->addLayout(infoGrid);

    connect(m_installButton, &QPushButton::clicked, this, &ServerDetailDialog::onInstallAgentClicked);
}

void ServerDetailDialog::loadTelemetry()
{
    m_api->request("GET", QStringLiteral("/api/v1/infrastructure/servers/%1/telemetry").arg(m_publicId),
                   [this](const ApiClient::Response& response) { onTelemetryLoaded(response); });
    loadAgentState();
}

void ServerDetailDialog::onTelemetryLoaded(const ApiClient::Response& response)
{
    m_central = response.state;
    showStates();

    if (!response.ok)
    {
        m_agentVersionValue->setText(QObject::tr("No data: ") + response.error);
        emit logMessage(QStringLiteral("telemetry request failed: %1, HTTP %2")
                            .arg(ConnectionStates::code(response.state)).arg(response.statusCode));
        return;
    }

    const QJsonObject& envelope = response.object;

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
            QStringLiteral("telemetry parsed but empty. keys=%1")
                .arg(root.keys().join(QLatin1Char(','))));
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
        m_cpuValue->setText(QObject::tr("%1 cores, %2")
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
        QMessageBox::warning(this, QObject::tr("Agent installation"),
                             QObject::tr("The selected server has no management address."));
        return;
    }

    // The SSH password is requested by MainWindow::onInstallAgentRequested,
    // so it is intentionally NOT asked here (it used to be asked twice).
    m_installButton->setEnabled(false);
    m_installButton->setText(QObject::tr("Getting a token..."));

    m_api->request("POST", QStringLiteral("/api/v1/infrastructure/servers/%1/enrollment").arg(m_publicId),
                   [this](const ApiClient::Response& response) { onEnrollmentTokenReceived(response); });
}

void ServerDetailDialog::onEnrollmentTokenReceived(const ApiClient::Response& response)
{
    const QString enrollmentToken = response.object.value(QStringLiteral("enrollment_token")).toString();

    m_installButton->setEnabled(true);
    m_installButton->setText(QObject::tr("Upload and start a new agent"));

    if (!response.ok || enrollmentToken.isEmpty())
    {
        QMessageBox::warning(this, QObject::tr("Agent installation"),
                             QObject::tr("Could not obtain enrollment token.\n\n") + response.error);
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
    if (bytes < 1024 * 1024) return QObject::tr("%1 KB").arg(bytes / 1024.0, 0, 'f', 1);
    if (bytes < 1024LL * 1024 * 1024) return QObject::tr("%1 MB").arg(bytes / (1024.0 * 1024.0), 0, 'f', 1);
    return QObject::tr("%1 GB").arg(bytes / (1024.0 * 1024.0 * 1024.0), 0, 'f', 1);
}