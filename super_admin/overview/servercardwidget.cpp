#include "servercardwidget.h"

#include <QMouseEvent>
#include <QEnterEvent>
#include <QLabel>
#include <QObject>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QColor>
#include <QFont>
#include <QJsonObject>

ServerCardWidget::ServerCardWidget(const QJsonObject& serverData,
                                   const QString& dataCenterName,
                                   const QString& networkName,
                                   const QString& groupName,
                                   CardStyle style,
                                   QWidget *parent)
    : QFrame(parent),
    m_style(style)
{
    m_publicId = serverData.value("public_id").toString();
    m_serverName = serverData.value("name").toString();
    m_hostname = serverData.value("hostname").toString();
    m_managementIp = serverData.value("management_ip").toString();
    m_publicIp = serverData.value("public_ip").toString();
    m_status = serverData.value("status").toString("pending");
    m_agentVersion = serverData.value("agent_version").toString("1.0.0");
    m_dataCenterName = dataCenterName;
    m_networkName = networkName;
    m_groupName = groupName;

    setCursor(Qt::PointingHandCursor);
    setFrameShape(QFrame::StyledPanel);
    setLineWidth(1);
    setMinimumHeight(110);
    setMaximumHeight(110);
    setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);

    setupUi();

    // Style based on type
    if (m_style == CardStyle::Central) {
        setStyleSheet(R"(
            ServerCardWidget {
                background: #182334;
                border: 2px solid #35D0BA;
                border-radius: 10px;
            }
            ServerCardWidget:hover {
                background: #1D2D44;
                border-color: #49D2B5;
            }
        )");
    } else {
        setStyleSheet(R"(
            ServerCardWidget {
                background: #182334;
                border: 1px solid #2B3B52;
                border-radius: 10px;
            }
            ServerCardWidget:hover {
                background: #1D2D44;
                border-color: #3A5B7A;
            }
        )");
    }
}

void ServerCardWidget::setupUi()
{
    auto *mainLayout = new QVBoxLayout(this);
    mainLayout->setContentsMargins(16, 12, 16, 12);
    mainLayout->setSpacing(6);

    // Top row: name + status + central badge
    auto *topLayout = new QHBoxLayout();
    topLayout->setSpacing(8);

    m_nameLabel = new QLabel(m_serverName, this);
    m_nameLabel->setStyleSheet("color: #FFFFFF; font-size: 15px; font-weight: 600;");
    topLayout->addWidget(m_nameLabel, 1);

    m_statusLabel = new QLabel(formatStatus(m_status), this);
    m_statusLabel->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
    m_statusLabel->setMinimumWidth(80);
    m_statusLabel->setStyleSheet(
        QString("color: %1; font-size: 12px; font-weight: 500; padding: 2px 8px; "
                "border-radius: 10px; background: %2;")
            .arg(statusColor(m_status).name())
            .arg(statusColor(m_status).lighter(150).name())
        );
    topLayout->addWidget(m_statusLabel);

    if (m_style == CardStyle::Central) {
        m_centralBadge = new QLabel("CENTRAL", this);
        m_centralBadge->setAlignment(Qt::AlignCenter);
        m_centralBadge->setMinimumWidth(70);
        m_centralBadge->setStyleSheet(
            "color: #111827; font-size: 10px; font-weight: 700; "
            "padding: 2px 6px; border-radius: 8px; background: #35D0BA;"
            );
        topLayout->addWidget(m_centralBadge);
    }

    mainLayout->addLayout(topLayout);

    // Hostname
    m_hostnameLabel = new QLabel(m_hostname, this);
    m_hostnameLabel->setStyleSheet("color: #9FB0C5; font-size: 12px;");
    mainLayout->addWidget(m_hostnameLabel);

    // IP address
    QString displayIp = !m_managementIp.isEmpty() ? m_managementIp : m_publicIp;
    if (displayIp.isEmpty()) displayIp = "—";
    m_ipLabel = new QLabel(displayIp, this);
    m_ipLabel->setStyleSheet("color: #718096; font-size: 12px; font-family: monospace;");
    mainLayout->addWidget(m_ipLabel);

    // Location hierarchy: Data Center > Network > Group
    QString locationText = QString("%1  ›  %2  ›  %3")
                               .arg(m_dataCenterName.isEmpty() ? "—" : m_dataCenterName)
                               .arg(m_networkName.isEmpty() ? "—" : m_networkName)
                               .arg(m_groupName.isEmpty() ? "—" : m_groupName);
    m_locationLabel = new QLabel(locationText, this);
    m_locationLabel->setStyleSheet("color: #7DB7FF; font-size: 11px;");
    m_locationLabel->setWordWrap(true);
    mainLayout->addWidget(m_locationLabel);

    // Agent version (bottom right)
    m_agentLabel = new QLabel(QObject::tr("Agent %1").arg(m_agentVersion), this);
    m_agentLabel->setAlignment(Qt::AlignRight | Qt::AlignBottom);
    m_agentLabel->setStyleSheet("color: #5A6B7D; font-size: 10px;");
    mainLayout->addWidget(m_agentLabel);
}

QString ServerCardWidget::formatStatus(const QString& status) const
{
    QString s = status.trimmed().toLower();
    if (s == "online") return QObject::tr("● ONLINE");
    if (s == "pending") return QObject::tr("○ PENDING");
    if (s == "offline") return QObject::tr("○ OFFLINE");
    if (s == "decommissioned") return QObject::tr("✕ DECOM");
    return "? " + status.toUpper();
}

QColor ServerCardWidget::statusColor(const QString& status) const
{
    QString s = status.trimmed().toLower();
    if (s == "online") return QColor("#49D2B5");
    if (s == "pending") return QColor("#F0B35A");
    if (s == "offline") return QColor("#E06C75");
    if (s == "decommissioned") return QColor("#718096");
    return QColor("#A9B8CC");
}

void ServerCardWidget::mousePressEvent(QMouseEvent *event)
{
    if (event->button() == Qt::LeftButton) {
        emit clicked(m_publicId);
    }
    QFrame::mousePressEvent(event);
}

void ServerCardWidget::enterEvent(QEnterEvent *event)
{
    QFrame::enterEvent(event);
}

void ServerCardWidget::leaveEvent(QEvent *event)
{
    QFrame::leaveEvent(event);
}