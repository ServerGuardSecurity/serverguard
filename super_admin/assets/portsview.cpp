#include "portsview.h"
#include "porttexts.h"

#include <QColor>
#include <QComboBox>
#include <QDateTime>
#include <QFrame>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QObject>
#include <QScrollArea>
#include <QSignalBlocker>
#include <QStringList>
#include <QTimer>
#include <QTreeWidget>
#include <QTreeWidgetItem>
#include <QVBoxLayout>

#include <algorithm>
#include <tuple>
#include <utility>

namespace
{

constexpr int kRefreshIntervalMs = 5000;
constexpr int kKeyRole = Qt::UserRole;
constexpr int kPortRole = Qt::UserRole + 1;

const QString kOkColor = QStringLiteral("#237A4A");
const QString kWaitColor = QStringLiteral("#9A6A22");
const QString kErrorColor = QStringLiteral("#B64236");
const QString kMutedColor = QStringLiteral("#69675F");

enum Filter { AllPorts, NeedAttention, Reachable, UnknownPurpose };

QString text(const QJsonObject& port, const char *key)
{
    return port.value(QLatin1String(key)).toString();
}

// 0 - nothing to say, 1 - worth a look, 2 - looks like an attack.
int attention(const QJsonObject& port)
{
    int result = 0;
    for (const QJsonValue& code : port.value(QStringLiteral("risks")).toArray())
        result = std::max(result, PortTexts::risk(code.toString()).danger ? 2 : 1);
    return result;
}

bool isUnknown(const QJsonObject& port)
{
    return text(port, "service").isEmpty();
}

QString number(const QJsonObject& port)
{
    return QStringLiteral("%1 / %2").arg(port.value(QStringLiteral("port")).toInt())
        .arg(text(port, "protocol").toUpper());
}

QString serviceTitle(const QJsonObject& port)
{
    if (isUnknown(port))
        return port.value(QStringLiteral("temporary")).toBool() ? QObject::tr("Temporary port of a program")
                                                                 : QObject::tr("Unknown");
    const QString purpose = PortTexts::purpose(text(port, "purpose"));
    const QString title = purpose.isEmpty() ? text(port, "service")
                                            : QStringLiteral("%1 — %2").arg(text(port, "service"), purpose);
    // The number of a port is only a custom: any program may use it.
    return text(port, "purpose_source") == QStringLiteral("port") ? QObject::tr("Probably %1").arg(title) : title;
}

QString stateTitle(const QJsonObject& port)
{
    if (text(port, "protocol") == QStringLiteral("udp"))
        return QObject::tr("Open");
    const int connections = port.value(QStringLiteral("connections")).toInt();
    return connections ? QObject::tr("Listening, connections: %1").arg(connections) : QObject::tr("Listening");
}

QString keyOf(const QJsonObject& port)
{
    return QStringList{text(port, "protocol"), QString::number(port.value(QStringLiteral("port")).toInt()),
                       port.value(QStringLiteral("addresses")).toArray().first().toString(), text(port, "path")}
        .join(QLatin1Char('|'));
}

QString localTime(const QDateTime& time)
{
    return time.toLocalTime().toString(QStringLiteral("dd.MM.yyyy HH:mm:ss"));
}

QLabel *plainLabel(QWidget *parent, const char *name)
{
    auto *label = new QLabel(parent);
    label->setObjectName(QLatin1String(name));
    label->setTextFormat(Qt::PlainText);  // names of programs come from the server
    label->setWordWrap(true);
    return label;
}

} // namespace

PortsView::PortsView(
    const QString& apiBaseUrl,
    const QString& trustedFingerprints,
    const QString& serverPublicId,
    QWidget *parent)
    : QWidget(parent),
    m_path(QStringLiteral("/api/v1/infrastructure/servers/%1/ports").arg(serverPublicId)),
    m_api(new ApiClient(apiBaseUrl, trustedFingerprints, this))
{
    m_timer = new QTimer(this);
    m_timer->setInterval(kRefreshIntervalMs);
    connect(m_timer, &QTimer::timeout, this, &PortsView::load);
    setupUi();
}

void PortsView::setupUi()
{
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 16, 0, 0);
    layout->setSpacing(8);

    m_status = plainLabel(this, "portsStatus");
    layout->addWidget(m_status);
    showStatus(QObject::tr("Loading…"), kMutedColor);

    m_summary = plainLabel(this, "portsSummary");
    m_summary->setStyleSheet(QStringLiteral("color: #292A26; font-size: 14px; font-weight: 600;"));
    layout->addWidget(m_summary);

    m_connections = plainLabel(this, "portsConnections");
    m_connections->setStyleSheet(QStringLiteral("color: %1; font-size: 13px;").arg(kMutedColor));
    layout->addWidget(m_connections);

    auto *tools = new QHBoxLayout();
    m_filter = new QComboBox(this);
    m_filter->addItem(QObject::tr("All ports"), AllPorts);
    m_filter->addItem(QObject::tr("Need attention"), NeedAttention);
    m_filter->addItem(QObject::tr("Reachable from the network"), Reachable);
    m_filter->addItem(QObject::tr("Unknown purpose"), UnknownPurpose);
    connect(m_filter, &QComboBox::currentIndexChanged, this, &PortsView::fillList);
    tools->addWidget(m_filter);
    m_search = new QLineEdit(this);
    m_search->setPlaceholderText(QObject::tr("Port, program, service or user"));
    m_search->setClearButtonEnabled(true);
    connect(m_search, &QLineEdit::textChanged, this, &PortsView::fillList);
    tools->addWidget(m_search, 1);
    layout->addLayout(tools);

    m_list = new QTreeWidget(this);
    m_list->setObjectName(QStringLiteral("portsList"));
    m_list->setRootIsDecorated(false);
    m_list->setUniformRowHeights(true);
    m_list->setAlternatingRowColors(true);
    m_list->setHeaderLabels({QObject::tr("Port"), QObject::tr("What it does"), QObject::tr("Program"),
                             QObject::tr("Who can reach it"), QObject::tr("State"), QObject::tr("Attention")});
    m_list->header()->setStretchLastSection(true);
    const int widths[] = {95, 215, 105, 125, 150};
    for (int column = 0; column < 5; ++column)
        m_list->setColumnWidth(column, widths[column]);
    connect(m_list, &QTreeWidget::currentItemChanged, this, &PortsView::showDetails);
    layout->addWidget(m_list, 1);

    // The text may be long; it must not make the window higher.
    auto *scroll = new QScrollArea(this);
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);
    scroll->setFixedHeight(130);
    m_details = plainLabel(scroll, "portDetails");
    m_details->setAlignment(Qt::AlignTop | Qt::AlignLeft);
    m_details->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_details->setStyleSheet(QStringLiteral("color: #292A26; font-size: 13px;"));
    scroll->setWidget(m_details);
    scroll->setStyleSheet(QStringLiteral("QScrollArea, QLabel { background: transparent; }"));
    layout->addWidget(scroll);
    showDetails();
}

void PortsView::showEvent(QShowEvent *event)
{
    QWidget::showEvent(event);
    load();
    m_timer->start();
}

void PortsView::hideEvent(QHideEvent *event)
{
    m_timer->stop();
    QWidget::hideEvent(event);
}

void PortsView::load()
{
    if (m_loading)
        return;

    m_loading = true;
    m_api->request("GET", m_path, [this](const ApiClient::Response& response) {
        m_loading = false;
        if (response.ok)
            apply(response.object);
        // An older Central does not know this address and answers without a message.
        else if (response.statusCode == 404 && !response.object.contains(QStringLiteral("message")))
            showStatus(QObject::tr("This Central cannot show ports yet. Update Central."), kErrorColor);
        else
            showStatus(QObject::tr("Could not get the ports: ") + response.error, kErrorColor);
    });
}

void PortsView::showStatus(const QString& text, const QString& color)
{
    m_status->setText(text);
    m_status->setStyleSheet(QStringLiteral("color: %1; font-size: 13px;").arg(color));
}

void PortsView::apply(const QJsonObject& answer)
{
    const QString status = answer.value(QStringLiteral("status")).toString();
    const QJsonObject snapshot = answer.value(QStringLiteral("snapshot")).toObject();
    const QDateTime received = QDateTime::fromString(
        snapshot.value(QStringLiteral("received_at")).toString(), Qt::ISODate);

    QString message;
    QString color = kWaitColor;
    if (status == QStringLiteral("ok"))
        color = kOkColor;
    else if (status == QStringLiteral("no_agent"))
        message = QObject::tr("The agent has no access to Central. Install the agent again.");
    else if (status == QStringLiteral("offline"))
        message = QObject::tr("The agent is not connected.");
    else if (status == QStringLiteral("unsupported"))
        message = QObject::tr("This agent does not check ports yet. Press “Upload and start a new agent” to update it.");
    else if (status == QStringLiteral("disabled"))
        message = QObject::tr("The port check is turned off on the tab “Agent control”.");
    else if (status == QStringLiteral("waiting"))
        message = QObject::tr("Waiting for the first check of the agent.");
    else if (status == QStringLiteral("failed"))
    {
        color = kErrorColor;
        message = QObject::tr("The port check failed: ") + answer.value(QStringLiteral("error")).toString();
    }
    else
        message = QObject::tr("The agent has stopped sending ports.");

    if (received.isValid())
        message += (message.isEmpty() ? QString() : QStringLiteral(" "))
                   + (status == QStringLiteral("ok") ? QObject::tr("Checked: %1") : QObject::tr("The list is old, from %1"))
                         .arg(localTime(received));
    showStatus(message, color);

    m_ports = snapshot.value(QStringLiteral("ports")).toArray();
    int reachable = 0;
    int unknown = 0;
    int dangers = 0;
    int warnings = 0;
    for (const QJsonValue& value : std::as_const(m_ports))
    {
        const QJsonObject port = value.toObject();
        reachable += text(port, "exposure") != QStringLiteral("local");
        unknown += isUnknown(port) && !port.value(QStringLiteral("temporary")).toBool();
        dangers += attention(port) == 2;
        warnings += attention(port) == 1;
    }

    if (snapshot.isEmpty())
    {
        m_summary->clear();
        m_connections->clear();
    }
    else
    {
        const QJsonObject totals = snapshot.value(QStringLiteral("totals")).toObject();
        const auto total = [&totals](const char *key) { return totals.value(QLatin1String(key)).toInt(); };
        const int count = snapshot.value(QStringLiteral("count")).toInt();
        QString summary = QObject::tr("Open ports: %1 (TCP %2, UDP %3) · reachable from the network: %4 · unknown: %5 · "
                                      "dangerous: %6 · worth a look: %7")
                              .arg(count).arg(total("tcp")).arg(total("udp"))
                              .arg(reachable).arg(unknown).arg(dangers).arg(warnings);
        if (count > m_ports.size())
            summary += QLatin1Char('\n') + QObject::tr("Only %1 of them are shown, the most important first.")
                                               .arg(m_ports.size());
        m_summary->setText(summary);
        m_connections->setText(QObject::tr("TCP connections: incoming %1, outgoing %2, half-open %3, closing %4")
                                   .arg(total("incoming")).arg(total("outgoing")).arg(total("half_open"))
                                   .arg(total("time_wait") + total("close_wait")));
    }
    fillList();
}

void PortsView::fillList()
{
    const QString selected = m_list->currentItem() ? m_list->currentItem()->data(0, kKeyRole).toString() : QString();
    const int filter = m_filter->currentData().toInt();
    const QString search = m_search->text().trimmed();

    QList<QJsonObject> ports;
    for (const QJsonValue& value : std::as_const(m_ports))
    {
        const QJsonObject port = value.toObject();
        if ((filter == NeedAttention && attention(port) == 0)
            || (filter == Reachable && text(port, "exposure") == QStringLiteral("local"))
            || (filter == UnknownPurpose && !isUnknown(port)))
            continue;
        const QString words = QStringList{number(port), serviceTitle(port), text(port, "program"), text(port, "path"),
                                          text(port, "user"), text(port, "unit")}.join(QLatin1Char(' '));
        if (search.isEmpty() || words.contains(search, Qt::CaseInsensitive))
            ports.append(port);
    }
    std::stable_sort(ports.begin(), ports.end(), [](const QJsonObject& a, const QJsonObject& b) {
        const auto rank = [](const QJsonObject& port) {
            return std::tuple(-attention(port), port.value(QStringLiteral("temporary")).toBool(),
                              port.value(QStringLiteral("port")).toInt());
        };
        return rank(a) < rank(b);
    });

    {
        const QSignalBlocker blocker(m_list);
        m_list->clear();
        for (const QJsonObject& port : std::as_const(ports))
        {
            QStringList risks;
            for (const QJsonValue& code : port.value(QStringLiteral("risks")).toArray())
                risks.append(PortTexts::risk(code.toString()).title);
            const QString program = text(port, "program").isEmpty() ? QObject::tr("Unknown") : text(port, "program");
            auto *item = new QTreeWidgetItem(m_list, {number(port), serviceTitle(port), program,
                                                      PortTexts::exposure(text(port, "exposure")), stateTitle(port),
                                                      risks.join(QStringLiteral(", "))});
            for (int column = 0; column < m_list->columnCount(); ++column)
                item->setToolTip(column, QStringLiteral("<span>%1</span>").arg(item->text(column).toHtmlEscaped()));
            if (const int level = attention(port))
                item->setForeground(5, QColor(level == 2 ? kErrorColor : kWaitColor));
            if (isUnknown(port))
                item->setForeground(1, QColor(kMutedColor));
            item->setData(0, kKeyRole, keyOf(port));
            item->setData(0, kPortRole, port);
            if (keyOf(port) == selected)
                m_list->setCurrentItem(item);
        }
    }
    showDetails();
}

void PortsView::showDetails()
{
    const QTreeWidgetItem *item = m_list->currentItem();
    if (!item)
    {
        m_details->setText(QObject::tr("Select a port to see the details. A firewall is not taken into account: "
                                       "a port may be closed by it."));
        return;
    }

    const QJsonObject port = item->data(0, kPortRole).toJsonObject();
    QStringList lines;
    for (const QJsonValue& code : port.value(QStringLiteral("risks")).toArray())
    {
        const PortTexts::Risk risk = PortTexts::risk(code.toString());
        lines << QStringLiteral("⚠ %1. %2").arg(risk.title, risk.explanation);
    }

    const auto add = [&lines](const QString& name, const QString& value) {
        if (!value.isEmpty())
            lines << QStringLiteral("%1: %2").arg(name, value);
    };
    add(QObject::tr("Program file"), text(port, "path"));
    add(QObject::tr("Service of the system"), text(port, "unit"));
    QString user = text(port, "user");
    if (const int pid = port.value(QStringLiteral("pid")).toInt())
        user += QStringLiteral(" · PID %1").arg(pid);
    add(QObject::tr("User"), user);
    QStringList addresses;
    for (const QJsonValue& address : port.value(QStringLiteral("addresses")).toArray())
        addresses << address.toString();
    add(QObject::tr("Addresses"), addresses.join(QStringLiteral(", ")));
    if (const int clients = port.value(QStringLiteral("clients")).toInt())
        add(QObject::tr("Connected now"), QObject::tr("%1 connections from %2 addresses")
                                              .arg(port.value(QStringLiteral("connections")).toInt()).arg(clients));
    const QJsonValue since = port.value(QStringLiteral("since"));
    add(QObject::tr("Open since"), since.isDouble()
                                       ? localTime(QDateTime::fromSecsSinceEpoch(static_cast<qint64>(since.toDouble())))
                                       : QObject::tr("before the first check, or it has just appeared"));
    m_details->setText(lines.join(QLatin1Char('\n')));
}
