#include "viewerpages.h"
#include "infrastructureview.h"
#include "responsibleview.h"
#include "viewerformat.h"
#include "common/i18n/language.h"
#include "common/sessionsview.h"

#include <QComboBox>
#include <QFrame>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QJsonValue>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QTabWidget>
#include <QTableWidget>
#include <QTreeWidget>
#include <QTreeWidgetItem>
#include <QUrlQuery>

using ViewerFormat::lastSeen;
using ViewerFormat::orDash;

namespace
{

QString text(const QJsonObject &object, const char *key)
{
    return object.value(QLatin1String(key)).toVariant().toString();
}

QString percent(const QJsonValue &value)
{
    return value.isDouble() ? QStringLiteral("%1 %").arg(value.toDouble(), 0, 'f', 1) : QObject::tr("not collected");
}

QString bytes(const QJsonValue &value)
{
    if (!value.isDouble())
        return QObject::tr("not collected");
    const double size = value.toDouble();
    if (size >= 1024.0 * 1024 * 1024)
        return QStringLiteral("%1 GiB").arg(size / (1024.0 * 1024 * 1024), 0, 'f', 1);
    return QStringLiteral("%1 MiB").arg(size / (1024.0 * 1024), 0, 'f', 0);
}

QString agentState(const QJsonObject &agent, const char *statusKey = "status")
{
    const QString status = text(agent, statusKey);
    if (status.isEmpty())
        return QObject::tr("no agent");
    if (status == QLatin1String("revoked"))
        return QObject::tr("revoked");
    if (status == QLatin1String("disabled"))
        return QObject::tr("disabled");
    return agent.value(QStringLiteral("online")).toBool() || agent.value(QStringLiteral("agent_online")).toBool()
               ? QObject::tr("connected") : QObject::tr("no connection");
}

QString moduleList(const QJsonArray &modules)
{
    QStringList parts;
    for (const QJsonValue &value : modules)
    {
        const QJsonObject module = value.toObject();
        QString part = text(module, "name");
        if (!module.value(QStringLiteral("enabled")).toBool(true))
            part += QObject::tr(" (off)");
        else if (!text(module, "error").isEmpty())
            part += QObject::tr(" (error)");
        parts << part;
    }
    return parts.isEmpty() ? QObject::tr("not reported") : parts.join(QStringLiteral(", "));
}

QTreeWidgetItem *addRow(QTreeWidgetItem *parent, const QString &name, const QString &value)
{
    auto *item = new QTreeWidgetItem(parent, {name, value});
    item->setToolTip(1, value);
    return item;
}

QLabel *tile(QWidget *parent)
{
    auto *label = new QLabel(parent);
    label->setObjectName(QStringLiteral("tile"));
    label->setWordWrap(true);
    label->setMinimumHeight(64);
    return label;
}

QComboBox *periodChoice(QWidget *parent, const QList<std::pair<QString, int>> &items, int current)
{
    auto *combo = new QComboBox(parent);
    for (const auto &[name, days] : items)
        combo->addItem(name, days);
    combo->setCurrentIndex(current);
    return combo;
}

}  // namespace

// ============================================================================ Overview

OverviewPage::OverviewPage(ApiClient *api, bool security, QWidget *parent)
    : ViewerPage(api, QObject::tr("Overview"), parent), security_(security)
{
    auto *tiles = new QHBoxLayout();
    servers_ = tile(this);
    agents_ = tile(this);
    alarms_ = tile(this);
    tiles->addWidget(servers_);
    tiles->addWidget(agents_);
    tiles->addWidget(alarms_);
    alarms_->setVisible(security_);
    body()->addLayout(tiles);

    auto *tabs = new QTabWidget(this);
    tabs->addTab(new InfrastructureView(api), QObject::tr("Data centers"));
    tabs->addTab(new ResponsibleView(api), QObject::tr("Responsible"));
    body()->addWidget(tabs, 1);
}

void OverviewPage::reload()
{
    get(QStringLiteral("/api/v1/viewer/servers"), [this](const QJsonObject &servers)
        {
            if (!security_)
            {
                showSummary(servers, {});
                return;
            }
            get(QStringLiteral("/api/v1/viewer/security?days=1"),
                [this, servers](const QJsonObject &security) { showSummary(servers, security); });
        });
}

void OverviewPage::showSummary(const QJsonObject &servers, const QJsonObject &security)
{
    const QJsonObject summary = servers.value(QStringLiteral("summary")).toObject();
    servers_->setText(QObject::tr("Servers: %1\nWorking: %2\nNot working: %3")
                          .arg(summary.value(QStringLiteral("total")).toInt())
                          .arg(summary.value(QStringLiteral("working")).toInt())
                          .arg(summary.value(QStringLiteral("not_working")).toInt()));
    int online = 0, outdated = 0, without = 0;
    for (const QJsonValue &value : servers.value(QStringLiteral("servers")).toArray())
    {
        const QJsonObject server = value.toObject();
        if (text(server, "agent_status").isEmpty())
            ++without;
        else if (server.value(QStringLiteral("agent_online")).toBool())
            ++online;
        else
            ++outdated;
    }
    agents_->setText(QObject::tr("Agents connected: %1\nWithout connection: %2\nNo agent: %3")
                         .arg(online).arg(outdated).arg(without));
    if (security_)
    {
        const QJsonObject totals = security.value(QStringLiteral("totals")).toObject();
        alarms_->setText(QObject::tr("Last 24 hours\nCritical: %1   High: %2\nAll events: %3")
                             .arg(totals.value(QStringLiteral("critical")).toInt())
                             .arg(totals.value(QStringLiteral("high")).toInt())
                             .arg(totals.value(QStringLiteral("events")).toInt()));
    }
}

// ============================================================================ Servers

ServersPage::ServersPage(ApiClient *api, QWidget *parent)
    : ViewerPage(api, QObject::tr("Servers"), parent)
{
    filter_ = new QLineEdit(this);
    filter_->setPlaceholderText(QObject::tr("Find by name, host, place or system"));
    filter_->setClearButtonEnabled(true);
    connect(filter_, &QLineEdit::textChanged, this, &ServersPage::applyFilter);
    body()->addWidget(filter_);

    table_ = makeTable({QObject::tr("Name"), QObject::tr("State"), QObject::tr("Operating system"),
                        QObject::tr("Agent"), QObject::tr("Agent version"), QObject::tr("Data center"),
                        QObject::tr("Network"), QObject::tr("Group"), QObject::tr("Memory"), QObject::tr("Disk"),
                        QObject::tr("Last signal")}, this);
    connect(table_, &QTableWidget::cellDoubleClicked, this, [this](int row, int)
            {
                if (auto *item = table_->item(row, 0))
                    emit serverChosen(item->data(Qt::UserRole).toString());
            });
    body()->addWidget(table_, 1);
    auto *hint = new QLabel(QObject::tr("Double-click a server to see its details."), this);
    hint->setObjectName(QStringLiteral("hintLabel"));
    body()->addWidget(hint);
}

void ServersPage::reload()
{
    get(QStringLiteral("/api/v1/viewer/servers"),
        [this](const QJsonObject &answer) { showServers(answer.value(QStringLiteral("servers")).toArray()); });
}

void ServersPage::showServers(const QJsonArray &servers)
{
    table_->setSortingEnabled(false);
    table_->setRowCount(int(servers.size()));
    int row = 0;
    for (const QJsonValue &value : servers)
    {
        const QJsonObject server = value.toObject();
        const QString system = QStringLiteral("%1 %2").arg(text(server, "operating_system"),
                                                         text(server, "operating_system_version")).trimmed();
        setCell(table_, row, 0, text(server, "name"), text(server, "public_id"));
        setCell(table_, row, 1, server.value(QStringLiteral("is_working")).toBool() ? QObject::tr("working")
                                                                                     : QObject::tr("not working"));
        setCell(table_, row, 2, orDash(system));
        setCell(table_, row, 3, agentState(server, "agent_status"));
        setCell(table_, row, 4, orDash(text(server, "agent_version")));
        setCell(table_, row, 5, orDash(text(server, "data_center")));
        setCell(table_, row, 6, orDash(text(server, "network_zone")));
        setCell(table_, row, 7, orDash(text(server, "server_group")));
        setCell(table_, row, 8, percent(server.value(QStringLiteral("memory_percent"))));
        setCell(table_, row, 9, percent(server.value(QStringLiteral("disk_percent"))));
        setCell(table_, row, 10, lastSeen(server.value(QStringLiteral("last_seen_at"))));
        ++row;
    }
    table_->setSortingEnabled(true);
    applyFilter();
    if (servers.isEmpty())
        setStatus(QObject::tr("No servers are available for your account."));
}

void ServersPage::applyFilter()
{
    const QString needle = filter_->text().trimmed();
    for (int row = 0; row < table_->rowCount(); ++row)
    {
        bool match = needle.isEmpty();
        for (int column = 0; !match && column < table_->columnCount(); ++column)
            if (auto *item = table_->item(row, column))
                match = item->text().contains(needle, Qt::CaseInsensitive);
        table_->setRowHidden(row, !match);
    }
}

// ============================================================================ Server details

ServerDetailsPage::ServerDetailsPage(ApiClient *api, QWidget *parent)
    : ViewerPage(api, QObject::tr("Server Details"), parent)
{
    auto *top = new QHBoxLayout();
    choice_ = new QComboBox(this);
    choice_->setMinimumWidth(280);
    connect(choice_, &QComboBox::activated, this, [this](int index)
            { showServer(choice_->itemData(index).toString()); });
    auto *events = new QPushButton(QObject::tr("Events of this server"), this);
    auto *monitoring = new QPushButton(QObject::tr("Monitoring"), this);
    connect(events, &QPushButton::clicked, this, [this]()
            { if (!current_.isEmpty()) emit eventsRequested(current_); });
    connect(monitoring, &QPushButton::clicked, this, [this]()
            { if (!current_.isEmpty()) emit monitoringRequested(current_); });
    top->addWidget(new QLabel(QObject::tr("Server:"), this));
    top->addWidget(choice_, 1);
    top->addWidget(events);
    top->addWidget(monitoring);
    body()->addLayout(top);

    details_ = new QTreeWidget(this);
    details_->setColumnCount(2);
    details_->setHeaderLabels({QObject::tr("Property"), QObject::tr("Value")});
    details_->header()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    body()->addWidget(details_, 2);

    portsNote_ = new QLabel(this);
    portsNote_->setWordWrap(true);
    body()->addWidget(portsNote_);
    ports_ = makeTable({QObject::tr("Protocol"), QObject::tr("Port"), QObject::tr("Addresses"), QObject::tr("Reachable from"),
                        QObject::tr("Program")}, this);
    body()->addWidget(ports_, 1);
}

void ServerDetailsPage::reload()
{
    loadList();
}

void ServerDetailsPage::loadList()
{
    get(QStringLiteral("/api/v1/viewer/servers"), [this](const QJsonObject &answer)
        {
            choice_->clear();
            for (const QJsonValue &value : answer.value(QStringLiteral("servers")).toArray())
            {
                const QJsonObject server = value.toObject();
                choice_->addItem(text(server, "name"), text(server, "public_id"));
            }
            if (current_.isEmpty() && choice_->count() > 0)
                current_ = choice_->itemData(0).toString();
            const int index = choice_->findData(current_);
            if (index < 0)
            {
                details_->clear();
                ports_->setRowCount(0);
                current_.clear();
                if (choice_->count() == 0)
                    setStatus(QObject::tr("No servers are available for your account."));
                return;
            }
            choice_->setCurrentIndex(index);
            showServer(current_);
        });
}

void ServerDetailsPage::showServer(const QString &publicId)
{
    current_ = publicId;
    const int index = choice_->findData(publicId);
    if (index >= 0)
        choice_->setCurrentIndex(index);
    if (publicId.isEmpty())
        return;
    loading_ = false;  // a chosen server is always asked for
    get(QStringLiteral("/api/v1/viewer/servers/%1").arg(publicId),
        [this](const QJsonObject &answer) { showDetails(answer.value(QStringLiteral("server")).toObject()); });
}

void ServerDetailsPage::showDetails(const QJsonObject &server)
{
    details_->clear();
    auto *general = new QTreeWidgetItem(details_, {QObject::tr("Server")});
    addRow(general, QObject::tr("Name"), text(server, "name"));
    addRow(general, QObject::tr("Host name"), orDash(text(server, "hostname")));
    addRow(general, QObject::tr("Description"), orDash(text(server, "description")));
    addRow(general, QObject::tr("Type"), orDash(text(server, "server_type")));
    addRow(general, QObject::tr("Criticality"), orDash(text(server, "criticality")));
    addRow(general, QObject::tr("Availability"), server.value(QStringLiteral("is_working")).toBool()
                                                     ? QObject::tr("working") : QObject::tr("not working"));
    addRow(general, QObject::tr("Last connection with Central"), lastSeen(server.value(QStringLiteral("last_seen_at"))));

    auto *place = new QTreeWidgetItem(details_, {QObject::tr("Place in the infrastructure")});
    addRow(place, QObject::tr("Data center"), orDash(text(server, "data_center")));
    addRow(place, QObject::tr("Network zone"), QStringLiteral("%1 %2").arg(orDash(text(server, "network_zone")),
                                                                          text(server, "network_zone_type")).trimmed());
    addRow(place, QObject::tr("Network"), orDash(text(server, "subnet")));
    addRow(place, QObject::tr("Server group"), orDash(text(server, "server_group")));

    const QJsonObject system = server.value(QStringLiteral("system")).toObject();
    const QJsonObject os = system.value(QStringLiteral("operating_system")).toObject();
    const QJsonObject memory = system.value(QStringLiteral("memory")).toObject();
    const QJsonObject storage = system.value(QStringLiteral("storage")).toObject();
    auto *hardware = new QTreeWidgetItem(details_, {QObject::tr("System")});
    addRow(hardware, QObject::tr("Operating system"),
           orDash(QStringLiteral("%1 %2").arg(text(server, "operating_system"),
                                              text(server, "operating_system_version")).trimmed()));
    addRow(hardware, QObject::tr("Kernel"), orDash(text(os, "kernel")));
    addRow(hardware, QObject::tr("Architecture"), orDash(text(system, "architecture")));
    addRow(hardware, QObject::tr("Processors"), system.value(QStringLiteral("cpu_count")).isDouble()
                                                    ? text(system, "cpu_count") : QObject::tr("not collected"));
    addRow(hardware, QObject::tr("Memory"), QObject::tr("%1 used of %2")
                                                .arg(bytes(memory.value(QStringLiteral("used_bytes"))),
                                                     bytes(memory.value(QStringLiteral("total_bytes")))));
    addRow(hardware, QObject::tr("Disk %1").arg(orDash(text(storage, "path"))),
           QObject::tr("%1 used of %2").arg(bytes(storage.value(QStringLiteral("used_bytes"))),
                                            bytes(storage.value(QStringLiteral("total_bytes")))));
    addRow(hardware, QObject::tr("Measured"), lastSeen(system.value(QStringLiteral("collected_at"))));

    const QJsonObject agent = server.value(QStringLiteral("agent")).toObject();
    auto *agentItem = new QTreeWidgetItem(details_, {QObject::tr("ServerGuard agent")});
    addRow(agentItem, QObject::tr("State"), agentState(agent));
    addRow(agentItem, QObject::tr("Version"), orDash(text(agent, "version")));
    addRow(agentItem, QObject::tr("Last heartbeat"), lastSeen(agent.value(QStringLiteral("last_heartbeat_at"))));
    addRow(agentItem, QObject::tr("Last telemetry"), lastSeen(agent.value(QStringLiteral("last_telemetry_at"))));
    addRow(agentItem, QObject::tr("Last error"), orDash(text(agent, "last_error")));
    auto *modules = addRow(agentItem, QObject::tr("Modules"),
                           moduleList(agent.value(QStringLiteral("modules")).toArray()));
    for (const QJsonValue &value : agent.value(QStringLiteral("modules")).toArray())
    {
        const QJsonObject module = value.toObject();
        QString state = module.value(QStringLiteral("enabled")).toBool(true) ? QObject::tr("on") : QObject::tr("off");
        if (!text(module, "error").isEmpty())
            state += QStringLiteral(": ") + text(module, "error");
        addRow(modules, text(module, "name"), state);
    }

    auto *metrics = new QTreeWidgetItem(details_, {QObject::tr("Measured values")});
    const QJsonObject collected = server.value(QStringLiteral("metrics")).toObject();
    for (auto it = collected.begin(); it != collected.end(); ++it)
        addRow(metrics, it.key(), it.value().toString() == QLatin1String("collected")
                                      ? QObject::tr("collected") : QObject::tr("not collected by this agent"));
    details_->expandAll();
    modules->setExpanded(false);

    const QJsonObject ports = server.value(QStringLiteral("ports")).toObject();
    ports_->setRowCount(0);
    if (!ports.value(QStringLiteral("visible")).toBool())
    {
        portsNote_->setText(QObject::tr("Open ports: not in your access for this server."));
        return;
    }
    const QJsonObject snapshot = ports.value(QStringLiteral("snapshot")).toObject();
    const QJsonArray list = snapshot.value(QStringLiteral("ports")).toArray();
    portsNote_->setText(snapshot.isEmpty() ? QObject::tr("Open ports: the agent has not reported them.")
                                           : QObject::tr("Open ports: %1").arg(list.size()));
    ports_->setRowCount(int(list.size()));
    int row = 0;
    for (const QJsonValue &value : list)
    {
        const QJsonObject port = value.toObject();
        QStringList addresses;
        for (const QJsonValue &address : port.value(QStringLiteral("addresses")).toArray())
            addresses << address.toString();
        setCell(ports_, row, 0, text(port, "protocol"));
        setCell(ports_, row, 1, text(port, "port"));
        setCell(ports_, row, 2, orDash(addresses.join(QStringLiteral(", "))));
        setCell(ports_, row, 3, text(port, "exposure"));
        setCell(ports_, row, 4, orDash(text(port, "program")));
        ++row;
    }
}

// ============================================================================ Security

SecurityPage::SecurityPage(ApiClient *api, QWidget *parent)
    : ViewerPage(api, QObject::tr("Security"), parent)
{
    auto *top = new QHBoxLayout();
    period_ = periodChoice(this, {{QObject::tr("Last 24 hours"), 1}, {QObject::tr("Last 7 days"), 7},
                                  {QObject::tr("Last 30 days"), 30}}, 1);
    connect(period_, &QComboBox::activated, this, [this]() { reload(); });
    totals_ = new QLabel(this);
    totals_->setObjectName(QStringLiteral("summaryLabel"));
    top->addWidget(totals_, 1);
    top->addWidget(period_);
    body()->addLayout(top);

    servers_ = makeTable({QObject::tr("Server"), QObject::tr("State"), QObject::tr("Critical"), QObject::tr("High"),
                          QObject::tr("Medium"), QObject::tr("All events"), QObject::tr("Last alarm"),
                          QObject::tr("Open ports"), QObject::tr("Monitoring modules")}, this);
    connect(servers_, &QTableWidget::cellDoubleClicked, this, [this](int row, int)
            {
                if (auto *item = servers_->item(row, 0))
                    emit serverChosen(item->data(Qt::UserRole).toString());
            });
    body()->addWidget(servers_, 1);
    body()->addWidget(new QLabel(QObject::tr("Serious warnings"), this));
    warnings_ = makeTable({QObject::tr("Time"), QObject::tr("Severity"), QObject::tr("Server"), QObject::tr("Event")},
                          this);
    body()->addWidget(warnings_, 1);
}

void SecurityPage::reload()
{
    get(QStringLiteral("/api/v1/viewer/security?days=%1").arg(period_->currentData().toInt()),
        [this](const QJsonObject &answer) { showState(answer); });
}

void SecurityPage::showState(const QJsonObject &answer)
{
    const QJsonObject totals = answer.value(QStringLiteral("totals")).toObject();
    QString summary = QObject::tr("Critical: %1   High: %2   Medium: %3   All events: %4")
                          .arg(totals.value(QStringLiteral("critical")).toInt())
                          .arg(totals.value(QStringLiteral("high")).toInt())
                          .arg(totals.value(QStringLiteral("medium")).toInt())
                          .arg(totals.value(QStringLiteral("events")).toInt());
    if (!answer.value(QStringLiteral("vulnerabilities")).toObject().value(QStringLiteral("available")).toBool())
        summary += QObject::tr("\nVulnerability scanning: no such module yet.");
    totals_->setText(summary);

    const QJsonArray servers = answer.value(QStringLiteral("servers")).toArray();
    servers_->setSortingEnabled(false);
    servers_->setRowCount(int(servers.size()));
    int row = 0;
    for (const QJsonValue &value : servers)
    {
        const QJsonObject server = value.toObject();
        const QString state = text(server, "state");
        setCell(servers_, row, 0, text(server, "name"), text(server, "server_id"));
        setCell(servers_, row, 1, state == QLatin1String("critical") ? QObject::tr("critical")
                                  : state == QLatin1String("warning") ? QObject::tr("warning") : QObject::tr("ok"));
        setCell(servers_, row, 2, text(server, "critical"));
        setCell(servers_, row, 3, text(server, "high"));
        setCell(servers_, row, 4, text(server, "medium"));
        setCell(servers_, row, 5, text(server, "events"));
        setCell(servers_, row, 6, lastSeen(server.value(QStringLiteral("last_alarm_at"))));
        setCell(servers_, row, 7, server.value(QStringLiteral("open_ports")).isDouble()
                                      ? text(server, "open_ports") : QObject::tr("not visible"));
        setCell(servers_, row, 8, moduleList(server.value(QStringLiteral("modules")).toArray()));
        ++row;
    }
    servers_->setSortingEnabled(true);

    const QJsonArray warnings = answer.value(QStringLiteral("warnings")).toArray();
    warnings_->setRowCount(int(warnings.size()));
    row = 0;
    for (const QJsonValue &value : warnings)
    {
        const QJsonObject event = value.toObject();
        setCell(warnings_, row, 0, lastSeen(event.value(QStringLiteral("created_at"))));
        setCell(warnings_, row, 1, text(event, "severity"));
        setCell(warnings_, row, 2, orDash(event.value(QStringLiteral("details")).toObject()
                                              .value(QStringLiteral("server")).toString()));
        setCell(warnings_, row, 3, orDash(text(event, "description")));
        ++row;
    }
}

// ============================================================================ Agents

AgentsPage::AgentsPage(ApiClient *api, QWidget *parent)
    : ViewerPage(api, QObject::tr("Agents"), parent)
{
    published_ = new QLabel(this);
    published_->setObjectName(QStringLiteral("summaryLabel"));
    body()->addWidget(published_);
    table_ = makeTable({QObject::tr("Server"), QObject::tr("State"), QObject::tr("Version"),
                        QObject::tr("Update"), QObject::tr("Last heartbeat"), QObject::tr("Last telemetry"),
                        QObject::tr("Last error"), QObject::tr("Modules")}, this);
    connect(table_, &QTableWidget::cellDoubleClicked, this, [this](int row, int)
            {
                if (auto *item = table_->item(row, 0))
                    emit serverChosen(item->data(Qt::UserRole).toString());
            });
    body()->addWidget(table_, 1);
}

void AgentsPage::reload()
{
    get(QStringLiteral("/api/v1/viewer/agents"), [this](const QJsonObject &answer) { showAgents(answer); });
}

void AgentsPage::showAgents(const QJsonObject &answer)
{
    const QString published = text(answer, "published_version");
    published_->setText(QObject::tr("Published agent version: %1")
                            .arg(published.isEmpty() ? QObject::tr("unknown") : published));
    const QJsonArray agents = answer.value(QStringLiteral("agents")).toArray();
    table_->setSortingEnabled(false);
    table_->setRowCount(int(agents.size()));
    int row = 0;
    for (const QJsonValue &value : agents)
    {
        const QJsonObject agent = value.toObject();
        const QJsonValue update = agent.value(QStringLiteral("update_available"));
        setCell(table_, row, 0, text(agent, "server"), text(agent, "server_id"));
        setCell(table_, row, 1, agentState(agent));
        setCell(table_, row, 2, orDash(text(agent, "version")));
        setCell(table_, row, 3, update.isBool() ? (update.toBool() ? QObject::tr("available") : QObject::tr("latest"))
                                                : QObject::tr("unknown"));
        setCell(table_, row, 4, lastSeen(agent.value(QStringLiteral("last_heartbeat_at"))));
        setCell(table_, row, 5, lastSeen(agent.value(QStringLiteral("last_telemetry_at"))));
        setCell(table_, row, 6, orDash(text(agent, "last_error")));
        setCell(table_, row, 7, moduleList(agent.value(QStringLiteral("modules")).toArray()));
        ++row;
    }
    table_->setSortingEnabled(true);
}

// ============================================================================ Updates

UpdatesPage::UpdatesPage(ApiClient *api, QWidget *parent)
    : ViewerPage(api, QObject::tr("Updates"), parent)
{
    published_ = new QLabel(this);
    published_->setObjectName(QStringLiteral("summaryLabel"));
    published_->setWordWrap(true);
    body()->addWidget(published_);
    body()->addWidget(new QLabel(QObject::tr("Installed versions"), this));
    versions_ = makeTable({QObject::tr("Version"), QObject::tr("Agents"), QObject::tr("Update")}, this);
    body()->addWidget(versions_, 1);
    body()->addWidget(new QLabel(QObject::tr("History of updates (last 90 days)"), this));
    history_ = makeTable({QObject::tr("Time"), QObject::tr("Server"), QObject::tr("From"), QObject::tr("To"),
                          QObject::tr("Result")}, this);
    body()->addWidget(history_, 2);
}

void UpdatesPage::reload()
{
    get(QStringLiteral("/api/v1/viewer/updates"), [this](const QJsonObject &answer) { showUpdates(answer); });
}

void UpdatesPage::showUpdates(const QJsonObject &answer)
{
    const QString published = text(answer, "published_version");
    published_->setText(QObject::tr("Published agent version: %1. Updates are installed by a Super Administrator.")
                            .arg(published.isEmpty() ? QObject::tr("unknown") : published));
    const QJsonArray versions = answer.value(QStringLiteral("versions")).toArray();
    versions_->setRowCount(int(versions.size()));
    int row = 0;
    for (const QJsonValue &value : versions)
    {
        const QJsonObject version = value.toObject();
        const QJsonValue update = version.value(QStringLiteral("update_available"));
        setCell(versions_, row, 0, orDash(text(version, "version")));
        setCell(versions_, row, 1, text(version, "agents"));
        setCell(versions_, row, 2, update.isBool() ? (update.toBool() ? QObject::tr("available") : QObject::tr("latest"))
                                                   : QObject::tr("unknown"));
        ++row;
    }
    const QJsonArray history = answer.value(QStringLiteral("history")).toArray();
    history_->setRowCount(int(history.size()));
    row = 0;
    for (const QJsonValue &value : history)
    {
        const QJsonObject item = value.toObject();
        setCell(history_, row, 0, lastSeen(item.value(QStringLiteral("at"))));
        setCell(history_, row, 1, text(item, "server"), text(item, "server_id"));
        setCell(history_, row, 2, orDash(text(item, "from")));
        setCell(history_, row, 3, orDash(text(item, "to")));
        setCell(history_, row, 4, text(item, "result") == QLatin1String("updated") ? QObject::tr("updated")
                                                                                   : QObject::tr("older version"));
        ++row;
    }
    if (history.isEmpty())
        setStatus(QObject::tr("No agent changed its version in this period."));
}

// ============================================================================ Reports

ReportsPage::ReportsPage(ApiClient *api, QWidget *parent)
    : ViewerPage(api, QObject::tr("Reports"), parent)
{
    auto *top = new QHBoxLayout();
    totals_ = new QLabel(this);
    totals_->setObjectName(QStringLiteral("summaryLabel"));
    totals_->setWordWrap(true);
    period_ = periodChoice(this, {{QObject::tr("Last 7 days"), 7}, {QObject::tr("Last 30 days"), 30},
                                  {QObject::tr("Last 90 days"), 90}}, 0);
    connect(period_, &QComboBox::activated, this, [this]() { reload(); });
    top->addWidget(totals_, 1);
    top->addWidget(period_);
    body()->addLayout(top);
    networks_ = makeTable({QObject::tr("Data center"), QObject::tr("Network"), QObject::tr("Type"),
                           QObject::tr("Servers"), QObject::tr("Reporting"), QObject::tr("Silent"),
                           QObject::tr("Never reported"), QObject::tr("Events"), QObject::tr("Serious events")}, this);
    body()->addWidget(networks_, 2);
    body()->addWidget(new QLabel(QObject::tr("Silent servers"), this));
    silent_ = makeTable({QObject::tr("Server"), QObject::tr("Data center"), QObject::tr("Network"),
                         QObject::tr("Criticality"), QObject::tr("Last heartbeat")}, this);
    body()->addWidget(silent_, 1);
}

void ReportsPage::reload()
{
    get(QStringLiteral("/api/v1/reports/infrastructure?days=%1").arg(period_->currentData().toInt()),
        [this](const QJsonObject &answer) { showReport(answer); });
}

void ReportsPage::showReport(const QJsonObject &report)
{
    const QJsonObject totals = report.value(QStringLiteral("totals")).toObject();
    totals_->setText(QObject::tr("Servers: %1   With agent: %2   Reporting: %3   Silent: %4   Never: %5\n"
                                 "Events: %6   Serious events: %7")
                         .arg(totals.value(QStringLiteral("servers")).toInt())
                         .arg(totals.value(QStringLiteral("with_agent")).toInt())
                         .arg(totals.value(QStringLiteral("reporting")).toInt())
                         .arg(totals.value(QStringLiteral("silent")).toInt())
                         .arg(totals.value(QStringLiteral("never")).toInt())
                         .arg(totals.value(QStringLiteral("events")).toInt())
                         .arg(totals.value(QStringLiteral("serious_events")).toInt()));
    networks_->setRowCount(0);
    for (const QJsonValue &siteValue : report.value(QStringLiteral("sites")).toArray())
    {
        const QJsonObject site = siteValue.toObject();
        for (const QJsonValue &value : site.value(QStringLiteral("networks")).toArray())
        {
            const QJsonObject network = value.toObject();
            const int row = networks_->rowCount();
            networks_->insertRow(row);
            setCell(networks_, row, 0, text(site, "name"));
            setCell(networks_, row, 1, text(network, "name"));
            setCell(networks_, row, 2, orDash(text(network, "type")));
            setCell(networks_, row, 3, text(network, "servers"));
            setCell(networks_, row, 4, text(network, "reporting"));
            setCell(networks_, row, 5, text(network, "silent"));
            setCell(networks_, row, 6, text(network, "never"));
            setCell(networks_, row, 7, text(network, "events"));
            setCell(networks_, row, 8, text(network, "serious_events"));
        }
    }
    const QJsonArray silent = report.value(QStringLiteral("silent")).toArray();
    silent_->setRowCount(int(silent.size()));
    int row = 0;
    for (const QJsonValue &value : silent)
    {
        const QJsonObject server = value.toObject();
        setCell(silent_, row, 0, text(server, "server"));
        setCell(silent_, row, 1, orDash(text(server, "site")));
        setCell(silent_, row, 2, orDash(text(server, "network")));
        setCell(silent_, row, 3, orDash(text(server, "criticality")));
        setCell(silent_, row, 4, lastSeen(server.value(QStringLiteral("last_heartbeat_at"))));
        ++row;
    }
}

// ============================================================================ Profile

ProfilePage::ProfilePage(ApiClient *api, const QString &username, QWidget *parent)
    : ViewerPage(api, QObject::tr("Profile"), parent), username_(username)
{
    account_ = new QTreeWidget(this);
    account_->setColumnCount(2);
    account_->setHeaderLabels({QObject::tr("Property"), QObject::tr("Value")});
    account_->header()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    body()->addWidget(account_, 1);

    auto *buttons = new QHBoxLayout();
    auto *sessions = new QPushButton(QObject::tr("My sessions"), this);
    connect(sessions, &QPushButton::clicked, this, [this]()
            { SessionsView::open(api_, QStringLiteral("/api/v1/auth/sessions"), QObject::tr("My sessions"), this); });
    buttons->addWidget(new QLabel(QObject::tr("Language:"), this));
    buttons->addWidget(Language::createButton(this, true));
    buttons->addWidget(sessions);
    buttons->addStretch(1);
    body()->addLayout(buttons);
}

void ProfilePage::reload()
{
    get(QStringLiteral("/api/v1/auth/workspace"), [this](const QJsonObject &answer) { showWorkspace(answer); });
}

void ProfilePage::showWorkspace(const QJsonObject &answer)
{
    account_->clear();
    const QJsonObject user = answer.value(QStringLiteral("user")).toObject();
    auto *person = new QTreeWidgetItem(account_, {QObject::tr("Account")});
    addRow(person, QObject::tr("Login"), orDash(text(user, "username").isEmpty() ? username_ : text(user, "username")));
    addRow(person, QObject::tr("Name"), orDash(text(user, "display_name")));
    addRow(person, QObject::tr("E-mail"), orDash(text(user, "email")));
    addRow(person, QObject::tr("Access"), answer.value(QStringLiteral("read_only")).toBool()
                                              ? QObject::tr("read only") : QObject::tr("may change"));

    auto *roles = new QTreeWidgetItem(account_, {QObject::tr("Roles")});
    for (const QJsonValue &value : answer.value(QStringLiteral("roles")).toArray())
    {
        const QJsonObject role = value.toObject();
        const QString until = text(role, "expires_at");
        addRow(roles, text(role, "name"), until.isEmpty() ? QObject::tr("no end")
                                                          : QObject::tr("until %1").arg(lastSeen(QJsonValue(until))));
    }

    const QJsonObject scope = answer.value(QStringLiteral("scope")).toObject();
    auto *place = new QTreeWidgetItem(account_, {QObject::tr("Visible infrastructure")});
    if (scope.value(QStringLiteral("full")).toBool())
        addRow(place, QObject::tr("Scope"), QObject::tr("everything"));
    else
    {
        addRow(place, QObject::tr("Data centers"), text(scope, "data_centers"));
        addRow(place, QObject::tr("Networks"), text(scope, "networks"));
        addRow(place, QObject::tr("Servers"), text(scope, "servers"));
    }
    addRow(place, QObject::tr("Exceptions (deny)"), text(scope, "denied"));
    addRow(place, QObject::tr("Temporary bindings"), text(scope, "temporary"));
    account_->expandAll();
}
