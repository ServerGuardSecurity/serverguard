#include "infrastructureview.h"
#include "viewerformat.h"

#include <QColor>
#include <QHash>
#include <QHeaderView>
#include <QLabel>
#include <QTime>
#include <QTimer>
#include <QTreeWidget>
#include <QVBoxLayout>

namespace
{

constexpr int REFRESH_INTERVAL_MS = 30000;
constexpr int KEY_ROLE = Qt::UserRole;

enum Column { Name, State, Address, Agent, LastSignal, ColumnCount };

const QColor GOOD(0x23, 0x7A, 0x4A);
const QColor BAD(0xB6, 0x42, 0x36);

struct Count
{
    int total = 0;
    int working = 0;
};

// Writes "working of total" into every node above the servers.
Count summarize(QTreeWidgetItem *item, const QHash<QTreeWidgetItem *, bool> &servers)
{
    const auto server = servers.constFind(item);
    if (server != servers.cend())
        return {1, server.value() ? 1 : 0};

    Count sum;
    for (int i = 0; i < item->childCount(); ++i)
    {
        const Count child = summarize(item->child(i), servers);
        sum.total += child.total;
        sum.working += child.working;
    }
    if (sum.total > 0)
    {
        item->setText(State, QObject::tr("Working: %1 of %2").arg(sum.working).arg(sum.total));
        item->setForeground(State, sum.working == sum.total ? GOOD : BAD);
    }
    return sum;
}

} // namespace

InfrastructureView::InfrastructureView(ApiClient *api, QWidget *parent)
    : QWidget(parent),
    api_(api)
{
    auto *layout = new QVBoxLayout(this);

    statusLabel_ = new QLabel(QObject::tr("Loading..."), this);
    statusLabel_->setWordWrap(true);
    layout->addWidget(statusLabel_);

    tree_ = new QTreeWidget(this);
    tree_->setColumnCount(ColumnCount);
    tree_->setHeaderLabels({QObject::tr("Name"), QObject::tr("State"),
                            QObject::tr("IP address"), QObject::tr("Agent"), QObject::tr("Last agent signal")});
    tree_->header()->setSectionResizeMode(QHeaderView::ResizeToContents);
    layout->addWidget(tree_, 1);

    connect(tree_, &QTreeWidget::itemCollapsed, this,
            [this](QTreeWidgetItem *item) { collapsed_.insert(item->data(Name, KEY_ROLE).toString()); });
    connect(tree_, &QTreeWidget::itemExpanded, this,
            [this](QTreeWidgetItem *item) { collapsed_.remove(item->data(Name, KEY_ROLE).toString()); });

    timer_ = new QTimer(this);
    timer_->setInterval(REFRESH_INTERVAL_MS);
    connect(timer_, &QTimer::timeout, this, &InfrastructureView::reload);
}

void InfrastructureView::showEvent(QShowEvent *event)
{
    QWidget::showEvent(event);
    reload();
    timer_->start();
}

void InfrastructureView::hideEvent(QHideEvent *event)
{
    timer_->stop();
    QWidget::hideEvent(event);
}

void InfrastructureView::reload()
{
    if (loading_)
        return;
    loading_ = true;

    // Three answers make one picture: it is drawn only when all have arrived.
    api_->request("GET", QStringLiteral("/api/v1/infrastructure/catalog"),
                  [this](const ApiClient::Response &catalog)
    {
        if (!catalog.ok)
            return fail(catalog.error);
        api_->request("GET", QStringLiteral("/api/v1/infrastructure/servers"),
                      [this, catalog](const ApiClient::Response &servers)
        {
            if (!servers.ok)
                return fail(servers.error);
            api_->request("GET", QStringLiteral("/api/v1/viewer/servers"),
                          [this, catalog, servers](const ApiClient::Response &states)
            {
                if (!states.ok)
                    return fail(states.error);
                loading_ = false;
                showTree(catalog.object, servers.object.value(QStringLiteral("servers")).toArray(),
                         states.object.value(QStringLiteral("servers")).toArray());
            });
        });
    });
}

void InfrastructureView::fail(const QString &message)
{
    loading_ = false;
    // The tree shows the last answer, not the present state.
    tree_->setEnabled(false);
    statusLabel_->setStyleSheet(QStringLiteral("color: #B64236;"));
    statusLabel_->setText(QObject::tr("Could not get the data: ") + message);
}

void InfrastructureView::showTree(const QJsonObject &catalog, const QJsonArray &servers, const QJsonArray &states)
{
    const QString selected = tree_->currentItem() ? tree_->currentItem()->data(Name, KEY_ROLE).toString() : QString();
    const QSignalBlocker blocker(tree_);
    tree_->clear();

    QList<QTreeWidgetItem *> all;
    const auto add = [this, &all](QTreeWidgetItem *parent, const QString &key, const QString &name)
    {
        auto *item = parent ? new QTreeWidgetItem(parent) : new QTreeWidgetItem(tree_);
        item->setData(Name, KEY_ROLE, key);
        item->setText(Name, name);
        all.append(item);
        return item;
    };
    // Adds the nodes of one level of the catalog below their parents.
    const auto level = [&catalog, &add](const QString &list, const QString &kind, const QString &parentField,
                                        const QHash<int, QTreeWidgetItem *> &parents)
    {
        QHash<int, QTreeWidgetItem *> items;
        for (const QJsonValue &value : catalog.value(list).toArray())
        {
            const QJsonObject node = value.toObject();
            items.insert(node.value(QStringLiteral("id")).toInt(),
                         add(parents.value(node.value(parentField).toInt()),
                             kind + node.value(QStringLiteral("public_id")).toString(),
                             node.value(QStringLiteral("name")).toString()));
        }
        return items;
    };
    const auto centers = level(QStringLiteral("data_centers"), QStringLiteral("dc:"), QString(), {});
    const auto networks = level(QStringLiteral("networks"), QStringLiteral("net:"),
                                QStringLiteral("data_center_id"), centers);
    const auto groups = level(QStringLiteral("server_groups"), QStringLiteral("group:"),
                              QStringLiteral("network_zone_id"), networks);

    QHash<QString, QJsonObject> stateById;
    for (const QJsonValue &value : states)
        stateById.insert(value.toObject().value(QStringLiteral("public_id")).toString(), value.toObject());

    QHash<QTreeWidgetItem *, bool> shownServers;
    for (const QJsonValue &value : servers)
    {
        const QJsonObject server = value.toObject();
        const QString id = server.value(QStringLiteral("public_id")).toString();

        // The closest node that is known: a server may have no group or network.
        QTreeWidgetItem *parent = groups.value(server.value(QStringLiteral("server_group_id")).toInt());
        if (!parent)
            parent = networks.value(server.value(QStringLiteral("network_zone_id")).toInt());
        if (!parent)
            parent = centers.value(server.value(QStringLiteral("data_center_id")).toInt());

        QTreeWidgetItem *item = add(parent, QStringLiteral("server:") + id,
                                    server.value(QStringLiteral("name")).toString());
        const QJsonObject state = stateById.value(id);
        const bool known = !state.isEmpty();
        const bool working = state.value(QStringLiteral("is_working")).toBool();
        item->setText(State, !known ? QObject::tr("state unknown")
                                    : working ? QObject::tr("WORKING") : QObject::tr("NOT WORKING"));
        if (known)
            item->setForeground(State, working ? GOOD : BAD);
        item->setText(Address, ViewerFormat::orDash(server.value(QStringLiteral("management_ip")).toString()));
        item->setText(Agent, ViewerFormat::orDash(state.value(QStringLiteral("agent_status")).toString()));
        item->setText(LastSignal, ViewerFormat::lastSeen(state.value(QStringLiteral("last_seen_at"))));
        shownServers.insert(item, working);
    }

    for (int i = 0; i < tree_->topLevelItemCount(); ++i)
        summarize(tree_->topLevelItem(i), shownServers);

    for (QTreeWidgetItem *item : std::as_const(all))
    {
        const QString key = item->data(Name, KEY_ROLE).toString();
        item->setExpanded(!collapsed_.contains(key));
        if (key == selected)
            tree_->setCurrentItem(item);
    }

    tree_->setEnabled(true);
    statusLabel_->setStyleSheet(QString());
    statusLabel_->setText(all.isEmpty()
                              ? QObject::tr("No servers are available for your account.")
                              : QObject::tr("Updated at %1").arg(QTime::currentTime().toString("HH:mm:ss")));
}
