#include "scopetree.h"

#include "common/apiclient.h"
#include "common/uistrings.h"

#include <QHash>
#include <QHeaderView>
#include <QObject>
#include <QPointer>

namespace
{
constexpr int ScopeRole = Qt::UserRole;
constexpr int IdRole = Qt::UserRole + 1;

QTreeWidgetItem* makeItem(const QString& scope, const QJsonObject& object, const QString& name)
{
    auto* item = new QTreeWidgetItem({name, ScopeTree::scopeName(scope)});
    item->setData(0, ScopeRole, scope);
    item->setData(0, IdRole, object.value("public_id"_s).toString());
    // No automatic tristate: checking every child must not check the parent, which
    // would give access to objects added later as well.
    item->setFlags((item->flags() | Qt::ItemIsUserCheckable) & ~Qt::ItemIsAutoTristate);
    item->setCheckState(0, Qt::Unchecked);
    return item;
}

}

namespace
{
// A checked node stands for everything below it: the children are shown greyed.
void markCovered(QTreeWidgetItem* item, bool covered)
{
    for (int index = 0; index < item->childCount(); ++index)
    {
        QTreeWidgetItem* child = item->child(index);
        child->setDisabled(covered);
        markCovered(child, covered || child->checkState(0) == Qt::Checked);
    }
}
}

ScopeTree::ScopeTree(QWidget* parent) : QTreeWidget(parent)
{
    connect(this, &QTreeWidget::itemChanged, this, [](QTreeWidgetItem* item, int column)
            {
                if (column == 0)
                    markCovered(item, item->checkState(0) == Qt::Checked);
            });
    setHeaderLabels({QObject::tr("Object"), QObject::tr("Level")});
    header()->setSectionResizeMode(0, QHeaderView::Stretch);
    header()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    setUniformRowHeights(true);
}

QString ScopeTree::scopeName(const QString& scope)
{
    if (scope == "global"_s)
        return QObject::tr("Everything");
    if (scope == "organization"_s)
        return QObject::tr("Organization");
    if (scope == "data_center"_s)
        return QObject::tr("Data center");
    if (scope == "network_zone"_s)
        return QObject::tr("Network zone");
    if (scope == "subnet"_s)
        return QObject::tr("Subnet");
    if (scope == "server_group"_s)
        return QObject::tr("Server group");
    if (scope == "server"_s)
        return QObject::tr("Server");
    if (scope == "database_instance"_s)
        return QObject::tr("Database server");
    if (scope == "database"_s)
        return QObject::tr("Database");
    if (scope == "database_schema"_s)
        return QObject::tr("Database schema");
    return scope;
}

void ScopeTree::fetch(ApiClient* api, const std::function<void(bool, const QString&)>& done)
{
    QPointer<ScopeTree> self(this);
    api->request("GET", "/api/v1/infrastructure/catalog"_s, [self, api, done](const ApiClient::Response& catalog)
                 {
                     if (!self)
                         return;
                     if (!catalog.ok)
                     {
                         if (done)
                             done(false, catalog.error);
                         return;
                     }
                     api->request("GET", "/api/v1/infrastructure/servers"_s,
                                  [self, done, object = catalog.object](const ApiClient::Response& servers)
                                  {
                                      if (!self)
                                          return;
                                      if (servers.ok)
                                          self->fill(object, servers.object.value("servers"_s).toArray());
                                      if (done)
                                          done(servers.ok, servers.error);
                                  });
                 });
}

void ScopeTree::fill(const QJsonObject& catalog, const QJsonArray& servers)
{
    clear();
    QHash<qint64, QTreeWidgetItem*> centers, zones, groups;
    for (const auto& value : catalog.value("data_centers"_s).toArray())
    {
        const QJsonObject dc = value.toObject();
        QTreeWidgetItem* item = makeItem("data_center"_s, dc, dc.value("name"_s).toString());
        addTopLevelItem(item);
        centers.insert(dc.value("id"_s).toInteger(), item);
    }
    for (const auto& value : catalog.value("networks"_s).toArray())
    {
        const QJsonObject zone = value.toObject();
        QTreeWidgetItem* parentItem = centers.value(zone.value("data_center_id"_s).toInteger());
        if (!parentItem)
            continue;
        QTreeWidgetItem* item = makeItem("network_zone"_s, zone, zone.value("name"_s).toString());
        parentItem->addChild(item);
        zones.insert(zone.value("id"_s).toInteger(), item);
    }
    for (const auto& value : catalog.value("server_groups"_s).toArray())
    {
        const QJsonObject group = value.toObject();
        QTreeWidgetItem* parentItem = zones.value(group.value("network_zone_id"_s).toInteger());
        if (!parentItem)
            continue;
        QTreeWidgetItem* item = makeItem("server_group"_s, group, group.value("name"_s).toString());
        parentItem->addChild(item);
        groups.insert(group.value("id"_s).toInteger(), item);
    }
    for (const auto& value : servers)
    {
        const QJsonObject server = value.toObject();
        QTreeWidgetItem* parentItem = groups.value(server.value("server_group_id"_s).toInteger());
        if (!parentItem)
            parentItem = zones.value(server.value("network_zone_id"_s).toInteger());
        if (!parentItem)
            parentItem = centers.value(server.value("data_center_id"_s).toInteger());
        QTreeWidgetItem* item = makeItem("server"_s, server, server.value("name"_s).toString());
        if (parentItem)
            parentItem->addChild(item);
        else
            addTopLevelItem(item);
    }
    expandToDepth(1);
}

void ScopeTree::collect(QTreeWidgetItem* item, QList<Node>& nodes) const
{
    if (item->checkState(0) == Qt::Checked)
    {
        nodes << Node{item->data(0, ScopeRole).toString(), item->data(0, IdRole).toString(), item->text(0)};
        return;  // the node stands for its children
    }
    for (int index = 0; index < item->childCount(); ++index)
        collect(item->child(index), nodes);
}

QList<ScopeTree::Node> ScopeTree::checkedNodes() const
{
    QList<Node> nodes;
    for (int index = 0; index < topLevelItemCount(); ++index)
        collect(topLevelItem(index), nodes);
    return nodes;
}

void ScopeTree::setChecked(const QList<Node>& nodes)
{
    clearChecks();
    QTreeWidgetItemIterator iterator(this);
    for (; *iterator; ++iterator)
        for (const Node& node : nodes)
            if ((*iterator)->data(0, IdRole).toString() == node.publicId
                && (*iterator)->data(0, ScopeRole).toString() == node.scope)
                (*iterator)->setCheckState(0, Qt::Checked);
}

void ScopeTree::clearChecks()
{
    QTreeWidgetItemIterator iterator(this);
    for (; *iterator; ++iterator)
        (*iterator)->setCheckState(0, Qt::Unchecked);
}
