#ifndef SCOPETREE_H
#define SCOPETREE_H

#include <QJsonArray>
#include <QJsonObject>
#include <QList>
#include <QString>
#include <QTreeWidget>

#include <functional>

class ApiClient;

// The infrastructure the signed-in administrator sees (data centers, network
// zones, server groups, servers) as a tree with check boxes, for choosing the
// access of a role or the nodes of an exception. Checking a node means the
// node with everything below it: the children are then not listed.
class ScopeTree : public QTreeWidget
{
public:
    struct Node
    {
        QString scope;     // data_center, network_zone, server_group, server
        QString publicId;
        QString name;
    };

    explicit ScopeTree(QWidget* parent = nullptr);

    void fetch(ApiClient* api, const std::function<void(bool ok, const QString& error)>& done = {});
    // Builds the tree from GET /infrastructure/catalog and GET /infrastructure/servers.
    void fill(const QJsonObject& catalog, const QJsonArray& servers);

    // The highest checked nodes: a checked parent stands for its children.
    QList<Node> checkedNodes() const;
    void setChecked(const QList<Node>& nodes);
    void clearChecks();

    static QString scopeName(const QString& scope);

private:
    void collect(QTreeWidgetItem* item, QList<Node>& nodes) const;
};

#endif // SCOPETREE_H
