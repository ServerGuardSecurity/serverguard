#ifndef INFRASTRUCTUREVIEW_H
#define INFRASTRUCTUREVIEW_H

#include "common/apiclient.h"

#include <QJsonArray>
#include <QJsonObject>
#include <QSet>
#include <QString>
#include <QWidget>

class QLabel;
class QTimer;
class QTreeWidget;
class QTreeWidgetItem;

// The "Data centers" tab: data center -> network -> server group -> server,
// with the state of every server. Read only; requested while the tab is visible.
class InfrastructureView final : public QWidget
{
    Q_OBJECT

public:
    explicit InfrastructureView(ApiClient *api, QWidget *parent = nullptr);

    void reload();
    // catalog: answer of /infrastructure/catalog; servers: the places of the
    // servers; states: their working state, matched by public_id.
    void showTree(const QJsonObject &catalog, const QJsonArray &servers, const QJsonArray &states);

protected:
    void showEvent(QShowEvent *event) override;
    void hideEvent(QHideEvent *event) override;

private:
    void fail(const QString &message);

    ApiClient *api_ = nullptr;
    QTreeWidget *tree_ = nullptr;
    QLabel *statusLabel_ = nullptr;
    QTimer *timer_ = nullptr;
    QSet<QString> collapsed_;  // stays collapsed after a refresh
    bool loading_ = false;
};

#endif // INFRASTRUCTUREVIEW_H
