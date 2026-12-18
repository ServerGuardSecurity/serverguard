#ifndef DASHBOARDVIEW_H
#define DASHBOARDVIEW_H

#include "common/connectionstate.h"
#include "common/serverdata.h"

#include <QList>
#include <QString>
#include <QWidget>

class QGridLayout;
class QLabel;
class QResizeEvent;
class ServerCard;

// Overview page: the central server in the middle, managed servers below as cards.
class DashboardView : public QWidget
{
    Q_OBJECT

public:
    explicit DashboardView(QWidget *parent = nullptr);

    void setMainServer(const MainServerSnapshot& snapshot);
    void setManagedServers(const QList<ManagedServer>& servers);
    void setConnection(ConnectionState state);
    void setStatus(const QString& message);

signals:
    void mainServerRequested();
    void managedServerDetailsRequested(const ManagedServer& server);
    void refreshRequested();

protected:
    void resizeEvent(QResizeEvent *event) override;

private:
    void rebuildManagedCards(const QList<ManagedServer>& servers);
    void layoutCards();

    QLabel *status_ = nullptr;
    QLabel *connection_ = nullptr;
    ServerCard *mainCard_ = nullptr;
    QWidget *gridHost_ = nullptr;
    QGridLayout *grid_ = nullptr;
    QLabel *emptyLabel_ = nullptr;

    QList<ServerCard *> managedCards_;
    QString signature_;   // what the managed cards were built from
};

#endif // DASHBOARDVIEW_H