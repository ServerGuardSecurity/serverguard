#ifndef DATABASESVIEW_H
#define DATABASESVIEW_H

#include "common/apiclient.h"

#include <QWidget>

#include <functional>

class QLabel;
class QPushButton;
class QTreeWidget;
class ServerChoice;

// Databases on servers (stage 10): database servers, databases and schemas the
// administrator may see (databases.view on each), and what they may do with
// them. Databases come into the list from the operation "List databases";
// queries, backups and restores run as operations (ServerOperationsDialog).
class DatabasesView : public QWidget
{
public:
    DatabasesView(ApiClient* api, bool canRegister, QWidget* parent = nullptr);
    void reload();
    // Opens the operations of a server (set by the main window).
    std::function<void(const QString& serverId, const QString& serverName)> openOperations;

private:
    void registerServer();

    ApiClient* api_;
    ServerChoice* servers_ = nullptr;
    QTreeWidget* tree_ = nullptr;
    QPushButton* registerButton_ = nullptr;
    QPushButton* operationsButton_ = nullptr;
    QLabel* status_ = nullptr;
};

#endif // DATABASESVIEW_H
