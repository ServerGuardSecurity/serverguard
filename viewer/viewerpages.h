#ifndef VIEWERPAGES_H
#define VIEWERPAGES_H

#include "viewerpage.h"

#include <QJsonArray>
#include <QJsonObject>

class QComboBox;
class QLabel;
class QLineEdit;
class QTableWidget;
class QTreeWidget;

// The pages of the Viewer window (ViewerWindow). Each shows what
// /api/v1/viewer/... (and the reports) return for the access of the signed-in
// person, and offers nothing that changes anything.

// Overview: counts of the servers in the access, their security, the tree of
// data centers and who is responsible.
class OverviewPage final : public ViewerPage
{
    Q_OBJECT
public:
    OverviewPage(ApiClient *api, bool security, QWidget *parent = nullptr);
    void reload() override;
    void showSummary(const QJsonObject &servers, const QJsonObject &security);

private:
    bool security_ = false;
    QLabel *servers_ = nullptr;
    QLabel *agents_ = nullptr;
    QLabel *alarms_ = nullptr;
};

// Servers: every server in the access, filterable; a double click opens its details.
class ServersPage final : public ViewerPage
{
    Q_OBJECT
public:
    explicit ServersPage(ApiClient *api, QWidget *parent = nullptr);
    void reload() override;
    void showServers(const QJsonArray &servers);

private:
    void applyFilter();
    QLineEdit *filter_ = nullptr;
    QTableWidget *table_ = nullptr;
};

// Server details: place, system, agent and its modules, open ports.
class ServerDetailsPage final : public ViewerPage
{
    Q_OBJECT
public:
    explicit ServerDetailsPage(ApiClient *api, QWidget *parent = nullptr);
    void reload() override;
    void showServer(const QString &publicId);
    void showDetails(const QJsonObject &server);

signals:
    void eventsRequested(const QString &publicId);
    void monitoringRequested(const QString &publicId);

private:
    void loadList();
    QString current_;
    QComboBox *choice_ = nullptr;
    QTreeWidget *details_ = nullptr;
    QTableWidget *ports_ = nullptr;
    QLabel *portsNote_ = nullptr;
};

// Security: per server the events by severity, problems of the monitoring
// modules, open ports; the latest serious warnings.
class SecurityPage final : public ViewerPage
{
    Q_OBJECT
public:
    explicit SecurityPage(ApiClient *api, QWidget *parent = nullptr);
    void reload() override;
    void showState(const QJsonObject &answer);

private:
    QComboBox *period_ = nullptr;
    QLabel *totals_ = nullptr;
    QTableWidget *servers_ = nullptr;
    QTableWidget *warnings_ = nullptr;
};

// Agents: version, connection and modules of each agent.
class AgentsPage final : public ViewerPage
{
    Q_OBJECT
public:
    explicit AgentsPage(ApiClient *api, QWidget *parent = nullptr);
    void reload() override;
    void showAgents(const QJsonObject &answer);

private:
    QLabel *published_ = nullptr;
    QTableWidget *table_ = nullptr;
};

// Updates: the installed versions, the published one and when agents changed version.
class UpdatesPage final : public ViewerPage
{
    Q_OBJECT
public:
    explicit UpdatesPage(ApiClient *api, QWidget *parent = nullptr);
    void reload() override;
    void showUpdates(const QJsonObject &answer);

private:
    QLabel *published_ = nullptr;
    QTableWidget *versions_ = nullptr;
    QTableWidget *history_ = nullptr;
};

// Reports: the infrastructure report of Central for the servers in the access.
class ReportsPage final : public ViewerPage
{
    Q_OBJECT
public:
    explicit ReportsPage(ApiClient *api, QWidget *parent = nullptr);
    void reload() override;
    void showReport(const QJsonObject &report);

private:
    QComboBox *period_ = nullptr;
    QLabel *totals_ = nullptr;
    QTableWidget *networks_ = nullptr;
    QTableWidget *silent_ = nullptr;
};

// Profile: the own account, roles, access and the settings of this program.
class ProfilePage final : public ViewerPage
{
    Q_OBJECT
public:
    ProfilePage(ApiClient *api, const QString &username, QWidget *parent = nullptr);
    void reload() override;
    void showWorkspace(const QJsonObject &answer);

private:
    QString username_;
    QTreeWidget *account_ = nullptr;
};

#endif // VIEWERPAGES_H
