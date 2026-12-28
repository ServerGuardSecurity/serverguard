#ifndef MAINWINDOW_H
#define MAINWINDOW_H

#include "common/secureconfig.h"
#include "common/serverdata.h"
#include "common/sshaccess.h"
#include "common/workspace.h"
#include "super_admin/updates/programupdate.h"

#include <QJsonObject>
#include <QMainWindow>
#include <QHash>
#include <QString>
#include <QtGlobal>

#include <functional>

class QEvent;
class QLabel;
class QPushButton;
class QTabWidget;
class QTreeWidget;
class QTreeWidgetItem;
class AdministratorManager;
class ApiClient;
class DashboardView;
class EventsView;
class InfrastructureManager;
class MainServerDialog;
class NotificationCenter;
class NotificationsView;
class OverviewController;
class AuditView;
class IncidentsView;
class MaintenanceView;
class PoliciesView;
class ReportsView;
class RolesView;

class NavigationManager;
class SshSessionManager;

namespace Ui
{
class MainWindow;
}

class MainWindow : public QMainWindow
{
    Q_OBJECT

    friend class InfrastructureManager;

public:
    explicit MainWindow(
        const CentralConfig& config,
        const QString& username,
        const QString& sshHost,
        unsigned int sshPort,
        const QString& sshUsername,
        QWidget* parent = nullptr
        );

    ~MainWindow() override;

signals:
    void logoutRequested();

private slots:
    void lookForUpdate();
    void openUpdates();
    void updateCentral();
    std::function<bool(const QString&, QString&)> otherKeyFile(const QString& host, unsigned int port, const QString& user);

    void openServerItem(QTreeWidgetItem* item);

    void onInstallAgentRequested(
        const QString& publicId,
        const QString& managementIp,
        const QString& publicIp,
        const QString& managementUsername,
        unsigned int managementPort,
        const QString& enrollmentToken
        );

    void openMainServerDetails();
    void openManagedServerDetails(const ManagedServer& server);
    void openNotifications();
    void logout();

protected:
    bool eventFilter(QObject* watched, QEvent* event) override;

private:
    void setupUi();
    void applyStyle();
    void connectNavigation();
    // Sections of the roles: Security, Maintenance, Reports, Audit, and the
    // roles tab of Access. They are built once Central says what the
    // administrator may do (GET /api/v1/auth/workspace).
    void loadWorkspace();
    void applyWorkspace(const Workspace& workspace);
    QPushButton* addSection(const QString& objectName, const QString& text, QWidget* page);
    // Agent Relay v2: key on the server, certificate from Central (RelayView).
    void registerRelayOverSsh(const QJsonObject& server, bool newKey);
    void showAccessTime();
    void setupSettingsPage();
    void offerEmailSettings();
    void explainMissingEmail(const QString& reason);
    void showError(const QString& message);
    void updateNotificationsButton(int unreadCount);

    bool testSshConnection(
        const QString& host,
        unsigned int port,
        const QString& user,
        const SshAccess::Choice& access,
        QString& errorMessage
        );

    Ui::MainWindow* ui = nullptr;

    InfrastructureManager* infrastructureManager = nullptr;
    AdministratorManager* administratorManager = nullptr;
    OverviewController* overviewController = nullptr;
    DashboardView* dashboard_ = nullptr;
    EventsView* eventsView_ = nullptr;
    MainServerDialog* mainServerDialog_ = nullptr;
    NotificationCenter* notificationCenter_ = nullptr;
    NotificationsView* notificationsDialog_ = nullptr;
    QPushButton* notificationsButton_ = nullptr;
    QTabWidget* settingsTabs_ = nullptr;
    ApiClient* mailApi_ = nullptr;
    QLabel* emailNotice_ = nullptr;  // the Email tab while Central cannot serve it
    bool askingForEmail_ = false;

    QString username;
    QString apiBaseUrl;
    QString trustedFingerprints;

    QString sshHost;
    unsigned int sshPort = 22;
    QString sshUsername;

    ProgramUpdate::Release release_;  // what was found last

    QTreeWidget* infrastructureTree = nullptr;

    Workspace workspace_;
    NavigationManager* navigation_ = nullptr;
    SshSessionManager* sshSessions_ = nullptr;
    void setupNavigation(const QString& home);
    ApiClient* workspaceApi_ = nullptr;
    QLabel* accessTime_ = nullptr;
    QHash<QString, QPushButton*> sectionButtons_;  // section code -> button
};

#endif // MAINWINDOW_H