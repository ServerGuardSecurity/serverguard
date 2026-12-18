#ifndef MAINWINDOW_H
#define MAINWINDOW_H

#include "common/serverdata.h"

#include <QMainWindow>
#include <QString>
#include <QtGlobal>

#include <functional>

class QEvent;
class QPushButton;
class QTreeWidget;
class QTreeWidgetItem;
class AdministratorManager;
class DashboardView;
class EventsView;
class InfrastructureManager;
class MainServerDialog;
class NotificationCenter;
class NotificationsView;
class OverviewController;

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
        const QString& serverHost,
        unsigned int serverPort,
        const QString& serverUsername,
        const QString& serverPassword,
        const QString& username,
        const QString& token,
        QWidget* parent = nullptr
        );

    ~MainWindow() override;

    const QString& getToken() const { return token; }
    const QString& getApiBaseUrl() const { return apiBaseUrl; }
    const QString& getTrustedCertificateFingerprint() const
    {
        return trustedCertificateFingerprint;
    }

signals:
    void logoutRequested();

private slots:
    void downloadApi();

    void onServerDoubleClicked(QTreeWidgetItem* item, int column);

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
    void showError(const QString& message);
    void updateNotificationsButton(int unreadCount);

    bool uploadApplication(QString& errorMessage);
    bool executeRemoteDeployment(QString& output, QString& errorMessage);

    bool testSshConnection(
        const QString& host,
        unsigned int port,
        const QString& user,
        const QString& password,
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

    QString username;
    QString token;
    QString apiBaseUrl;
    QString trustedCertificateFingerprint;

    QString sshHost;
    unsigned int sshPort = 22;
    QString sshUsername;
    QString sshPassword;

    QTreeWidget* infrastructureTree = nullptr;
    QTreeWidgetItem* lastSelectedInfrastructureItem = nullptr;
};

#endif // MAINWINDOW_H