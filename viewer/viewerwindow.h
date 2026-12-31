#ifndef VIEWERWINDOW_H
#define VIEWERWINDOW_H

#include "common/apiclient.h"
#include "common/secureconfig.h"

#include <QHash>
#include <QJsonObject>
#include <QMainWindow>
#include <QString>
#include <QStringList>

class QLabel;
class QListWidget;
class QPushButton;
class QStackedWidget;
class QWidget;
class ConnectionMapView;
class EventsPage;
class MonitoringPage;
class NotificationCenter;
class NotificationsView;
class ServerDetailsPage;

// The window of a Viewer: observation of the infrastructure in the access of
// the account, never administration. Its own window, not MainWindow: it has no
// administrative tools at all. Sections (Central decides which, from the
// permissions: /api/v1/auth/workspace, "viewer_sections"):
// Overview, Servers, Server Details, Events, Monitoring, Security, Map, Agents,
// Updates, Reports, Profile.
class ViewerWindow : public QMainWindow
{
    Q_OBJECT

public:
    explicit ViewerWindow(const CentralConfig &config, const QString &username, QWidget *parent = nullptr);

    // Sections in the menu, in order (for the tests).
    QStringList sections() const;
    // Show only these sections (codes as Central sends them).
    void applySections(const QStringList &allowed);
    void openSection(const QString &code);

private:
    void setupUi();
    void addSection(const QString &code, const QString &title, QWidget *page);
    void loadWorkspace();
    void refresh();
    void applyStyle();
    void startNotifications();
    void openNotifications(const QString &id = QString());
    void openServer(const QString &publicId);

    CentralConfig m_config;
    QString m_username;
    ApiClient *m_api = nullptr;

    QLabel *m_subtitle = nullptr;
    QPushButton *m_refreshButton = nullptr;
    QPushButton *m_notificationsButton = nullptr;
    QListWidget *m_menu = nullptr;
    QStackedWidget *m_pages = nullptr;
    QHash<QString, QWidget *> m_byCode;
    NotificationCenter *m_notificationCenter = nullptr;
    NotificationsView *m_notificationsView = nullptr;
    ConnectionMapView *m_map = nullptr;
    ServerDetailsPage *m_details = nullptr;
    EventsPage *m_events = nullptr;
    MonitoringPage *m_monitoring = nullptr;
};

#endif // VIEWERWINDOW_H
