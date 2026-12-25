#ifndef VIEWERWINDOW_H
#define VIEWERWINDOW_H

#include "common/apiclient.h"
#include "common/secureconfig.h"

#include <QJsonArray>
#include <QJsonObject>
#include <QMainWindow>
#include <QString>

class QGridLayout;
class QLabel;
class QPushButton;
class QTabWidget;
class QTimer;
class QWidget;
class ConnectionMapView;
class InfrastructureView;
class NotificationCenter;
class NotificationsView;
class ResponsibleView;

class ViewerWindow : public QMainWindow
{
    Q_OBJECT

public:
    explicit ViewerWindow(
        const CentralConfig &config,
        const QString &username,
        QWidget *parent = nullptr
        );

private:
    void setupUi();
    QWidget *createServersTab();
    void createMapTab();
    void refresh();
    void applyStyle();

    void loadServers();
    void handleServers(const ApiClient::Response &response);
    void showServers(const QJsonArray &servers);
    QWidget *createServerCard(const QJsonObject &server);
    void showStatus(const QString &text, bool isError);
    void startNotifications();
    void openNotifications(const QString &id = QString());

    CentralConfig m_config;
    QString m_username;
    ApiClient *m_api = nullptr;
    bool m_requestInProgress = false;

    QLabel *m_summaryLabel = nullptr;
    QLabel *m_statusLabel = nullptr;
    QPushButton *m_refreshButton = nullptr;
    QPushButton *m_notificationsButton = nullptr;
    NotificationCenter *m_notificationCenter = nullptr;
    NotificationsView *m_notificationsView = nullptr;
    QWidget *m_cardsContainer = nullptr;
    QGridLayout *m_cardsLayout = nullptr;
    QTimer *m_refreshTimer = nullptr;
    QTabWidget *m_tabs = nullptr;
    ConnectionMapView *m_map = nullptr;
    InfrastructureView *m_infrastructure = nullptr;
    ResponsibleView *m_responsible = nullptr;
};

#endif // VIEWERWINDOW_H