#ifndef VIEWERWINDOW_H
#define VIEWERWINDOW_H

#include <QJsonArray>
#include <QJsonObject>
#include <QMainWindow>
#include <QString>

class QGridLayout;
class QLabel;
class QNetworkAccessManager;
class QNetworkReply;
class QPushButton;
class QTimer;
class QWidget;
class NotificationCenter;
class NotificationsView;

class ViewerWindow : public QMainWindow
{
    Q_OBJECT

public:
    explicit ViewerWindow(
        const QString &apiUrl,
        const QString &token,
        const QString &username,
        QWidget *parent = nullptr
        );

private:
    void setupUi();
    void applyStyle();

    void loadServers();
    void handleServersReply(QNetworkReply *reply);
    void showServers(const QJsonArray &servers);
    QWidget *createServerCard(const QJsonObject &server);
    void showStatus(const QString &text, bool isError);
    void stopRefresh();
    void startNotifications();
    void openNotifications(const QString &id = QString());

    QString m_apiUrl;
    QString m_token;
    QString m_username;
    QString m_certificateFingerprint;
    bool m_requestInProgress = false;

    QNetworkAccessManager *m_network = nullptr;
    QLabel *m_summaryLabel = nullptr;
    QLabel *m_statusLabel = nullptr;
    QPushButton *m_refreshButton = nullptr;
    QPushButton *m_notificationsButton = nullptr;
    NotificationCenter *m_notificationCenter = nullptr;
    NotificationsView *m_notificationsView = nullptr;
    QWidget *m_cardsContainer = nullptr;
    QGridLayout *m_cardsLayout = nullptr;
    QTimer *m_refreshTimer = nullptr;
};

#endif // VIEWERWINDOW_H