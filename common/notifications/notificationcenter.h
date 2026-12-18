#ifndef NOTIFICATIONCENTER_H
#define NOTIFICATIONCENTER_H

#include <QJsonArray>
#include <QObject>
#include <QString>

class ApiClient;
class QSystemTrayIcon;
class QTimer;
class QWidget;

// Shows push messages in the Windows tray while the program is running.
// Central decides what is pushed; every shown message is confirmed to it.
class NotificationCenter : public QObject
{
    Q_OBJECT

public:
    explicit NotificationCenter(
        QString apiBaseUrl,
        QString token,
        QString trustedCertificateFingerprint,
        QWidget* trayParent,
        QObject* parent = nullptr);

    void start();
    void stop();
    void refreshNow();

signals:
    void unreadCountChanged(int count);
    // The user clicked a tray message; empty when it stood for several.
    void openRequested(const QString& notificationId);

private:
    void poll();
    void showMessages(const QJsonArray& messages);

    ApiClient* api_ = nullptr;
    QTimer* timer_ = nullptr;
    QSystemTrayIcon* tray_ = nullptr;

    QString shownId_;
    QString lastError_;
    int unread_ = -1;
    bool requestInProgress_ = false;
    bool stopped_ = true;
};

#endif // NOTIFICATIONCENTER_H
