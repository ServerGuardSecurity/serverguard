#ifndef NOTIFICATIONCENTER_H
#define NOTIFICATIONCENTER_H

#include <QObject>
#include <QSet>
#include <QString>

class QNetworkAccessManager;
class QNetworkReply;
class QTimer;
class QSystemTrayIcon;
class QWidget;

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

    ~NotificationCenter() override;

    void start();
    void stop();
    void refreshNow();

signals:
    void unreadCountChanged(int count);

private slots:
    void poll();

private:
    void handleListReply(QNetworkReply* reply);
    void showBalloon(const QString& message, bool successfulLogin);

    QNetworkAccessManager* network_ = nullptr;
    QTimer* timer_ = nullptr;
    QSystemTrayIcon* tray_ = nullptr;

    QString apiBaseUrl_;
    QString token_;
    QString trustedCertificateFingerprint_;

    QSet<QString> seenPublicIds_;

    bool firstPollDone_ = false;
    bool requestInProgress_ = false;
};

#endif // NOTIFICATIONCENTER_H
