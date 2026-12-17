
#ifndef NOTIFICATIONSVIEW_H
#define NOTIFICATIONSVIEW_H

#include <QDialog>
#include <QJsonDocument>
#include <QString>

#include <functional>

class QLabel;
class QListWidget;
class QListWidgetItem;
class QPushButton;
class QWidget;
class QHBoxLayout;
class QFormLayout;

class QNetworkAccessManager;

class NotificationsView : public QDialog
{
    Q_OBJECT

public:
    explicit NotificationsView(
        QString apiBaseUrl,
        QString token,
        QString trustedCertificateFingerprint,
        QWidget* parent = nullptr
        );

signals:
    void notificationsChanged();

public slots:
    void reload();

private slots:
    void markSelectedRead();
    void markAllRead();
    void showSelectedDetails();

private:
    void sendGet(
        const QString& path,
        const std::function<void(const QJsonDocument&)>& onDone
        );

    void sendPost(
        const QString& path,
        const std::function<void(bool)>& onDone
        );

    void populate(const QJsonDocument& document);

    void hideDetails();

    void clearDetails();

    void addDetailRow(
        const QString& title,
        const QString& value
        );

    QNetworkAccessManager* network_ = nullptr;

    QString apiBaseUrl_;
    QString token_;
    QString trustedCertificateFingerprint_;

    QListWidget* list_ = nullptr;

    QLabel* statusLabel_ = nullptr;
    QLabel* detailsTitle_ = nullptr;
    QLabel* detailsSubtitle_ = nullptr;

    QWidget* detailsPanel_ = nullptr;
    QWidget* detailsFieldsWidget_ = nullptr;

    QFormLayout* detailsFormLayout_ = nullptr;
    QHBoxLayout* contentLayout_ = nullptr;

    QPushButton* refreshButton_ = nullptr;
    QPushButton* markReadButton_ = nullptr;
    QPushButton* markAllReadButton_ = nullptr;
    QPushButton* closeButton_ = nullptr;

    bool expanded_ = false;
};

#endif // NOTIFICATIONSVIEW_H
