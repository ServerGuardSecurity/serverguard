#ifndef NOTIFICATIONSVIEW_H
#define NOTIFICATIONSVIEW_H

#include <QDialog>
#include <QJsonArray>
#include <QJsonObject>
#include <QString>

class ApiClient;
class QCheckBox;
class QComboBox;
class QLabel;
class QListWidget;
class QPushButton;
class QTextBrowser;

// The notification center: list with filters, details, confirmation.
class NotificationsView : public QDialog
{
    Q_OBJECT

public:
    explicit NotificationsView(
        QString apiBaseUrl,
        QString trustedFingerprints,
        QWidget* parent = nullptr);

    // For a role that only looks: Central would refuse the confirmation.
    void hideConfirmation();
    void reload();
    void openNotification(const QString& id);

    // Used by reload(); public so that the window can be tested without Central.
    void showPage(const QJsonObject& page, bool append);
    void showDetails(const QJsonObject& notification);

signals:
    void notificationsChanged();

private:
    void load(bool append);
    void loadServers();
    void loadDetails(const QString& id);
    void loadDeliveries();
    void change(const QString& action, const QString& id = QString());
    QString selectedId() const;
    void updateButtons();

    ApiClient* api_ = nullptr;

    QJsonArray items_;
    QJsonObject details_;
    QString wantedId_;
    int generation_ = 0;

    QComboBox* levelFilter_ = nullptr;
    QComboBox* categoryFilter_ = nullptr;
    QComboBox* serverFilter_ = nullptr;
    QComboBox* timeFilter_ = nullptr;
    QCheckBox* unreadFilter_ = nullptr;
    QLabel* statusLabel_ = nullptr;
    QListWidget* list_ = nullptr;
    QPushButton* moreButton_ = nullptr;
    QTextBrowser* detailsText_ = nullptr;
    QPushButton* acknowledgeButton_ = nullptr;
    QPushButton* readButton_ = nullptr;
    QPushButton* readAllButton_ = nullptr;
    QPushButton* historyButton_ = nullptr;
};

#endif // NOTIFICATIONSVIEW_H
