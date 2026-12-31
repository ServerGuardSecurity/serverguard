#ifndef EVENTSPAGE_H
#define EVENTSPAGE_H

#include "viewerpage.h"

#include <QJsonArray>
#include <QJsonObject>

class QComboBox;
class QDateTimeEdit;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QTableWidget;

// Events and logs of the servers in the access (/api/v1/viewer/events): filters
// by server, category, severity, agent source, period or dates; pages; the full
// event below the list. Nothing to acknowledge, change or delete.
class EventsPage final : public ViewerPage
{
    Q_OBJECT

public:
    explicit EventsPage(ApiClient *api, QWidget *parent = nullptr);

    void reload() override;
    void showServer(const QString &publicId);  // the events of one server
    void showEvents(const QJsonObject &answer);
    void showEvent(const QJsonObject &event);
    // The query of the present filters (for the tests).
    QString query() const;

private:
    void loadServers();
    void openSelected();

    QComboBox *server_ = nullptr;
    QComboBox *category_ = nullptr;
    QComboBox *severity_ = nullptr;
    QComboBox *source_ = nullptr;
    QComboBox *period_ = nullptr;
    QDateTimeEdit *from_ = nullptr;
    QDateTimeEdit *to_ = nullptr;
    QLineEdit *search_ = nullptr;
    QTableWidget *table_ = nullptr;
    QPlainTextEdit *details_ = nullptr;
    QPushButton *previous_ = nullptr;
    QPushButton *next_ = nullptr;
    QLabel *pageLabel_ = nullptr;
    QString wanted_;  // a server asked for before the list of servers arrived
    int page_ = 1;
    int pages_ = 1;
    bool serversLoaded_ = false;
};

#endif // EVENTSPAGE_H
