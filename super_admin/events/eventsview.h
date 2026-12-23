#ifndef EVENTSVIEW_H
#define EVENTSVIEW_H

#include "common/apiclient.h"

#include <QJsonObject>
#include <QString>
#include <QVector>
#include <QWidget>

class QComboBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QTreeWidget;
class QTimer;

class EventsView : public QWidget
{
    Q_OBJECT

public:
    explicit EventsView(
        const QString& apiBaseUrl,
        const QString& trustedFingerprints,
        QWidget* parent = nullptr);

    ~EventsView() override;

    void reload();
    void stop();

private:
    void buildUi();
    void applyStyle();
    void loadPage();
    void handleResponse(const ApiClient::Response& response);
    void renderEvents();
    void applyFilters();
    void onSelectionChanged();
    void exportCsv();
    void previousPage();
    void nextPage();
    void updatePagination();
    void setStatus(const QString& message, bool isError = false);

    ApiClient* api_ = nullptr;
    QTimer* autoRefreshTimer_ = nullptr;

    QLineEdit* searchEdit_ = nullptr;
    QComboBox* categoryFilter_ = nullptr;
    QComboBox* levelFilter_ = nullptr;
    QComboBox* resultFilter_ = nullptr;

    QTreeWidget* eventsTree_ = nullptr;
    QPlainTextEdit* detailsText_ = nullptr;

    QLabel* statusLabel_ = nullptr;
    QLabel* countLabel_ = nullptr;
    QLabel* pageLabel_ = nullptr;

    QPushButton* refreshButton_ = nullptr;
    QPushButton* exportButton_ = nullptr;
    QPushButton* previousButton_ = nullptr;
    QPushButton* nextButton_ = nullptr;

    QVector<QJsonObject> pageEvents_;
    QVector<QJsonObject> displayedEvents_;

    int currentPage_ = 1;
    int pageSize_ = 100;
    int totalEvents_ = 0;
    int totalPages_ = 1;

    bool isLoading_ = false;
    bool stopped_ = false;
};

#endif // EVENTSVIEW_H
