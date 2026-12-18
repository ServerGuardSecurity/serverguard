#ifndef EVENTSVIEW_H
#define EVENTSVIEW_H

#include <QByteArray>
#include <QJsonObject>
#include <QNetworkAccessManager>
#include <QPointer>
#include <QString>
#include <QVector>
#include <QWidget>

class QComboBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QTreeWidget;
class QNetworkReply;
class QTimer;

class EventsView : public QWidget
{
    Q_OBJECT

public:
    explicit EventsView(
        const QString& apiBaseUrl,
        const QString& token,
        const QString& trustedCertificateFingerprint,
        QWidget* parent = nullptr);

    ~EventsView() override;

    void reload();
    void stop();

private:
    void buildUi();
    void applyStyle();
    void loadPage();
    void handleReply(QNetworkReply* reply);
    void parseReply(const QByteArray& body, int httpStatus);
    void renderEvents();
    void applyFilters();
    void onSelectionChanged();
    void exportCsv();
    void previousPage();
    void nextPage();
    void updatePagination();
    void setStatus(const QString& message, bool isError = false);

    QString apiBaseUrl_;
    QString token_;
    QString trustedCertificateFingerprint_;

    QNetworkAccessManager* network_ = nullptr;
    QPointer<QNetworkReply> activeReply_;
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
};

#endif // EVENTSVIEW_H
