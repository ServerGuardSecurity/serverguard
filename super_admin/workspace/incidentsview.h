#ifndef INCIDENTSVIEW_H
#define INCIDENTSVIEW_H

#include "common/apiclient.h"

#include <QJsonObject>
#include <QStringList>
#include <QWidget>

class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QTreeWidget;

// Security incidents: the list, one incident with its history, and the steps
// of its life cycle. Buttons appear as Central allows them for this incident.
class IncidentsView : public QWidget
{
public:
    explicit IncidentsView(ApiClient* api, QWidget* parent = nullptr);

    void reload();

private:
    void buildUi();
    void showIncident(const QString& publicId);
    void renderDetails(const QJsonObject& answer);
    void create();
    void changeStatus();
    void assign();
    void comment();
    void editText(const QString& field, const QString& title);
    void changeSeverity();
    void send(const QByteArray& method, const QString& path, const QJsonObject& body, const QString& done);

    ApiClient* api_;
    QComboBox* statusFilter_ = nullptr;
    QComboBox* severityFilter_ = nullptr;
    QCheckBox* mineOnly_ = nullptr;
    QLineEdit* search_ = nullptr;
    QPushButton* createButton_ = nullptr;
    QTreeWidget* list_ = nullptr;
    QLabel* counts_ = nullptr;
    QLabel* status_ = nullptr;

    QLabel* title_ = nullptr;
    QPlainTextEdit* details_ = nullptr;
    QTreeWidget* history_ = nullptr;
    QPushButton* statusButton_ = nullptr;
    QPushButton* assignButton_ = nullptr;
    QPushButton* commentButton_ = nullptr;
    QPushButton* investigationButton_ = nullptr;
    QPushButton* recommendationsButton_ = nullptr;
    QPushButton* severityButton_ = nullptr;

    QString current_;
    QJsonObject shown_;
    QStringList types_;
};

#endif // INCIDENTSVIEW_H
