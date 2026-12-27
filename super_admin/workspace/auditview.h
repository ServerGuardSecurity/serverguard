#ifndef AUDITVIEW_H
#define AUDITVIEW_H

#include "common/apiclient.h"

#include <QJsonArray>
#include <QUrlQuery>
#include <QWidget>

class QCheckBox;
class QComboBox;
class QDateTimeEdit;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QTreeWidget;

// The audit log of Central: who did what, with which role, from where and
// with what result; the history of one object; export for a report.
// Reading only: Central gives no way to change a record.
class AuditView : public QWidget
{
public:
    explicit AuditView(ApiClient* api, QWidget* parent = nullptr);

    void reload();
    // Opens the history of one object (from another page).
    void showObject(const QString& type, const QString& publicId);

private:
    void buildUi();
    QUrlQuery filters() const;
    void render(const QJsonArray& records);
    void exportRecords();

    ApiClient* api_;
    QLineEdit* user_ = nullptr;
    QComboBox* role_ = nullptr;
    QLineEdit* action_ = nullptr;
    QComboBox* result_ = nullptr;
    QComboBox* objectType_ = nullptr;
    QLineEdit* objectId_ = nullptr;
    QLineEdit* ip_ = nullptr;
    QCheckBox* useSince_ = nullptr;
    QDateTimeEdit* since_ = nullptr;
    QCheckBox* useUntil_ = nullptr;
    QDateTimeEdit* until_ = nullptr;
    QTreeWidget* list_ = nullptr;
    QPlainTextEdit* details_ = nullptr;
    QPushButton* exportButton_ = nullptr;
    QPushButton* previous_ = nullptr;
    QPushButton* next_ = nullptr;
    QLabel* page_ = nullptr;
    QLabel* status_ = nullptr;
    QJsonArray records_;
    int pageNumber_ = 1;
    int total_ = 0;
    static constexpr int kPageSize = 200;
};

#endif // AUDITVIEW_H
