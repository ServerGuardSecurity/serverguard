#ifndef MAINTENANCEVIEW_H
#define MAINTENANCEVIEW_H

#include "common/apiclient.h"

#include <QDateTime>
#include <QJsonObject>
#include <QWidget>

class QCheckBox;
class QComboBox;
class QLabel;
class QPlainTextEdit;
class QPushButton;
class QTimer;
class QTreeWidget;

// Maintenance requests and tasks. Operators ask, administrators assign,
// support staff carry tasks out and report; the timer shows how long a
// temporary access still lasts.
class MaintenanceView : public QWidget
{
public:
    explicit MaintenanceView(ApiClient* api, QWidget* parent = nullptr);

    void reload();
    // The end of the temporary role of the signed-in person (invalid: none).
    void setAccessEnd(const QDateTime& end);

private:
    void buildUi();
    void showTask(const QString& publicId);
    void render(const QJsonObject& answer);
    void create();
    void assign();
    void step(const QString& action);
    void comment();
    void send(const QString& path, const QJsonObject& body, const QString& done);
    void updateTimer();

    ApiClient* api_;
    QComboBox* statusFilter_ = nullptr;
    QCheckBox* mineOnly_ = nullptr;
    QPushButton* createButton_ = nullptr;
    QLabel* timer_ = nullptr;
    QTreeWidget* list_ = nullptr;
    QLabel* title_ = nullptr;
    QPlainTextEdit* details_ = nullptr;
    QTreeWidget* history_ = nullptr;
    QPushButton* assignButton_ = nullptr;
    QPushButton* startButton_ = nullptr;
    QPushButton* completeButton_ = nullptr;
    QPushButton* cancelButton_ = nullptr;
    QPushButton* commentButton_ = nullptr;
    QLabel* status_ = nullptr;
    QTimer* ticker_ = nullptr;

    QDateTime accessEnd_;
    QString current_;
    QJsonObject shown_;
    bool canAssign_ = false;
};

#endif // MAINTENANCEVIEW_H
