#ifndef POLICIESVIEW_H
#define POLICIESVIEW_H

#include "common/apiclient.h"

#include <QJsonObject>
#include <QWidget>

class QLabel;
class QPlainTextEdit;
class QPushButton;
class QTreeWidget;

// Security policies (allowed ports, required agent modules), their versions
// and what breaks them now. Changing needs security.policies.manage.
class PoliciesView : public QWidget
{
public:
    explicit PoliciesView(ApiClient* api, QWidget* parent = nullptr);

    void reload();

private:
    void showPolicy(const QString& publicId);
    void create();
    void edit();
    void toggle();
    void archive();
    void loadViolations();
    void send(const QByteArray& method, const QString& path, const QJsonObject& body, const QString& done);

    ApiClient* api_;
    QTreeWidget* list_ = nullptr;
    QPlainTextEdit* details_ = nullptr;
    QTreeWidget* versions_ = nullptr;
    QTreeWidget* violations_ = nullptr;
    QPushButton* createButton_ = nullptr;
    QPushButton* editButton_ = nullptr;
    QPushButton* toggleButton_ = nullptr;
    QPushButton* archiveButton_ = nullptr;
    QLabel* status_ = nullptr;
    QString current_;
    QJsonObject shown_;
};

#endif // POLICIESVIEW_H
