#ifndef ACCESSREQUESTSVIEW_H
#define ACCESSREQUESTSVIEW_H

#include "common/apiclient.h"

#include <QJsonObject>
#include <QWidget>

class QLabel;
class QPushButton;
class QTreeWidget;

// Temporary access (stage 11): ask for a role, or more access for one's roles,
// on one object, until a time (at most 30 days), with a reason; somebody else
// who may approve requests decides it. Approved access ends by itself.
class AccessRequestsView : public QWidget
{
public:
    AccessRequestsView(ApiClient* api, bool canAsk, QWidget* parent = nullptr);
    void reload();

    // The body of POST /api/v1/access/requests.
    static QJsonObject requestBody(const QString& roleCode, const QString& scope, const QString& targetId,
                                   const QDateTime& until, const QString& reason);

private:
    void ask();
    void decide(const QString& verdict);

    ApiClient* api_;
    QTreeWidget* requests_ = nullptr;
    QPushButton* approveButton_ = nullptr;
    QPushButton* rejectButton_ = nullptr;
    QPushButton* cancelButton_ = nullptr;
    QLabel* status_ = nullptr;
};

#endif // ACCESSREQUESTSVIEW_H
