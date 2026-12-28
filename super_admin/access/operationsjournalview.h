#ifndef OPERATIONSJOURNALVIEW_H
#define OPERATIONSJOURNALVIEW_H

#include "common/apiclient.h"

#include <QWidget>

class QLabel;
class QPlainTextEdit;
class QPushButton;
class QTreeWidget;

// The journal of operations on servers in the administrator's access
// (servers.operations.view): who ran what, with which exact command, the
// result and the output. Runs that wait for a second administrator can be
// approved or rejected here (stage 11) by somebody else who has the permission.
class OperationsJournalView : public QWidget
{
public:
    OperationsJournalView(ApiClient* api, QWidget* parent = nullptr);
    void reload();

private:
    void decide(bool approve);

    ApiClient* api_;
    QTreeWidget* runs_ = nullptr;
    QPlainTextEdit* details_ = nullptr;
    QPushButton* approveButton_ = nullptr;
    QPushButton* rejectButton_ = nullptr;
    QLabel* status_ = nullptr;
};

#endif // OPERATIONSJOURNALVIEW_H
