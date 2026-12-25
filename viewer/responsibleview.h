#ifndef RESPONSIBLEVIEW_H
#define RESPONSIBLEVIEW_H

#include "common/apiclient.h"

#include <QJsonArray>
#include <QWidget>

class QLabel;
class QTimer;
class QTreeWidget;

// The "Responsible" tab: the administrators of what the Viewer sees, their
// roles and their parts of the infrastructure. Read only; requested while the
// tab is visible.
class ResponsibleView final : public QWidget
{
    Q_OBJECT

public:
    explicit ResponsibleView(ApiClient *api, QWidget *parent = nullptr);

    void reload();
    void showPeople(const QJsonArray &people);

protected:
    void showEvent(QShowEvent *event) override;
    void hideEvent(QHideEvent *event) override;

private:
    ApiClient *api_ = nullptr;
    QTreeWidget *list_ = nullptr;
    QLabel *statusLabel_ = nullptr;
    QTimer *timer_ = nullptr;
    bool loading_ = false;
};

#endif // RESPONSIBLEVIEW_H
