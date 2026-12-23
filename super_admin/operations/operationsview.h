#ifndef OPERATIONSVIEW_H
#define OPERATIONSVIEW_H

#include "common/apiclient.h"

#include <QJsonObject>
#include <QWidget>

#include <functional>

class QCheckBox;
class QLabel;
class QPushButton;
class QTimer;
class QTreeWidget;

// Protected operations: the open ones and the history, with approval,
// cancelling and rejecting. Central decides what is shown.
class OperationsView final : public QWidget
{
public:
    explicit OperationsView(ApiClient *api, QWidget *parent = nullptr);

    void reload();

    // An operation was carried out since the last look: other pages are outdated.
    std::function<void()> onExecuted;

protected:
    void showEvent(QShowEvent *event) override;
    void hideEvent(QHideEvent *event) override;

private:
    void showList(const QJsonArray& operations);
    void loadDetails();
    void showDetails(const QJsonObject& operation);
    void approve();
    void end(const QString& action, const QString& question);
    void showStatus(const QString& text, bool error);

    ApiClient *api_;
    QTimer *timer_ = nullptr;
    QTreeWidget *list_ = nullptr;
    QCheckBox *openOnly_ = nullptr;
    QLabel *details_ = nullptr;
    QLabel *status_ = nullptr;
    QPushButton *approve_ = nullptr;
    QPushButton *reject_ = nullptr;
    QPushButton *cancel_ = nullptr;
    QString selectedId_;
    double lastExecuted_ = -1;
    bool working_ = false;
    bool needsKey_ = false;  // for the operation that is shown
};

#endif // OPERATIONSVIEW_H
