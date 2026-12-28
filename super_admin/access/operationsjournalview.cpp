#include "operationsjournalview.h"

#include "super_admin/workspace/workparts.h"

#include "common/uistrings.h"

#include <QFontDatabase>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QLabel>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QSplitter>
#include <QTreeWidget>
#include <QVBoxLayout>

using namespace WorkParts;

namespace
{
QString statusText(const QString& status)
{
    if (status == "pending_approval"_s)
        return QObject::tr("Waiting for approval");
    if (status == "authorized"_s)
        return QObject::tr("Allowed, not finished");
    if (status == "succeeded"_s)
        return QObject::tr("Done");
    if (status == "failed"_s)
        return QObject::tr("Failed");
    if (status == "rejected"_s)
        return QObject::tr("Rejected");
    if (status == "expired"_s)
        return QObject::tr("Expired");
    return status;
}
}

OperationsJournalView::OperationsJournalView(ApiClient* api, QWidget* parent) : QWidget(parent), api_(api)
{
    auto* layout = new QVBoxLayout(this);
    auto* top = new QHBoxLayout;
    approveButton_ = new QPushButton(QObject::tr("Approve..."), this);
    rejectButton_ = new QPushButton(QObject::tr("Reject..."), this);
    auto* refresh = new QPushButton(QObject::tr("Refresh"), this);
    approveButton_->setEnabled(false);
    rejectButton_->setEnabled(false);
    top->addStretch(1);
    top->addWidget(approveButton_);
    top->addWidget(rejectButton_);
    top->addWidget(refresh);
    layout->addLayout(top);
    auto* split = new QSplitter(Qt::Vertical, this);
    runs_ = table({QObject::tr("Server"), QObject::tr("Administrator"), QObject::tr("Operation"), QObject::tr("As"),
                   QObject::tr("State"), QObject::tr("Requested"), QObject::tr("Exit code"), QObject::tr("Approved by")},
                  split);
    details_ = new QPlainTextEdit(split);
    details_->setReadOnly(true);
    details_->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    layout->addWidget(split, 1);
    status_ = statusLine(this);
    layout->addWidget(status_);
    connect(refresh, &QPushButton::clicked, this, &OperationsJournalView::reload);
    connect(approveButton_, &QPushButton::clicked, this, [this]() { decide(true); });
    connect(rejectButton_, &QPushButton::clicked, this, [this]() { decide(false); });
    connect(runs_, &QTreeWidget::currentItemChanged, this, [this](QTreeWidgetItem* item)
            {
                const bool approvable = item && item->data(0, Qt::UserRole + 1).toBool();
                approveButton_->setEnabled(approvable);
                rejectButton_->setEnabled(approvable);
                details_->setPlainText(item ? item->data(0, Qt::UserRole + 2).toString() : QString());
            });
}

void OperationsJournalView::reload()
{
    QPointer<OperationsJournalView> self(this);
    api_->request("GET", "/api/v1/operation-runs"_s, [self](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (!response.ok)
                      {
                          showRefusal(self->status_, response);
                          return;
                      }
                      self->runs_->clear();
                      for (const auto& value : response.object.value("runs"_s).toArray())
                      {
                          const QJsonObject run = value.toObject();
                          auto* item = new QTreeWidgetItem(
                              {run.value("server"_s).toObject().value("name"_s).toString(),
                               run.value("administrator"_s).toString(), run.value("operation"_s).toString(),
                               run.value("login_user"_s).toString(), statusText(run.value("status"_s).toString()),
                               when(run.value("created_at"_s).toString()),
                               run.value("exit_code"_s).isNull() ? QString()
                                                                 : QString::number(run.value("exit_code"_s).toInt()),
                               run.value("approved_by"_s).toString()});
                          item->setData(0, Qt::UserRole, run.value("id"_s).toString());
                          item->setData(0, Qt::UserRole + 1, run.value("can_approve"_s).toBool());
                          item->setData(0, Qt::UserRole + 2, "$ "_s + run.value("command"_s).toString() + "\n\n"_s
                                                                 + run.value("output"_s).toString());
                          self->runs_->addTopLevelItem(item);
                      }
                      showStatus(self->status_, QString());
                  });
}

void OperationsJournalView::decide(bool approve)
{
    QTreeWidgetItem* item = runs_->currentItem();
    if (!item)
        return;
    QString reason;
    if (!askText(this, approve ? QObject::tr("Approve operation") : QObject::tr("Reject operation"),
                 QObject::tr("You confirm as the second administrator. Why?"), reason))
        return;
    QPointer<OperationsJournalView> self(this);
    api_->request("POST", "/api/v1/operation-runs/"_s + item->data(0, Qt::UserRole).toString()
                              + (approve ? "/approve"_s : "/reject"_s),
                  [self](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (!response.ok)
                          showRefusal(self->status_, response);
                      self->reload();
                  },
                  QJsonObject{{"reason"_s, reason}});
}
