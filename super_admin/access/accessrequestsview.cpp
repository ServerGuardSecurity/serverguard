#include "accessrequestsview.h"

#include "common/access/scopetree.h"
#include "super_admin/workspace/workparts.h"

#include "common/uistrings.h"
#include "common/workspace.h"

#include <QComboBox>
#include <QDateTimeEdit>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPointer>
#include <QPushButton>
#include <QTreeWidget>
#include <QVBoxLayout>

using namespace WorkParts;

namespace
{
QString statusText(const QString& status)
{
    if (status == "pending"_s)
        return QObject::tr("Waiting for a decision");
    if (status == "approved"_s)
        return QObject::tr("Given");
    if (status == "rejected"_s)
        return QObject::tr("Rejected");
    if (status == "cancelled"_s)
        return QObject::tr("Withdrawn");
    if (status == "expired"_s)
        return QObject::tr("Expired");
    return status;
}
}

QJsonObject AccessRequestsView::requestBody(const QString& roleCode, const QString& scope, const QString& targetId,
                                            const QDateTime& until, const QString& reason)
{
    QJsonObject body{{"scope_type"_s, scope}, {"target_id"_s, targetId},
                     {"expires_at"_s, until.toOffsetFromUtc(until.offsetFromUtc()).toString(Qt::ISODate)},
                     {"reason"_s, reason.trimmed()}};
    if (!roleCode.isEmpty())
        body.insert("role_code"_s, roleCode);
    return body;
}

AccessRequestsView::AccessRequestsView(ApiClient* api, bool canAsk, QWidget* parent) : QWidget(parent), api_(api)
{
    auto* layout = new QVBoxLayout(this);
    auto* top = new QHBoxLayout;
    auto* askButton = new QPushButton(QObject::tr("Ask for temporary access..."), this);
    askButton->setVisible(canAsk);
    approveButton_ = new QPushButton(QObject::tr("Give..."), this);
    rejectButton_ = new QPushButton(QObject::tr("Reject..."), this);
    cancelButton_ = new QPushButton(QObject::tr("Withdraw"), this);
    auto* refresh = new QPushButton(QObject::tr("Refresh"), this);
    for (QPushButton* button : {approveButton_, rejectButton_, cancelButton_})
        button->setEnabled(false);
    top->addWidget(askButton);
    top->addStretch(1);
    top->addWidget(approveButton_);
    top->addWidget(rejectButton_);
    top->addWidget(cancelButton_);
    top->addWidget(refresh);
    layout->addLayout(top);
    requests_ = table({QObject::tr("Who"), QObject::tr("Role"), QObject::tr("Where"), QObject::tr("Until"),
                       QObject::tr("Reason"), QObject::tr("State"), QObject::tr("Decided by")},
                      this);
    layout->addWidget(requests_, 1);
    status_ = statusLine(this);
    layout->addWidget(status_);
    connect(refresh, &QPushButton::clicked, this, &AccessRequestsView::reload);
    connect(askButton, &QPushButton::clicked, this, &AccessRequestsView::ask);
    connect(approveButton_, &QPushButton::clicked, this, [this]() { decide("approve"_s); });
    connect(rejectButton_, &QPushButton::clicked, this, [this]() { decide("reject"_s); });
    connect(cancelButton_, &QPushButton::clicked, this, [this]() { decide("cancel"_s); });
    connect(requests_, &QTreeWidget::currentItemChanged, this, [this](QTreeWidgetItem* item)
            {
                const bool decidable = item && item->data(0, Qt::UserRole + 1).toBool();
                const bool mine = item && item->data(0, Qt::UserRole + 2).toBool();
                approveButton_->setEnabled(decidable);
                rejectButton_->setEnabled(decidable);
                cancelButton_->setEnabled(mine);
            });
}

void AccessRequestsView::reload()
{
    QPointer<AccessRequestsView> self(this);
    api_->request("GET", "/api/v1/access/requests"_s, [self](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (!response.ok)
                      {
                          showRefusal(self->status_, response);
                          return;
                      }
                      self->requests_->clear();
                      for (const auto& value : response.object.value("requests"_s).toArray())
                      {
                          const QJsonObject request = value.toObject();
                          const QString role = request.value("role"_s).toString();
                          auto* item = new QTreeWidgetItem(
                              {request.value("requester"_s).toString(),
                               role.isEmpty() ? QObject::tr("more access for my roles") : Workspace::roleName(role),
                               ScopeTree::scopeName(request.value("scope_type"_s).toString()),
                               when(request.value("expires_at"_s).toString()), request.value("reason"_s).toString(),
                               statusText(request.value("status"_s).toString()),
                               request.value("decided_by"_s).toString()});
                          item->setData(0, Qt::UserRole, request.value("id"_s).toString());
                          item->setData(0, Qt::UserRole + 1, request.value("can_decide"_s).toBool());
                          item->setData(0, Qt::UserRole + 2, request.value("own"_s).toBool()
                                                                  && request.value("status"_s).toString() == "pending"_s);
                          self->requests_->addTopLevelItem(item);
                      }
                      showStatus(self->status_, QString());
                  });
}

void AccessRequestsView::ask()
{
    QDialog dialog(this);
    dialog.setWindowTitle(QObject::tr("Temporary access"));
    dialog.resize(560, 560);
    auto* layout = new QVBoxLayout(&dialog);
    auto* form = new QFormLayout;
    auto* role = new QComboBox(&dialog);
    role->addItem(QObject::tr("More access for my roles"), QString());
    for (const char* code : {"viewer", "operator", "maintenance_support", "infrastructure_admin", "ot_admin",
                             "security_admin", "auditor"})
        role->addItem(Workspace::roleName(QString::fromLatin1(code)), QString::fromLatin1(code));
    auto* until = new QDateTimeEdit(QDateTime::currentDateTime().addDays(1), &dialog);
    until->setCalendarPopup(true);
    until->setMaximumDateTime(QDateTime::currentDateTime().addDays(30));
    auto* reason = new QLineEdit(&dialog);
    form->addRow(QObject::tr("Role"), role);
    form->addRow(QObject::tr("Until"), until);
    form->addRow(QObject::tr("Reason"), reason);
    layout->addLayout(form);
    layout->addWidget(new QLabel(QObject::tr("One object:"), &dialog));
    auto* tree = new ScopeTree(&dialog);
    tree->fetch(api_);
    layout->addWidget(tree, 1);
    auto* box = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
    layout->addWidget(box);
    connect(box, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    connect(box, &QDialogButtonBox::accepted, &dialog, [&]()
            {
                if (tree->checkedNodes().size() != 1 || reason->text().trimmed().isEmpty())
                {
                    QMessageBox::warning(&dialog, dialog.windowTitle(), QObject::tr("Check one object and say why."));
                    return;
                }
                dialog.accept();
            });
    if (dialog.exec() != QDialog::Accepted)
        return;
    const ScopeTree::Node node = tree->checkedNodes().first();
    QPointer<AccessRequestsView> self(this);
    api_->request("POST", "/api/v1/access/requests"_s,
                  [self](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (!response.ok)
                          showRefusal(self->status_, response);
                      else
                          showStatus(self->status_, QObject::tr("The request was sent."));
                      self->reload();
                  },
                  requestBody(role->currentData().toString(), node.scope, node.publicId, until->dateTime(),
                              reason->text()));
}

void AccessRequestsView::decide(const QString& verdict)
{
    QTreeWidgetItem* item = requests_->currentItem();
    if (!item)
        return;
    QJsonObject body;
    if (verdict != "cancel"_s)
    {
        QString reason;
        if (!askText(this, verdict == "approve"_s ? QObject::tr("Give access") : QObject::tr("Reject request"),
                     QObject::tr("Why?"), reason))
            return;
        body.insert("reason"_s, reason);
    }
    QPointer<AccessRequestsView> self(this);
    api_->request("POST", "/api/v1/access/requests/"_s + item->data(0, Qt::UserRole).toString() + u'/' + verdict,
                  [self](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (!response.ok)
                          showRefusal(self->status_, response);
                      self->reload();
                  },
                  body);
}
