#include "bindingsview.h"

#include "common/access/scopetree.h"
#include "super_admin/workspace/workparts.h"

#include "common/uistrings.h"
#include "common/workspace.h"

#include <QCheckBox>
#include <QComboBox>
#include <QDateTimeEdit>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMessageBox>
#include <QPointer>
#include <QPushButton>
#include <QTimeEdit>
#include <QTimeZone>
#include <QTreeWidget>
#include <QVBoxLayout>

using namespace WorkParts;

QJsonObject BindingsView::Choice::toJson() const
{
    QJsonObject body{{"scope_type"_s, scope}, {"effect"_s, effect}, {"reason"_s, reason.trimmed()}};
    if (!targetId.isEmpty())
        body.insert("target_id"_s, targetId);
    if (!assignment.isEmpty())
        body.insert("assignment"_s, assignment);
    if (!permissions.isEmpty())
        body.insert("permissions"_s, QJsonArray::fromStringList(permissions));
    QJsonObject conditions;
    if (!clientNetworks.isEmpty())
        conditions.insert("client_networks"_s, QJsonArray::fromStringList(clientNetworks));
    if (!windowFrom.isEmpty() && !windowTo.isEmpty())
    {
        QJsonArray days;
        for (int day : windowDays)
            days.append(day);
        QJsonObject window{{"from"_s, windowFrom}, {"to"_s, windowTo}, {"tz"_s, timeZone.isEmpty() ? "UTC"_s : timeZone}};
        if (!days.isEmpty())
            window.insert("days"_s, days);
        conditions.insert("time_window"_s, window);
    }
    if (!conditions.isEmpty())
        body.insert("conditions"_s, conditions);
    if (!startsAt.isEmpty())
        body.insert("starts_at"_s, startsAt);
    if (!expiresAt.isEmpty())
        body.insert("expires_at"_s, expiresAt);
    return body;
}

namespace
{

QString stateText(const QString& state)
{
    if (state == "active"_s)
        return QObject::tr("Valid");
    if (state == "revoked"_s)
        return QObject::tr("Revoked");
    if (state == "expired"_s)
        return QObject::tr("Expired");
    if (state == "scheduled"_s)
        return QObject::tr("Not started yet");
    return state;
}

}

BindingsView::BindingsView(ApiClient* api, Rights rights, QWidget* parent) : QWidget(parent), api_(api), rights_(rights)
{
    auto* layout = new QVBoxLayout(this);
    auto* top = new QHBoxLayout;
    people_ = new QComboBox(this);
    people_->setMinimumWidth(260);
    addButton_ = new QPushButton(QObject::tr("Add access or exception..."), this);
    revokeButton_ = new QPushButton(QObject::tr("Revoke..."), this);
    auto* wizard = new QPushButton(QObject::tr("New administrator (wizard)..."), this);
    auto* who = new QPushButton(QObject::tr("Who has access..."), this);
    connect(who, &QPushButton::clicked, this, &BindingsView::whoHasAccess);
    auto* refresh = new QPushButton(QObject::tr("Refresh"), this);
    addButton_->setVisible(rights_.manage);
    revokeButton_->setVisible(rights_.manage);
    wizard->setVisible(rights_.invite);
    top->addWidget(new QLabel(QObject::tr("Administrator:"), this));
    top->addWidget(people_, 1);
    top->addWidget(addButton_);
    top->addWidget(revokeButton_);
    top->addWidget(wizard);
    top->addWidget(who);
    top->addWidget(refresh);
    layout->addLayout(top);
    bindings_ = table({QObject::tr("Object"), QObject::tr("Level"), QObject::tr("Kind"), QObject::tr("Role"),
                       QObject::tr("Permissions"), QObject::tr("Period"), QObject::tr("Conditions"),
                       QObject::tr("State"), QObject::tr("Reason")},
                      this);
    layout->addWidget(bindings_, 1);
    auto* hint = new QLabel(QObject::tr("An exception (deny) is stronger than any access above it. "
                                        "Central checks every request; this list only shows what it stores."),
                            this);
    hint->setWordWrap(true);
    layout->addWidget(hint);
    status_ = statusLine(this);
    layout->addWidget(status_);

    connect(refresh, &QPushButton::clicked, this, &BindingsView::reload);
    connect(people_, &QComboBox::currentIndexChanged, this, &BindingsView::showPerson);
    connect(addButton_, &QPushButton::clicked, this, &BindingsView::add);
    connect(revokeButton_, &QPushButton::clicked, this, &BindingsView::revoke);
    connect(wizard, &QPushButton::clicked, this, [this]()
            {
                if (openWizard)
                    openWizard();
            });
}

void BindingsView::reload()
{
    QPointer<BindingsView> self(this);
    if (!registry_.loaded())
        registry_.fetch(api_, [](bool, const QString&) {});
    api_->request("GET", "/api/v1/admin/users"_s, [self](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (!response.ok)
                      {
                          showRefusal(self->status_, response);
                          return;
                      }
                      const QString current = self->people_->currentData().toString();
                      QSignalBlocker blocker(self->people_);
                      self->people_->clear();
                      self->peopleById_.clear();
                      for (const auto& value : response.object.value("users"_s).toArray())
                      {
                          const QJsonObject person = value.toObject();
                          if (person.value("is_self"_s).toBool())
                              continue;  // nobody changes their own access
                          const QString id = person.value("public_id"_s).toString();
                          self->peopleById_.insert(id, person);
                          QString name = (person.value("first_name"_s).toString() + u' '
                                          + person.value("last_name"_s).toString()).trimmed();
                          if (name.isEmpty())
                              name = person.value("username"_s).toString();
                          self->people_->addItem(name + " ("_s + person.value("username"_s).toString() + u')', id);
                      }
                      const int index = self->people_->findData(current);
                      self->people_->setCurrentIndex(index >= 0 ? index : 0);
                      blocker.unblock();
                      self->showPerson();
                  });
}

void BindingsView::showPerson()
{
    bindings_->clear();
    const QString id = people_->currentData().toString();
    addButton_->setEnabled(!id.isEmpty());
    revokeButton_->setEnabled(false);
    if (id.isEmpty())
        return;
    QPointer<BindingsView> self(this);
    api_->request("GET", "/api/v1/admin/administrators/"_s + id + "/bindings"_s,
                  [self, id](const ApiClient::Response& response)
                  {
                      if (!self || self->people_->currentData().toString() != id)
                          return;
                      if (!response.ok)
                      {
                          showRefusal(self->status_, response);
                          return;
                      }
                      for (const auto& value : response.object.value("bindings"_s).toArray())
                      {
                          const QJsonObject binding = value.toObject();
                          const QJsonObject target = binding.value("target"_s).toObject();
                          QStringList permissions;
                          for (const auto& code : binding.value("permissions"_s).toArray())
                              permissions << self->registry_.nameOf(code.toString());
                          QString period;
                          if (!binding.value("starts_at"_s).isNull())
                              period = QObject::tr("from %1").arg(when(binding.value("starts_at"_s).toString()));
                          if (!binding.value("expires_at"_s).isNull())
                              period += u' ' + QObject::tr("until %1").arg(when(binding.value("expires_at"_s).toString()));
                          const QJsonObject conditions = binding.value("conditions"_s).toObject();
                          const bool deny = binding.value("effect"_s).toString() == "deny"_s;
                          const QString role = binding.value("role"_s).toString();
                          auto* item = new QTreeWidgetItem(
                              {binding.value("scope_type"_s).toString() == "global"_s
                                   ? QObject::tr("Everything")
                                   : target.value("name"_s).toString(),
                               ScopeTree::scopeName(binding.value("scope_type"_s).toString()),
                               deny ? QObject::tr("Exception (deny)") : QObject::tr("Access"),
                               role.isEmpty() ? QObject::tr("every role") : Workspace::roleName(role),
                               permissions.isEmpty() ? QObject::tr("all of the role") : permissions.join(", "_s),
                               period.trimmed().isEmpty() ? QObject::tr("always") : period.trimmed(),
                               conditions.isEmpty() ? QString() : QStringList(conditions.keys()).join(", "_s),
                               stateText(binding.value("state"_s).toString()),
                               binding.value("reason"_s).toString()});
                          item->setData(0, Qt::UserRole, binding.value("id"_s).toString());
                          item->setData(0, Qt::UserRole + 1, binding.value("state"_s).toString());
                          if (deny)
                              item->setForeground(2, QColor(0xc6, 0x28, 0x28));
                          self->bindings_->addTopLevelItem(item);
                      }
                      self->revokeButton_->setEnabled(self->bindings_->topLevelItemCount() > 0);
                      showStatus(self->status_, QString());
                  });
}

void BindingsView::add()
{
    const QString personId = people_->currentData().toString();
    if (personId.isEmpty())
        return;
    const QJsonObject person = peopleById_.value(personId);

    QDialog dialog(this);
    dialog.setWindowTitle(QObject::tr("Access or exception for %1").arg(people_->currentText()));
    dialog.resize(720, 680);
    auto* layout = new QVBoxLayout(&dialog);
    auto* form = new QFormLayout;
    auto* effect = new QComboBox(&dialog);
    effect->addItem(QObject::tr("Access (allow) to the chosen objects"), "allow"_s);
    effect->addItem(QObject::tr("Exception (deny) on the chosen objects"), "deny"_s);
    auto* role = new QComboBox(&dialog);
    role->addItem(QObject::tr("Every role of the administrator"), QString());
    QHash<QString, QString> roleCodes;
    for (const auto& value : person.value("roles"_s).toArray())
    {
        const QJsonObject item = value.toObject();
        if (item.value("assignment"_s).isNull())
            continue;
        role->addItem(Workspace::roleName(item.value("code"_s).toString()), item.value("assignment"_s).toString());
        roleCodes.insert(item.value("assignment"_s).toString(), item.value("code"_s).toString());
    }
    form->addRow(QObject::tr("Kind"), effect);
    form->addRow(QObject::tr("For"), role);
    layout->addLayout(form);
    auto* scope = new ScopeTree(&dialog);
    scope->fetch(api_);
    layout->addWidget(new QLabel(QObject::tr("Objects (a checked node includes everything below it):"), &dialog));
    layout->addWidget(scope, 1);

    auto* permissions = new QListWidget(&dialog);
    permissions->setMaximumHeight(140);
    for (const PermissionManager::Permission& permission : registry_.all())
    {
        auto* item = new QListWidgetItem(permission.name, permissions);
        item->setData(Qt::UserRole, permission.code);
        item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
        item->setCheckState(Qt::Unchecked);
        item->setToolTip(permission.code);
    }
    layout->addWidget(new QLabel(QObject::tr("Only these permissions (none checked: all of the role):"), &dialog));
    layout->addWidget(permissions);

    auto* conditions = new QFormLayout;
    auto* networks = new QLineEdit(&dialog);
    networks->setPlaceholderText("10.0.0.0/8, 192.168.10.0/24"_s);
    auto* useWindow = new QCheckBox(QObject::tr("Only on working days between"), &dialog);
    auto* from = new QTimeEdit(QTime(8, 0), &dialog);
    auto* to = new QTimeEdit(QTime(20, 0), &dialog);
    auto* windowRow = new QHBoxLayout;
    windowRow->addWidget(useWindow);
    windowRow->addWidget(from);
    windowRow->addWidget(new QLabel(QObject::tr("and"), &dialog));
    windowRow->addWidget(to);
    auto* useEnd = new QCheckBox(QObject::tr("Ends"), &dialog);
    auto* end = new QDateTimeEdit(QDateTime::currentDateTime().addDays(7), &dialog);
    end->setCalendarPopup(true);
    end->setEnabled(false);
    auto* endRow = new QHBoxLayout;
    endRow->addWidget(useEnd);
    endRow->addWidget(end, 1);
    auto* reason = new QLineEdit(&dialog);
    conditions->addRow(QObject::tr("Only from networks"), networks);
    conditions->addRow(QObject::tr("Time"), windowRow);
    conditions->addRow(QObject::tr("Period"), endRow);
    conditions->addRow(QObject::tr("Reason"), reason);
    layout->addLayout(conditions);
    connect(useEnd, &QCheckBox::toggled, end, &QWidget::setEnabled);
    auto* box = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
    layout->addWidget(box);
    connect(box, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    connect(box, &QDialogButtonBox::accepted, &dialog, [&]()
            {
                if (scope->checkedNodes().isEmpty() || reason->text().trimmed().isEmpty())
                {
                    QMessageBox::warning(&dialog, dialog.windowTitle(),
                                         QObject::tr("Choose at least one object and say why."));
                    return;
                }
                dialog.accept();
            });
    if (dialog.exec() != QDialog::Accepted)
        return;

    Choice base;
    base.effect = effect->currentData().toString();
    base.assignment = role->currentData().toString();
    for (int index = 0; index < permissions->count(); ++index)
        if (permissions->item(index)->checkState() == Qt::Checked)
            base.permissions << permissions->item(index)->data(Qt::UserRole).toString();
    for (const QString& network : networks->text().split(u',', Qt::SkipEmptyParts))
        base.clientNetworks << network.trimmed();
    if (useWindow->isChecked())
    {
        base.windowFrom = from->time().toString("HH:mm"_s);
        base.windowTo = to->time().toString("HH:mm"_s);
        base.windowDays = {1, 2, 3, 4, 5};
        base.timeZone = QString::fromUtf8(QTimeZone::systemTimeZoneId());
    }
    if (useEnd->isChecked())
        base.expiresAt = end->dateTime().toOffsetFromUtc(end->dateTime().offsetFromUtc()).toString(Qt::ISODate);
    base.reason = reason->text();

    const QList<ScopeTree::Node> nodes = scope->checkedNodes();
    auto remaining = std::make_shared<int>(static_cast<int>(nodes.size()));
    auto failures = std::make_shared<QStringList>();
    QPointer<BindingsView> self(this);
    for (const ScopeTree::Node& node : nodes)
    {
        Choice choice = base;
        choice.scope = node.scope;
        choice.targetId = node.publicId;
        api_->request("POST", "/api/v1/admin/administrators/"_s + personId + "/bindings"_s,
                      [self, remaining, failures, name = node.name](const ApiClient::Response& response)
                      {
                          if (!response.ok)
                              *failures << name + ": "_s + refusal(response);
                          if (--*remaining > 0 || !self)
                              return;
                          if (failures->isEmpty())
                              showStatus(self->status_, QObject::tr("Saved."));
                          else
                              showStatus(self->status_, failures->join("; "_s), true);
                          self->showPerson();
                      },
                      choice.toJson());
    }
}

void BindingsView::revoke()
{
    QTreeWidgetItem* item = bindings_->currentItem();
    if (!item)
        return;
    if (item->data(0, Qt::UserRole + 1).toString() == "revoked"_s)
    {
        showStatus(status_, QObject::tr("It is already revoked."), true);
        return;
    }
    QString reason;
    if (!askText(this, QObject::tr("Revoke"), QObject::tr("Why is it revoked?"), reason))
        return;
    QPointer<BindingsView> self(this);
    api_->request("POST", "/api/v1/admin/bindings/"_s + item->data(0, Qt::UserRole).toString() + "/revoke"_s,
                  [self](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (!response.ok)
                          showRefusal(self->status_, response);
                      else
                          showStatus(self->status_, QObject::tr("Revoked."));
                      self->showPerson();
                  },
                  QJsonObject{{"reason"_s, reason}});
}

void BindingsView::whoHasAccess()
{
    QDialog dialog(this);
    dialog.setWindowTitle(QObject::tr("Who has access"));
    dialog.resize(640, 620);
    auto* layout = new QVBoxLayout(&dialog);
    auto* permission = new QComboBox(&dialog);
    for (const PermissionManager::Permission& item : registry_.all())
        if (item.scoped)
            permission->addItem(item.name, item.code);
    layout->addWidget(permission);
    auto* tree = new ScopeTree(&dialog);
    tree->fetch(api_);
    layout->addWidget(tree, 1);
    auto* result = new QTreeWidget(&dialog);
    result->setHeaderLabels({QObject::tr("Administrator"), QObject::tr("Role"), QObject::tr("Through"),
                             QObject::tr("Until")});
    layout->addWidget(result, 1);
    auto* show = new QPushButton(QObject::tr("Show"), &dialog);
    layout->addWidget(show);
    connect(show, &QPushButton::clicked, &dialog, [this, tree, permission, result]()
            {
                const QList<ScopeTree::Node> nodes = tree->checkedNodes();
                if (nodes.size() != 1)
                    return;
                QPointer<QTreeWidget> list(result);
                api_->request("GET", "/api/v1/access/who?permission="_s + permission->currentData().toString()
                                         + "&scope_type="_s + nodes.first().scope + "&target_id="_s
                                         + nodes.first().publicId,
                              [list](const ApiClient::Response& response)
                              {
                                  if (!list)
                                      return;
                                  list->clear();
                                  for (const auto& value : response.object.value("administrators"_s).toArray())
                                  {
                                      const QJsonObject row = value.toObject();
                                      list->addTopLevelItem(new QTreeWidgetItem(
                                          {row.value("administrator"_s).toObject().value("username"_s).toString(),
                                           Workspace::roleName(row.value("role"_s).toString()),
                                           ScopeTree::scopeName(row.value("through"_s).toString()),
                                           when(row.value("until"_s).toString())}));
                                  }
                              });
            });
    dialog.exec();
}
