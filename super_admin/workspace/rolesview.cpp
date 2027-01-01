#include "rolesview.h"

#include "super_admin/operations/protectedoperationdialog.h"

#include "workparts.h"

#include "common/uistrings.h"
#include "common/workspace.h"

#include <QCheckBox>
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
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QSplitter>
#include <QTreeWidget>
#include <QTreeWidgetItem>
#include <QUrlQuery>
#include <QVBoxLayout>

using namespace WorkParts;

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
    if (state == "invalid"_s)
        return QObject::tr("Not valid (no end)");
    return state;
}

QString accountText(const QString& status)
{
    if (status == "active"_s)
        return QObject::tr("Active");
    if (status == "blocked"_s)
        return QObject::tr("Blocked");
    if (status == "pending"_s)
        return QObject::tr("Has not signed in yet");
    return QObject::tr("Disabled");
}

}

RolesView::RolesView(ApiClient* api, bool canManage, QWidget* parent) : QWidget(parent), api_(api), canManage_(canManage)
{
    auto* layout = new QVBoxLayout(this);
    auto* filters = new QHBoxLayout;
    search_ = new QLineEdit(this);
    search_->setPlaceholderText(QObject::tr("Search by name, login or email"));
    search_->setClearButtonEnabled(true);
    roleFilter_ = new QComboBox(this);
    roleFilter_->addItem(QObject::tr("Any role"), QString());
    for (const char* code : {"super_admin", "viewer"})
        roleFilter_->addItem(Workspace::roleName(QString::fromLatin1(code)), QString::fromLatin1(code));
    statusFilter_ = new QComboBox(this);
    statusFilter_->addItem(QObject::tr("Any state"), QString());
    for (const char* code : {"active", "blocked", "pending", "disabled"})
        statusFilter_->addItem(accountText(QString::fromLatin1(code)), QString::fromLatin1(code));
    auto* refresh = new QPushButton(QObject::tr("Refresh"), this);
    filters->addWidget(search_, 1);
    filters->addWidget(roleFilter_);
    filters->addWidget(statusFilter_);
    filters->addWidget(refresh);
    layout->addLayout(filters);

    auto* splitter = new QSplitter(Qt::Horizontal, this);
    people_ = table({QObject::tr("Administrator"), QObject::tr("Login"), QObject::tr("Roles"), QObject::tr("State"),
                     QObject::tr("Last activity")}, splitter);
    auto* detail = new QWidget(splitter);
    auto* detailLayout = new QVBoxLayout(detail);
    detailLayout->setContentsMargins(0, 0, 0, 0);
    profile_ = new QLabel(QObject::tr("Choose an administrator."), detail);
    profile_->setWordWrap(true);
    profile_->setTextFormat(Qt::PlainText);
    assignments_ = table({QObject::tr("Role"), QObject::tr("State"), QObject::tr("From"), QObject::tr("Until"),
                          QObject::tr("Given by / reason"), QObject::tr("Revoked by / reason")}, detail);
    auto* actions = new QHBoxLayout;
    assignButton_ = new QPushButton(QObject::tr("Assign role..."), detail);
    revokeButton_ = new QPushButton(QObject::tr("Revoke role..."), detail);
    blockButton_ = new QPushButton(QObject::tr("Block..."), detail);
    unblockButton_ = new QPushButton(QObject::tr("Unblock..."), detail);
    for (QPushButton* button : {assignButton_, revokeButton_, blockButton_, unblockButton_})
    {
        button->setVisible(canManage_);
        button->setEnabled(false);
        actions->addWidget(button);
    }
    actions->addStretch(1);
    detailLayout->addWidget(profile_);
    detailLayout->addLayout(actions);
    detailLayout->addWidget(new QLabel(QObject::tr("Assignments and their history"), detail));
    detailLayout->addWidget(assignments_, 1);
    splitter->addWidget(people_);
    splitter->addWidget(detail);
    splitter->setStretchFactor(0, 2);
    splitter->setStretchFactor(1, 3);
    layout->addWidget(splitter, 1);
    status_ = statusLine(this);
    layout->addWidget(status_);

    connect(refresh, &QPushButton::clicked, this, &RolesView::reload);
    connect(search_, &QLineEdit::returnPressed, this, &RolesView::reload);
    connect(roleFilter_, &QComboBox::currentIndexChanged, this, &RolesView::reload);
    connect(statusFilter_, &QComboBox::currentIndexChanged, this, &RolesView::reload);
    connect(people_, &QTreeWidget::itemSelectionChanged, this, [this]()
            {
                const QList<QTreeWidgetItem*> chosen = people_->selectedItems();
                if (!chosen.isEmpty())
                    showPerson(chosen.first()->data(0, Qt::UserRole).toString());
            });
    connect(assignments_, &QTreeWidget::itemSelectionChanged, this, [this]()
            {
                const QList<QTreeWidgetItem*> chosen = assignments_->selectedItems();
                revokeButton_->setEnabled(!chosen.isEmpty() && chosen.first()->data(1, Qt::UserRole).toString() != "revoked"_s
                                          && !chosen.first()->data(0, Qt::UserRole).toString().isEmpty());
            });
    connect(assignButton_, &QPushButton::clicked, this, &RolesView::assign);
    connect(revokeButton_, &QPushButton::clicked, this, &RolesView::revoke);
    connect(blockButton_, &QPushButton::clicked, this, [this]() { block(true); });
    connect(unblockButton_, &QPushButton::clicked, this, [this]() { block(false); });
    loadCatalog();
}

void RolesView::loadCatalog()
{
    api_->request("GET", "/api/v1/admin/roles"_s, [self = QPointer<RolesView>(this)](const ApiClient::Response& response)
                  {
                      if (!self || !response.ok)
                          return;
                      for (const QJsonValue& value : response.object.value("roles"_s).toArray())
                          self->roles_.insert(value.toObject().value("code"_s).toString(), value.toObject());
                      for (const QJsonValue& value : response.object.value("permissions"_s).toArray())
                          self->permissionNames_.insert(value.toObject().value("code"_s).toString(),
                                                        value.toObject().value("name"_s).toString());
                  });
}

void RolesView::reload()
{
    QUrlQuery query;
    if (!search_->text().trimmed().isEmpty())
        query.addQueryItem("search"_s, search_->text().trimmed());
    if (!roleFilter_->currentData().toString().isEmpty())
        query.addQueryItem("role"_s, roleFilter_->currentData().toString());
    if (!statusFilter_->currentData().toString().isEmpty())
        query.addQueryItem("status"_s, statusFilter_->currentData().toString());
    api_->request("GET", "/api/v1/admin/users?"_s + query.toString(QUrl::FullyEncoded),
                  [self = QPointer<RolesView>(this)](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (!response.ok)
                          return showRefusal(self->status_, response);
                      self->people_->clear();
                      self->people_by_id_.clear();
                      QTreeWidgetItem* again = nullptr;
                      for (const QJsonValue& value : response.object.value("users"_s).toArray())
                      {
                          const QJsonObject person = value.toObject();
                          const QString id = person.value("public_id"_s).toString();
                          self->people_by_id_.insert(id, person);
                          QStringList roles;
                          for (const QJsonValue& role : person.value("roles"_s).toArray())
                              roles.append(Workspace::roleName(role.toObject().value("code"_s).toString()));
                          auto* item = new QTreeWidgetItem(self->people_);
                          item->setText(0, "%1 %2"_s.arg(person.value("first_name"_s).toString(),
                                                         person.value("last_name"_s).toString()).trimmed());
                          item->setText(1, person.value("username"_s).toString());
                          item->setText(2, roles.isEmpty() ? QObject::tr("no valid role") : roles.join(", "_s));
                          item->setText(3, accountText(person.value("status"_s).toString()));
                          item->setText(4, when(person.value("last_activity_at"_s).toString()));
                          item->setData(0, Qt::UserRole, id);
                          if (person.value("status"_s).toString() == "blocked"_s)
                              item->setForeground(3, QColor("#B64236"_s));
                          if (id == self->current_)
                              again = item;
                      }
                      showStatus(self->status_, QObject::tr("%n administrator(s).", nullptr,
                                                            self->people_->topLevelItemCount()));
                      if (again)
                          self->people_->setCurrentItem(again);
                  });
}

void RolesView::showPerson(const QString& publicId)
{
    current_ = publicId;
    const QJsonObject person = people_by_id_.value(publicId);
    const bool self = person.value("is_self"_s).toBool();
    const bool blocked = person.value("status"_s).toString() == "blocked"_s;
    profile_->setText(QStringList{
        "%1 %2 (%3)"_s.arg(person.value("first_name"_s).toString(), person.value("last_name"_s).toString(),
                           person.value("username"_s).toString()),
        person.value("email"_s).toString(),
        QObject::tr("State: %1").arg(accountText(person.value("status"_s).toString())),
        blocked ? QObject::tr("Blocked %1: %2").arg(when(person.value("blocked_at"_s).toString()),
                                                    person.value("block_reason"_s).toString())
                : QString(),
        person.value("everything"_s).toBool() ? QObject::tr("Access: everything")
                                              : QObject::tr("Access areas: %1").arg(person.value("grants"_s).toInt()),
        QObject::tr("Last sign-in: %1").arg(when(person.value("last_login_at"_s).toString())),
    }.join('\n').trimmed());
    assignButton_->setEnabled(!self);
    blockButton_->setEnabled(!self && !blocked);
    unblockButton_->setEnabled(!self && blocked);
    revokeButton_->setEnabled(false);

    api_->request("GET", "/api/v1/admin/administrators/%1/roles"_s.arg(publicId),
                  [view = QPointer<RolesView>(this), publicId](const ApiClient::Response& response)
                  {
                      if (!view || view->current_ != publicId)
                          return;
                      if (!response.ok)
                          return showRefusal(view->status_, response);
                      view->assignments_->clear();
                      for (const QJsonValue& value : response.object.value("assignments"_s).toArray())
                      {
                          const QJsonObject item = value.toObject();
                          auto* row = new QTreeWidgetItem(view->assignments_);
                          row->setText(0, Workspace::roleName(item.value("role_code"_s).toString()));
                          row->setText(1, stateText(item.value("state"_s).toString()));
                          row->setText(2, when(item.value("starts_at"_s).toString().isEmpty()
                                                   ? item.value("assigned_at"_s).toString()
                                                   : item.value("starts_at"_s).toString()));
                          row->setText(3, item.value("expires_at"_s).toString().isEmpty()
                                              ? QObject::tr("no end")
                                              : when(item.value("expires_at"_s).toString()));
                          row->setText(4, "%1 — %2"_s.arg(item.value("assigned_by"_s).toString(),
                                                          item.value("reason"_s).toString()));
                          if (!item.value("revoked_at"_s).toString().isEmpty())
                              row->setText(5, "%1, %2 — %3"_s.arg(when(item.value("revoked_at"_s).toString()),
                                                                  item.value("revoked_by"_s).toString(),
                                                                  item.value("revoke_reason"_s).toString()));
                          row->setToolTip(4, item.value("comment"_s).toString());
                          row->setData(0, Qt::UserRole, item.value("assignment"_s).toString());
                          row->setData(1, Qt::UserRole, item.value("state"_s).toString());
                          if (item.value("state"_s).toString() != "active"_s)
                              for (int column = 0; column < 6; ++column)
                                  row->setForeground(column, QColor("#77736C"_s));
                      }
                  });
}

QSet<QString> RolesView::permissionsOf(const QStringList& roleCodes) const
{
    QSet<QString> result;
    for (const QString& code : roleCodes)
        for (const QJsonValue& value : roles_.value(code).value("permissions"_s).toArray())
            result.insert(value.toString());
    return result;
}

void RolesView::assign()
{
    const QJsonObject person = people_by_id_.value(current_);
    QStringList current;
    for (const QJsonValue& role : person.value("roles"_s).toArray())
        current.append(role.toObject().value("code"_s).toString());

    QDialog dialog(this);
    dialog.setWindowTitle(QObject::tr("Assign role"));
    auto* form = new QFormLayout(&dialog);
    auto* role = new QComboBox(&dialog);
    // The two built-in roles and the custom roles of the catalog, never a retired
    // role (Central has archived them). The Super Administrator is given by the
    // protected operation administrator.promote_super, not by this form.
    if (!current.contains("super_admin"_s))
        role->addItem(Workspace::roleName("super_admin"_s), "super_admin"_s);
    role->addItem(Workspace::roleName("viewer"_s), "viewer"_s);
    role->setCurrentIndex(role->findData("viewer"_s));
    for (auto it = roles_.cbegin(); it != roles_.cend(); ++it)
        if (!Workspace::isBuiltInRole(it.key()))
            role->addItem(it.value().value("name"_s).toString(it.key()), it.key());
    auto* startLater = new QCheckBox(QObject::tr("Starts later"), &dialog);
    auto* starts = new QDateTimeEdit(QDateTime::currentDateTime().addSecs(3600), &dialog);
    starts->setCalendarPopup(true);
    starts->setEnabled(false);
    auto* hasEnd = new QCheckBox(QObject::tr("Ends"), &dialog);
    auto* ends = new QDateTimeEdit(QDateTime::currentDateTime().addDays(1), &dialog);
    ends->setCalendarPopup(true);
    ends->setEnabled(false);
    auto* reason = new QLineEdit(&dialog);
    auto* comment = new QPlainTextEdit(&dialog);
    comment->setMaximumHeight(70);
    auto* change = new QPlainTextEdit(&dialog);
    change->setReadOnly(true);
    auto* hint = new QLabel(&dialog);
    hint->setWordWrap(true);
    form->addRow(QObject::tr("Role"), role);
    form->addRow(startLater, starts);
    form->addRow(hasEnd, ends);
    form->addRow(QObject::tr("Reason"), reason);
    form->addRow(QObject::tr("Internal comment"), comment);
    form->addRow(hint);
    form->addRow(QObject::tr("The administrator gains"), change);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
    form->addRow(buttons);

    const auto update = [&, current]()
    {
        const QString code = role->currentData().toString();
        const bool super = code == "super_admin"_s;
        for (QWidget* field : {static_cast<QWidget*>(startLater), static_cast<QWidget*>(starts),
                               static_cast<QWidget*>(hasEnd), static_cast<QWidget*>(ends),
                               static_cast<QWidget*>(reason), static_cast<QWidget*>(comment),
                               static_cast<QWidget*>(change)})
            field->setVisible(!super);
        for (QWidget* field : {static_cast<QWidget*>(startLater), static_cast<QWidget*>(hasEnd),
                               static_cast<QWidget*>(reason), static_cast<QWidget*>(comment),
                               static_cast<QWidget*>(change)})
            if (QWidget* label = form->labelForField(field))
                label->setVisible(!super);
        if (super)
        {
            hint->setText(QObject::tr("The Super Administrator has everything. It is given by a protected "
                                      "operation: your password and security key, a second Super Administrator "
                                      "and 24 hours of waiting."));
            return;
        }
        const QJsonObject info = roles_.value(code);
        const bool limited = !info.value("max_days"_s).isNull() && info.contains("max_days"_s);
        if (limited)
            hasEnd->setChecked(true);
        hasEnd->setEnabled(!limited);
        ends->setEnabled(hasEnd->isChecked());
        hint->setText(limited ? QObject::tr("This role is temporary: it ends at most %1 days after its start, is not "
                                            "extended automatically, and needs chosen servers as its access area.")
                                    .arg(info.value("max_days"_s).toInt())
                              : QString());
        const QSet<QString> before = permissionsOf(current);
        QStringList gained;
        for (const QString& permission : permissionsOf(current + QStringList{code}) - before)
            gained.append(permissionNames_.value(permission, permission));
        gained.sort();
        change->setPlainText(gained.isEmpty() ? QObject::tr("Nothing new: the current roles already give all of it.")
                                              : gained.join('\n'));
    };
    connect(role, &QComboBox::currentIndexChanged, &dialog, update);
    connect(hasEnd, &QCheckBox::toggled, &dialog, update);
    connect(startLater, &QCheckBox::toggled, starts, &QWidget::setEnabled);
    update();
    connect(buttons, &QDialogButtonBox::accepted, &dialog, [&]()
            {
                if (!reason->text().trimmed().isEmpty() || role->currentData().toString() == "super_admin"_s)
                    dialog.accept();
                else
                    reason->setStyleSheet("border: 1px solid #B64236;"_s);
            });
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    dialog.resize(560, 520);
    if (dialog.exec() != QDialog::Accepted)
        return;
    if (role->currentData().toString() == "super_admin"_s)
    {
        QString name = (person.value("first_name"_s).toString() + u' ' + person.value("last_name"_s).toString()).trimmed();
        if (name.isEmpty())
            name = person.value("username"_s).toString();
        ProtectedOperationDialog::open(api_, {"administrator.promote_super"_s, "administrator"_s, current_, name}, this);
        reload();
        return;
    }
    QJsonObject body{{"role_code"_s, role->currentData().toString()}, {"reason"_s, reason->text().trimmed()}};
    if (!comment->toPlainText().trimmed().isEmpty())
        body.insert("comment"_s, comment->toPlainText().trimmed());
    if (startLater->isChecked())
        body.insert("starts_at"_s, starts->dateTime().toUTC().toString(Qt::ISODate));
    if (hasEnd->isChecked())
        body.insert("expires_at"_s, ends->dateTime().toUTC().toString(Qt::ISODate));
    send("/api/v1/admin/administrators/%1/roles"_s.arg(current_), body, QObject::tr("The role is assigned."));
}

void RolesView::revoke()
{
    const QList<QTreeWidgetItem*> chosen = assignments_->selectedItems();
    if (chosen.isEmpty())
        return;
    const QString assignment = chosen.first()->data(0, Qt::UserRole).toString();
    QString reason;
    if (!askText(this, QObject::tr("Revoke role"),
                 QObject::tr("The role %1 ends at once; the assignment stays in the history. Reason:")
                     .arg(chosen.first()->text(0)),
                 reason))
        return;
    send("/api/v1/admin/role-assignments/%1/revoke"_s.arg(assignment), {{"reason"_s, reason}},
         QObject::tr("The role is revoked."));
}

void RolesView::block(bool blocking)
{
    const QJsonObject person = people_by_id_.value(current_);
    if (blocking
        && QMessageBox::question(this, QObject::tr("Block"),
                                 QObject::tr("Block %1? All their sessions end at once and they cannot sign in until "
                                             "a Super Administrator unblocks them.")
                                     .arg(person.value("username"_s).toString()))
               != QMessageBox::Yes)
        return;
    QString reason;
    if (!askText(this, blocking ? QObject::tr("Block") : QObject::tr("Unblock"), QObject::tr("Reason:"), reason))
        return;
    send("/api/v1/admin/administrators/%1/%2"_s.arg(current_, blocking ? "block"_s : "unblock"_s),
         {{"reason"_s, reason}}, blocking ? QObject::tr("The account is blocked.") : QObject::tr("The account is unblocked."));
}

void RolesView::send(const QString& path, const QJsonObject& body, const QString& done)
{
    // Central asks for the password again before these changes (ApiClient shows the question).
    api_->request("POST", path,
                  [self = QPointer<RolesView>(this), done](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (!response.ok)
                          return showRefusal(self->status_, response);
                      showStatus(self->status_, done);
                      self->reload();
                      if (!self->current_.isEmpty())
                          self->showPerson(self->current_);
                  },
                  body);
}
