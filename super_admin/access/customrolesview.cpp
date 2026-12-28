#include "customrolesview.h"

#include "super_admin/workspace/workparts.h"

#include "common/uistrings.h"
#include "common/workspace.h"

#include <QComboBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QJsonArray>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QRegularExpression>
#include <QSpinBox>
#include <QSplitter>
#include <QTreeWidget>
#include <QVBoxLayout>

using namespace WorkParts;

namespace
{

QString domainText(const QString& domain)
{
    if (domain == "it"_s)
        return QObject::tr("IT networks");
    if (domain == "ot"_s)
        return QObject::tr("OT networks");
    return QObject::tr("All networks");
}

}

QJsonObject CustomRolesView::Definition::toJson() const
{
    QJsonObject object{{"code"_s, code}, {"name"_s, name}, {"domain"_s, domain},
                       {"permissions"_s, QJsonArray::fromStringList(permissions)}};
    if (!description.trimmed().isEmpty())
        object.insert("description"_s, description.trimmed());
    if (maxDays > 0)
        object.insert("max_days"_s, maxDays);
    return object;
}

QStringList CustomRolesView::Definition::problems(const PermissionManager& registry) const
{
    QStringList found;
    static const QRegularExpression pattern(QStringLiteral("^[a-z][a-z0-9_]{2,63}$"));
    if (!pattern.match(code).hasMatch())
        found << QObject::tr("The code is 3-64 lower-case letters, digits and underscores, starting with a letter.");
    if (name.trimmed().isEmpty())
        found << QObject::tr("The role needs a name.");
    if (permissions.isEmpty())
        found << QObject::tr("Choose at least one permission.");
    for (const QString& permission : permissions)
        if (registry.loaded() && !registry.contains(permission))
            found << QObject::tr("Unknown permission: %1").arg(permission);
    if (maxDays < 0 || maxDays > 365)
        found << QObject::tr("A time limit is 1 to 365 days.");
    return found;
}

CustomRolesView::CustomRolesView(ApiClient* api, bool canManage, QWidget* parent)
    : QWidget(parent), api_(api), canManage_(canManage)
{
    auto* layout = new QVBoxLayout(this);
    auto* buttons = new QHBoxLayout;
    createButton_ = new QPushButton(QObject::tr("New role..."), this);
    editButton_ = new QPushButton(QObject::tr("Change..."), this);
    archiveButton_ = new QPushButton(QObject::tr("Archive..."), this);
    auto* refresh = new QPushButton(QObject::tr("Refresh"), this);
    for (QPushButton* button : {createButton_, editButton_, archiveButton_})
    {
        button->setVisible(canManage_);
        buttons->addWidget(button);
    }
    buttons->addStretch(1);
    buttons->addWidget(refresh);
    layout->addLayout(buttons);

    auto* split = new QSplitter(Qt::Horizontal, this);
    roles_ = table({QObject::tr("Role"), QObject::tr("Kind"), QObject::tr("Networks"), QObject::tr("Limit")}, split);
    permissions_ = table({QObject::tr("Permission"), QObject::tr("Risk")}, split);
    split->setStretchFactor(0, 1);
    split->setStretchFactor(1, 1);
    layout->addWidget(split, 1);
    status_ = statusLine(this);
    layout->addWidget(status_);

    connect(refresh, &QPushButton::clicked, this, &CustomRolesView::reload);
    connect(roles_, &QTreeWidget::currentItemChanged, this, &CustomRolesView::showRole);
    connect(createButton_, &QPushButton::clicked, this, [this]() { edit(true); });
    connect(editButton_, &QPushButton::clicked, this, [this]() { edit(false); });
    connect(archiveButton_, &QPushButton::clicked, this, &CustomRolesView::archive);
    showRole();
}

void CustomRolesView::reload()
{
    QPointer<CustomRolesView> self(this);
    registry_.fetch(api_, [self](bool ok, const QString& error)
                    {
                        if (self && !ok)
                            showStatus(self->status_, error, true);
                    });
    api_->request("GET", "/api/v1/admin/roles"_s, [self](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (!response.ok)
                      {
                          showRefusal(self->status_, response);
                          return;
                      }
                      const QString current = self->roles_->currentItem()
                                                  ? self->roles_->currentItem()->data(0, Qt::UserRole).toString()
                                                  : QString();
                      self->roles_->clear();
                      self->byCode_.clear();
                      for (const auto& value : response.object.value("roles"_s).toArray())
                      {
                          const QJsonObject role = value.toObject();
                          const QString code = role.value("code"_s).toString();
                          self->byCode_.insert(code, role);
                          const bool system = role.value("system"_s).toBool(true);
                          const int days = role.value("max_days"_s).toInt();
                          auto* item = new QTreeWidgetItem(
                              {system ? Workspace::roleName(code) : role.value("name"_s).toString(),
                               system ? QObject::tr("system") : QObject::tr("custom"),
                               domainText(role.value("domain"_s).toString()),
                               days ? QObject::tr("%n day(s)", nullptr, days) : QObject::tr("none")});
                          item->setData(0, Qt::UserRole, code);
                          self->roles_->addTopLevelItem(item);
                          if (code == current)
                              self->roles_->setCurrentItem(item);
                      }
                      showStatus(self->status_, QObject::tr("%n role(s)", nullptr, self->byCode_.size()));
                  });
}

void CustomRolesView::showRole()
{
    permissions_->clear();
    QTreeWidgetItem* item = roles_->currentItem();
    const QJsonObject role = item ? byCode_.value(item->data(0, Qt::UserRole).toString()) : QJsonObject();
    const bool custom = item && !role.value("system"_s).toBool(true);
    editButton_->setEnabled(custom);
    archiveButton_->setEnabled(custom);
    for (const auto& value : role.value("permissions"_s).toArray())
    {
        const QString code = value.toString();
        const PermissionManager::Permission permission = registry_.get(code);
        auto* row = new QTreeWidgetItem({registry_.nameOf(code), PermissionManager::riskName(permission.risk)});
        row->setToolTip(0, code);
        if (permission.dangerous)
        {
            row->setForeground(0, QColor(0xc6, 0x28, 0x28));
            row->setToolTip(1, QObject::tr("Dangerous: never part of a system role"));
        }
        permissions_->addTopLevelItem(row);
    }
}

void CustomRolesView::edit(bool creating)
{
    QJsonObject role;
    if (!creating)
    {
        QTreeWidgetItem* item = roles_->currentItem();
        if (!item)
            return;
        role = byCode_.value(item->data(0, Qt::UserRole).toString());
    }
    if (!registry_.loaded())
    {
        showStatus(status_, QObject::tr("The list of permissions is not loaded yet."), true);
        return;
    }

    QDialog dialog(this);
    dialog.setWindowTitle(creating ? QObject::tr("New role") : QObject::tr("Change role"));
    dialog.resize(640, 640);
    auto* layout = new QVBoxLayout(&dialog);
    auto* form = new QFormLayout;
    auto* code = new QLineEdit(role.value("code"_s).toString(), &dialog);
    code->setEnabled(creating);
    code->setPlaceholderText("night_operator"_s);
    auto* name = new QLineEdit(role.value("name"_s).toString(), &dialog);
    auto* description = new QPlainTextEdit(role.value("description"_s).toString(), &dialog);
    description->setMaximumHeight(70);
    auto* domain = new QComboBox(&dialog);
    for (const char* value : {"all", "it", "ot"})
        domain->addItem(domainText(QString::fromLatin1(value)), QString::fromLatin1(value));
    domain->setCurrentIndex(qMax(0, domain->findData(role.value("domain"_s).toString("all"_s))));
    auto* days = new QSpinBox(&dialog);
    days->setRange(0, 365);
    days->setSpecialValueText(QObject::tr("no limit"));
    days->setValue(role.value("max_days"_s).toInt());
    form->addRow(QObject::tr("Code"), code);
    form->addRow(QObject::tr("Name"), name);
    form->addRow(QObject::tr("Description"), description);
    form->addRow(QObject::tr("Networks"), domain);
    form->addRow(QObject::tr("Every assignment ends within"), days);
    layout->addLayout(form);

    auto* tree = new QTreeWidget(&dialog);
    tree->setHeaderLabels({QObject::tr("Permission"), QObject::tr("Risk")});
    tree->header()->setSectionResizeMode(0, QHeaderView::Stretch);
    QSet<QString> chosen;
    for (const auto& value : role.value("permissions"_s).toArray())
        chosen.insert(value.toString());
    for (const QString& category : registry_.categories())
    {
        auto* group = new QTreeWidgetItem({PermissionManager::categoryName(category)});
        group->setFlags(group->flags() | Qt::ItemIsUserCheckable | Qt::ItemIsAutoTristate);
        tree->addTopLevelItem(group);
        for (const PermissionManager::Permission& permission : registry_.inCategory(category))
        {
            auto* item = new QTreeWidgetItem({permission.name, PermissionManager::riskName(permission.risk)});
            item->setData(0, Qt::UserRole, permission.code);
            item->setToolTip(0, permission.code);
            item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
            item->setCheckState(0, chosen.contains(permission.code) ? Qt::Checked : Qt::Unchecked);
            if (permission.dangerous)
                item->setForeground(0, QColor(0xc6, 0x28, 0x28));
            group->addChild(item);
        }
    }
    layout->addWidget(tree, 1);
    auto* warning = new QLabel(&dialog);
    warning->setWordWrap(true);
    layout->addWidget(warning);
    auto* box = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
    layout->addWidget(box);

    auto definition = [&]()
    {
        Definition result;
        result.code = code->text().trimmed().toLower();
        result.name = name->text().trimmed();
        result.description = description->toPlainText();
        result.domain = domain->currentData().toString();
        result.maxDays = days->value();
        QTreeWidgetItemIterator iterator(tree);
        for (; *iterator; ++iterator)
            if ((*iterator)->parent() && (*iterator)->checkState(0) == Qt::Checked)
                result.permissions << (*iterator)->data(0, Qt::UserRole).toString();
        return result;
    };
    auto update = [&]()
    {
        const QStringList dangerous = registry_.dangerousOf(definition().permissions);
        warning->setText(dangerous.isEmpty()
                             ? QString()
                             : QObject::tr("Dangerous permissions (%1): everybody with this role can use them "
                                           "inside their access. Give the role only to people who need it.")
                                   .arg(dangerous.size()));
    };
    connect(tree, &QTreeWidget::itemChanged, &dialog, update);
    update();
    connect(box, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    connect(box, &QDialogButtonBox::accepted, &dialog, [&]()
            {
                const QStringList problems = definition().problems(registry_);
                if (!problems.isEmpty())
                {
                    QMessageBox::warning(&dialog, dialog.windowTitle(), problems.join("\n"_s));
                    return;
                }
                dialog.accept();
            });
    if (dialog.exec() != QDialog::Accepted)
        return;

    const Definition result = definition();
    QPointer<CustomRolesView> self(this);
    api_->request(creating ? QByteArray("POST") : QByteArray("PUT"),
                  creating ? "/api/v1/admin/roles"_s : "/api/v1/admin/roles/"_s + result.code,
                  [self](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (!response.ok)
                      {
                          showRefusal(self->status_, response);
                          return;
                      }
                      showStatus(self->status_, QObject::tr("The role was saved."));
                      self->reload();
                  },
                  result.toJson());
}

void CustomRolesView::archive()
{
    QTreeWidgetItem* item = roles_->currentItem();
    if (!item)
        return;
    const QString code = item->data(0, Qt::UserRole).toString();
    QString reason;
    if (!askText(this, QObject::tr("Archive role"),
                 QObject::tr("Every assignment of \"%1\" ends now and stays in the history. Why?").arg(item->text(0)),
                 reason))
        return;
    QPointer<CustomRolesView> self(this);
    api_->request("POST", "/api/v1/admin/roles/"_s + code + "/archive"_s,
                  [self](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (!response.ok)
                      {
                          showRefusal(self->status_, response);
                          return;
                      }
                      showStatus(self->status_, QObject::tr("Archived; %n assignment(s) ended.", nullptr,
                                                            response.object.value("ended_assignments"_s).toInt()));
                      self->reload();
                  },
                  QJsonObject{{"reason"_s, reason}});
}
