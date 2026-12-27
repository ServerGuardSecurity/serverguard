#include "policiesview.h"

#include "workparts.h"

#include "common/uistrings.h"

#include <QComboBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QRegularExpression>
#include <QSplitter>
#include <QTabWidget>
#include <QTreeWidget>
#include <QTreeWidgetItem>
#include <QVBoxLayout>

using namespace WorkParts;

namespace
{

QString kindText(const QString& kind)
{
    return kind == "allowed_ports"_s ? QObject::tr("Allowed open ports") : QObject::tr("Required agent modules");
}

QString scopeText(const QJsonObject& policy)
{
    const QString scope = policy.value("scope"_s).toString();
    const QString target = policy.value("target"_s).toObject().value("name"_s).toString();
    if (scope == "global"_s)
        return QObject::tr("Whole organization");
    if (scope == "data_center"_s)
        return QObject::tr("Data center %1").arg(target);
    if (scope == "network_zone"_s)
        return QObject::tr("Network %1").arg(target);
    if (scope == "server_group"_s)
        return QObject::tr("Group %1").arg(target);
    return QObject::tr("Server %1").arg(target);
}

// "tcp/22, udp/53"  <->  [{"protocol": "tcp", "port": 22}, ...]
QString rulesText(const QString& kind, const QJsonObject& rules)
{
    QStringList parts;
    if (kind == "allowed_ports"_s)
        for (const QJsonValue& value : rules.value("allowed"_s).toArray())
            parts.append("%1/%2"_s.arg(value.toObject().value("protocol"_s).toString())
                             .arg(value.toObject().value("port"_s).toInt()));
    else
        for (const QJsonValue& value : rules.value("modules"_s).toArray())
            parts.append(value.toString());
    return parts.join(", "_s);
}

bool parseRules(const QString& kind, const QString& text, QJsonObject& rules)
{
    const QStringList parts = text.split(QRegularExpression("[,;\\s]+"_s), Qt::SkipEmptyParts);
    QJsonArray items;
    if (kind == "allowed_ports"_s)
    {
        static const QRegularExpression port("^(tcp|udp)/(\\d{1,5})$"_s, QRegularExpression::CaseInsensitiveOption);
        for (const QString& part : parts)
        {
            const QRegularExpressionMatch match = port.match(part);
            const int number = match.captured(2).toInt();
            if (!match.hasMatch() || number < 1 || number > 65535)
                return false;
            items.append(QJsonObject{{"protocol"_s, match.captured(1).toLower()}, {"port"_s, number}});
        }
        rules = {{"allowed"_s, items}, {"exposures"_s, QJsonArray{"network"_s, "internet"_s, "all"_s}}};
        return true;
    }
    if (parts.isEmpty())
        return false;
    for (const QString& part : parts)
        items.append(part);
    rules = {{"modules"_s, items}};
    return true;
}

}

PoliciesView::PoliciesView(ApiClient* api, QWidget* parent) : QWidget(parent), api_(api)
{
    auto* layout = new QVBoxLayout(this);
    auto* bar = new QHBoxLayout;
    auto* refresh = new QPushButton(QObject::tr("Refresh"), this);
    createButton_ = new QPushButton(QObject::tr("New policy..."), this);
    editButton_ = new QPushButton(QObject::tr("Change rules..."), this);
    toggleButton_ = new QPushButton(QObject::tr("Turn off"), this);
    archiveButton_ = new QPushButton(QObject::tr("Archive..."), this);
    for (QPushButton* button : {createButton_, editButton_, toggleButton_, archiveButton_})
        button->setVisible(false);
    bar->addWidget(refresh);
    bar->addStretch(1);
    for (QPushButton* button : {createButton_, editButton_, toggleButton_, archiveButton_})
        bar->addWidget(button);
    layout->addLayout(bar);

    auto* tabs = new QTabWidget(this);
    auto* policies = new QSplitter(Qt::Horizontal);
    list_ = table({QObject::tr("Policy"), QObject::tr("Kind"), QObject::tr("Covers"), QObject::tr("State"),
                   QObject::tr("Version")}, policies);
    auto* detail = new QSplitter(Qt::Vertical, policies);
    details_ = new QPlainTextEdit(detail);
    details_->setReadOnly(true);
    versions_ = table({QObject::tr("Version"), QObject::tr("When"), QObject::tr("Who"), QObject::tr("Why"),
                       QObject::tr("Rules")}, detail);
    policies->addWidget(list_);
    policies->addWidget(detail);
    tabs->addTab(policies, QObject::tr("Policies"));
    auto* violations = new QWidget;
    auto* violationsLayout = new QVBoxLayout(violations);
    violations_ = table({QObject::tr("Server"), QObject::tr("Policy"), QObject::tr("Violation")}, violations);
    violationsLayout->addWidget(new QLabel(QObject::tr("Checked against what the agents report now. Servers whose "
                                                       "agent never reported are not checked."), violations));
    violationsLayout->addWidget(violations_, 1);
    tabs->addTab(violations, QObject::tr("Violations"));
    layout->addWidget(tabs, 1);
    status_ = statusLine(this);
    layout->addWidget(status_);

    connect(refresh, &QPushButton::clicked, this, &PoliciesView::reload);
    connect(createButton_, &QPushButton::clicked, this, &PoliciesView::create);
    connect(editButton_, &QPushButton::clicked, this, &PoliciesView::edit);
    connect(toggleButton_, &QPushButton::clicked, this, &PoliciesView::toggle);
    connect(archiveButton_, &QPushButton::clicked, this, &PoliciesView::archive);
    connect(tabs, &QTabWidget::currentChanged, this, [this](int index) { if (index == 1) loadViolations(); });
    connect(list_, &QTreeWidget::itemSelectionChanged, this, [this]()
            {
                const QList<QTreeWidgetItem*> chosen = list_->selectedItems();
                if (!chosen.isEmpty())
                    showPolicy(chosen.first()->data(0, Qt::UserRole).toString());
            });
}

void PoliciesView::reload()
{
    api_->request("GET", "/api/v1/security/policies"_s,
                  [self = QPointer<PoliciesView>(this)](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (!response.ok)
                          return showRefusal(self->status_, response);
                      self->createButton_->setVisible(response.object.value("can_manage"_s).toBool());
                      self->list_->clear();
                      for (const QJsonValue& value : response.object.value("policies"_s).toArray())
                      {
                          const QJsonObject policy = value.toObject();
                          const bool archived = !policy.value("archived_at"_s).isNull();
                          auto* item = new QTreeWidgetItem(self->list_);
                          item->setText(0, policy.value("name"_s).toString());
                          item->setText(1, kindText(policy.value("kind"_s).toString()));
                          item->setText(2, scopeText(policy));
                          item->setText(3, archived ? QObject::tr("Archived")
                                           : policy.value("enabled"_s).toBool() ? QObject::tr("In force")
                                                                              : QObject::tr("Turned off"));
                          item->setText(4, QString::number(policy.value("version"_s).toInt()));
                          item->setData(0, Qt::UserRole, policy.value("public_id"_s).toString());
                      }
                  });
}

void PoliciesView::showPolicy(const QString& publicId)
{
    current_ = publicId;
    api_->request("GET", "/api/v1/security/policies/"_s + publicId,
                  [self = QPointer<PoliciesView>(this), publicId](const ApiClient::Response& response)
                  {
                      if (!self || self->current_ != publicId)
                          return;
                      if (!response.ok)
                          return showRefusal(self->status_, response);
                      self->shown_ = response.object;
                      const QJsonObject policy = response.object.value("policy"_s).toObject();
                      const QString kind = policy.value("kind"_s).toString();
                      self->details_->setPlainText(
                          QStringList{policy.value("name"_s).toString(), kindText(kind), scopeText(policy),
                                      QObject::tr("Rules: %1").arg(rulesText(kind, policy.value("rules"_s).toObject())),
                                      QObject::tr("Created by %1, last changed by %2 at %3")
                                          .arg(policy.value("created_by"_s).toString(),
                                               policy.value("updated_by"_s).toString(),
                                               when(policy.value("updated_at"_s).toString())),
                                      QString(), policy.value("description"_s).toString()}
                              .join('\n'));
                      self->versions_->clear();
                      for (const QJsonValue& value : response.object.value("versions"_s).toArray())
                      {
                          const QJsonObject version = value.toObject();
                          new QTreeWidgetItem(self->versions_,
                                              {QString::number(version.value("version"_s).toInt()),
                                               when(version.value("changed_at"_s).toString()),
                                               version.value("changed_by"_s).toString(),
                                               version.value("reason"_s).toString(),
                                               rulesText(kind, version.value("rules"_s).toObject())});
                      }
                      const bool manage = response.object.value("can_manage"_s).toBool();
                      for (QPushButton* button : {self->editButton_, self->toggleButton_, self->archiveButton_})
                          button->setVisible(manage);
                      self->toggleButton_->setText(policy.value("enabled"_s).toBool() ? QObject::tr("Turn off")
                                                                                      : QObject::tr("Turn on"));
                  });
}

void PoliciesView::send(const QByteArray& method, const QString& path, const QJsonObject& body, const QString& done)
{
    api_->request(method, path,
                  [self = QPointer<PoliciesView>(this), done](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (!response.ok)
                          return showRefusal(self->status_, response);
                      showStatus(self->status_, done);
                      self->reload();
                      if (!self->current_.isEmpty())
                          self->showPolicy(self->current_);
                  },
                  body);
}

void PoliciesView::create()
{
    QDialog dialog(this);
    dialog.setWindowTitle(QObject::tr("New security policy"));
    auto* form = new QFormLayout(&dialog);
    auto* name = new QLineEdit(&dialog);
    auto* kind = new QComboBox(&dialog);
    kind->addItem(kindText("allowed_ports"_s), "allowed_ports"_s);
    kind->addItem(kindText("required_modules"_s), "required_modules"_s);
    auto* target = new QComboBox(&dialog);
    target->addItem(QObject::tr("Whole organization"), QStringList{"global"_s, QString()});
    api_->request("GET", "/api/v1/infrastructure/catalog"_s,
                  [target = QPointer<QComboBox>(target)](const ApiClient::Response& response)
                  {
                      if (!target || !response.ok)
                          return;
                      const std::pair<const char*, const char*> parts[] = {
                          {"data_centers", "data_center"}, {"networks", "network_zone"}, {"server_groups", "server_group"}};
                      for (const auto& [key, scope] : parts)
                          for (const QJsonValue& value : response.object.value(QString::fromLatin1(key)).toArray())
                          {
                              const QJsonObject node = value.toObject();
                              QJsonObject fake{{"scope"_s, QString::fromLatin1(scope)},
                                               {"target"_s, QJsonObject{{"name"_s, node.value("name"_s)}}}};
                              target->addItem(scopeText(fake), QStringList{QString::fromLatin1(scope),
                                                                           node.value("public_id"_s).toString()});
                          }
                  });
    auto* rules = new QLineEdit(&dialog);
    rules->setPlaceholderText(QObject::tr("tcp/22, tcp/443  or  ssh, users, ports"));
    auto* description = new QPlainTextEdit(&dialog);
    form->addRow(QObject::tr("Name"), name);
    form->addRow(QObject::tr("Kind"), kind);
    form->addRow(QObject::tr("Covers"), target);
    form->addRow(QObject::tr("Rules"), rules);
    form->addRow(QObject::tr("Description"), description);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
    form->addRow(buttons);
    QJsonObject parsed;
    connect(buttons, &QDialogButtonBox::accepted, &dialog, [&]()
            {
                if (name->text().trimmed().size() >= 3 && parseRules(kind->currentData().toString(), rules->text(), parsed))
                    dialog.accept();
                else
                    rules->setStyleSheet("border: 1px solid #B64236;"_s);
            });
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    dialog.resize(560, 360);
    if (dialog.exec() != QDialog::Accepted)
        return;
    const QStringList chosen = target->currentData().toStringList();
    QJsonObject body{{"name"_s, name->text().trimmed()}, {"kind"_s, kind->currentData().toString()},
                     {"scope"_s, chosen.value(0)}, {"rules"_s, parsed}, {"description"_s, description->toPlainText()}};
    if (!chosen.value(1).isEmpty())
        body.insert("target"_s, chosen.value(1));
    send("POST", "/api/v1/security/policies"_s, body, QObject::tr("The policy is created."));
}

void PoliciesView::edit()
{
    const QJsonObject policy = shown_.value("policy"_s).toObject();
    const QString kind = policy.value("kind"_s).toString();
    QString text = rulesText(kind, policy.value("rules"_s).toObject());
    if (!askText(this, QObject::tr("Change rules"), kindText(kind) + ":"_s, text, true, false))
        return;
    QJsonObject rules;
    if (!parseRules(kind, text, rules))
        return showStatus(status_, QObject::tr("The rules are not valid. Example: tcp/22, udp/53."), true);
    QString reason;
    if (!askText(this, QObject::tr("Change rules"), QObject::tr("Why is the policy changed?"), reason))
        return;
    send("PATCH", "/api/v1/security/policies/"_s + current_, {{"rules"_s, rules}, {"reason"_s, reason}},
         QObject::tr("A new version of the policy is saved."));
}

void PoliciesView::toggle()
{
    const bool enabled = shown_.value("policy"_s).toObject().value("enabled"_s).toBool();
    QString reason;
    if (!askText(this, enabled ? QObject::tr("Turn off") : QObject::tr("Turn on"), QObject::tr("Reason:"), reason))
        return;
    send("PATCH", "/api/v1/security/policies/"_s + current_, {{"enabled"_s, !enabled}, {"reason"_s, reason}},
         QObject::tr("Saved."));
}

void PoliciesView::archive()
{
    QString reason;
    if (!askText(this, QObject::tr("Archive"),
                 QObject::tr("The policy stops applying; it and its versions stay. Reason:"), reason))
        return;
    send("POST", "/api/v1/security/policies/%1/archive"_s.arg(current_), {{"reason"_s, reason}},
         QObject::tr("The policy is archived."));
}

void PoliciesView::loadViolations()
{
    api_->request("GET", "/api/v1/security/violations"_s,
                  [self = QPointer<PoliciesView>(this)](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (!response.ok)
                          return showRefusal(self->status_, response);
                      self->violations_->clear();
                      for (const QJsonValue& value : response.object.value("violations"_s).toArray())
                      {
                          const QJsonObject item = value.toObject();
                          const QString kind = item.value("kind"_s).toString();
                          QString text = item.value("detail"_s).toString();
                          if (kind == "port_not_allowed"_s)
                              text = QObject::tr("Port %1 is open (%2)").arg(text, item.value("exposure"_s).toString());
                          else if (kind == "module_missing"_s)
                              text = QObject::tr("Module %1 does not run").arg(text);
                          else if (kind == "module_disabled"_s)
                              text = QObject::tr("Module %1 is turned off").arg(text);
                          else if (kind == "module_failing"_s)
                              text = QObject::tr("Module %1 fails").arg(text);
                          new QTreeWidgetItem(self->violations_,
                                              {item.value("server"_s).toObject().value("name"_s).toString(),
                                               item.value("policy"_s).toObject().value("name"_s).toString(), text});
                      }
                      showStatus(self->status_, QObject::tr("%n violation(s).", nullptr,
                                                            self->violations_->topLevelItemCount()));
                  });
}
