#include "protectedoperationdialog.h"

#include "common/notifications/notificationtexts.h"
#include "common/securitykey.h"
#include "operationtexts.h"

#include <QCheckBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QJsonArray>
#include <QLabel>
#include <QLineEdit>
#include <QObject>
#include <QPointer>
#include <QPushButton>
#include <QTreeWidget>
#include <QVBoxLayout>

namespace
{

const QString kOperations = QStringLiteral("/api/v1/operations");
constexpr int kMinimumReason = 5;  // the same as in sg_operation_create

QString consequencesText(const QJsonObject& preview)
{
    const QJsonObject counts = preview.value("counts").toObject();
    QStringList lines;
    const auto add = [&](const char *key, const QString& text)
    {
        const int count = counts.value(QLatin1String(key)).toInt();
        if (count > 0)
            lines.append(text.arg(count));
    };
    add("data_center", QObject::tr("Data centers: %1"));
    add("network_zone", QObject::tr("Networks: %1"));
    add("server_group", QObject::tr("Groups: %1"));
    add("server", QObject::tr("Servers: %1"));
    add("online_servers", QObject::tr("Of them connected now: %1"));
    add("agent", QObject::tr("Agents that will lose access: %1"));
    add("controllers", QObject::tr("Controllers: %1"));
    add("servers_losing_controller", QObject::tr("Other servers left without a controller: %1"));
    add("pending_agent_changes", QObject::tr("Agents with settings not applied yet: %1"));
    add("open_enrollments", QObject::tr("Unfinished agent installations: %1"));
    add("subnet", QObject::tr("Subnets: %1"));
    add("gateway", QObject::tr("Gateways: %1"));
    add("vpn_network", QObject::tr("VPN networks: %1"));
    return lines.join('\n');
}

QString requirementsText(const QJsonObject& preview)
{
    QStringList steps{preview.value("needs_key").toBool() ? QObject::tr("your password and security key")
                                                          : QObject::tr("your password")};
    if (preview.value("needs_second").toBool())
        steps.append(QObject::tr("approval of a second Super Administrator"));
    const int wait = preview.value("wait_seconds").toInt();
    if (wait > 0)
        steps.append(QObject::tr("a wait of ") + OperationTexts::duration(wait));
    return QObject::tr("Required: ") + steps.join(QStringLiteral(", ")) + QLatin1Char('.');
}

} // namespace

ProtectedOperationDialog::ProtectedOperationDialog(ApiClient *api, const Target& target, QWidget *parent)
    : QDialog(parent), api_(api), target_(target)
{
    setWindowTitle(QObject::tr("Protected operation"));
    resize(620, 560);
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(22, 20, 22, 18);
    layout->setSpacing(12);

    auto *title = new QLabel(OperationTexts::action(target.action) + QStringLiteral(": ") + target.name, this);
    title->setTextFormat(Qt::PlainText);
    title->setWordWrap(true);
    title->setStyleSheet(QStringLiteral("font-size: 14pt; font-weight: 700;"));
    layout->addWidget(title);

    level_ = new QLabel(QObject::tr("Central is checking the consequences…"), this);
    level_->setTextFormat(Qt::PlainText);
    level_->setWordWrap(true);
    layout->addWidget(level_);

    consequences_ = new QLabel(this);
    consequences_->setTextFormat(Qt::PlainText);
    consequences_->setWordWrap(true);
    layout->addWidget(consequences_);

    objects_ = new QTreeWidget(this);
    objects_->setRootIsDecorated(false);
    objects_->setHeaderLabels({QObject::tr("What will be affected"), QObject::tr("Type")});
    objects_->header()->setSectionResizeMode(0, QHeaderView::Stretch);
    objects_->header()->setStretchLastSection(false);
    layout->addWidget(objects_, 1);

    children_ = new QCheckBox(this);
    children_->hide();
    layout->addWidget(children_);

    auto *reasonLabel = new QLabel(QObject::tr("Reason (will stay in the log):"), this);
    reason_ = new QLineEdit(this);
    reason_->setMaxLength(1000);
    reasonLabel->setBuddy(reason_);
    layout->addWidget(reasonLabel);
    layout->addWidget(reason_);

    message_ = new QLabel(this);
    message_->setTextFormat(Qt::PlainText);
    message_->setWordWrap(true);
    message_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    layout->addWidget(message_);

    auto *buttons = new QHBoxLayout;
    withdraw_ = new QPushButton(QObject::tr("Cancel operation"), this);
    withdraw_->hide();
    close_ = new QPushButton(QObject::tr("Close"), this);
    proceed_ = new QPushButton(QObject::tr("Request and approve"), this);
    proceed_->setObjectName(QStringLiteral("proceed"));
    for (QPushButton *button : {withdraw_, close_, proceed_})
        button->setAutoDefault(false);  // Enter in the reason must not start anything
    buttons->addWidget(withdraw_);
    buttons->addStretch();
    buttons->addWidget(close_);
    buttons->addWidget(proceed_);
    layout->addLayout(buttons);

    connect(close_, &QPushButton::clicked, this, &ProtectedOperationDialog::reject);
    connect(withdraw_, &QPushButton::clicked, this, &ProtectedOperationDialog::cancelOperation);
    connect(proceed_, &QPushButton::clicked, this, [this]() { operationId_.isEmpty() ? request() : approve(); });
    connect(reason_, &QLineEdit::textChanged, this, &ProtectedOperationDialog::updateButtons);
    connect(children_, &QCheckBox::toggled, this, &ProtectedOperationDialog::updateButtons);

    loadPreview();
}

bool ProtectedOperationDialog::open(ApiClient *api, const Target& target, QWidget *parent)
{
    ProtectedOperationDialog dialog(api, target, parent);
    dialog.exec();
    return !dialog.operationId_.isEmpty();
}

void ProtectedOperationDialog::reject()
{
    if (!busy_)  // the answer of Central or of the key is on its way
        QDialog::reject();
}

void ProtectedOperationDialog::loadPreview()
{
    preview_ = {};
    setBusy(true);
    api_->request("POST", kOperations + QStringLiteral("/preview"),
                  [self = QPointer<ProtectedOperationDialog>(this)](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      self->setBusy(false);
                      if (response.ok)
                          self->showPreview(response.object.value("preview").toObject());
                      else
                      {
                          self->level_->clear();
                          self->showMessage(OperationTexts::error(response), true);
                      }
                  },
                  {{"action", target_.action}, {"object_type", target_.objectType}, {"object_id", target_.objectId}});
}

void ProtectedOperationDialog::showPreview(const QJsonObject& preview)
{
    preview_ = preview;
    const QString level = preview.value("level").toString();
    level_->setText(level + QStringLiteral(". ") + requirementsText(preview));
    level_->setStyleSheet(QStringLiteral("font-weight: 600; color: %1;")
                              .arg(NotificationTexts::levelColor(level.toLower()).name()));

    QString text = consequencesText(preview);
    if (target_.action == QLatin1String("infrastructure.archive"))
        text += QObject::tr("\nThe objects will be archived for 90 days. The log and telemetry are kept.");
    consequences_->setText(text.trimmed());
    consequences_->setVisible(!text.isEmpty());

    objects_->clear();
    for (const QJsonValue& value : preview.value("items").toArray())
    {
        const QJsonObject item = value.toObject();
        new QTreeWidgetItem(objects_, {item.value("name").toString(), OperationTexts::objectType(item.value("type").toString())});
    }
    objects_->resizeColumnToContents(1);

    const bool hasChildren = preview.value("has_children").toBool();
    children_->setText(QObject::tr("Delete with everything inside, objects in total: %1").arg(preview.value("object_count").toInt()));
    children_->setVisible(hasChildren);
    children_->setChecked(false);  // a changed object has to be looked at again

    const QJsonArray blockers = preview.value("blockers").toArray();
    const QString noSecond = QStringLiteral("no_second_super_admin");
    if (!blockers.isEmpty())
        showMessage(OperationTexts::reason(blockers.contains(noSecond) ? noSecond : QStringLiteral("blocked")), true);
    else if (!preview.value("execution_enabled").toBool())
        showMessage(QObject::tr("Carrying out operations is turned off on Central: the request will be saved but not carried "
                                "out."), true);
    updateButtons();
}

void ProtectedOperationDialog::request()
{
    setBusy(true);
    showMessage(QObject::tr("Central is saving the request…"), false);
    api_->request("POST", kOperations,
                  [self = QPointer<ProtectedOperationDialog>(this)](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      self->setBusy(false);
                      if (!response.ok)
                      {
                          self->showMessage(OperationTexts::error(response), true);
                          if (response.code == QLatin1String("object_changed"))
                              self->loadPreview();
                          return;
                      }
                      self->operationId_ = response.object.value("operation").toObject().value("id").toString();
                      self->approve();
                  },
                  {{"action", target_.action}, {"object_type", target_.objectType}, {"object_id", target_.objectId},
                   {"reason", reason_->text().trimmed()}, {"include_children", children_->isChecked()},
                   {"snapshot_hash", preview_.value("snapshot_hash")}});
}

void ProtectedOperationDialog::approve()
{
    setBusy(true);
    showMessage(OperationTexts::confirmationHint(preview_.value("needs_key").toBool()), false);
    const QString path = kOperations + QLatin1Char('/') + operationId_;
    SecurityKey::confirm(api_, path + QStringLiteral("/challenge"), path + QStringLiteral("/approve"), this,
                     [this](const ApiClient::Response& response)
                     {
                         setBusy(false);
                         if (!response.ok)
                         {
                             showMessage(QObject::tr("The operation was created but not approved. ") + OperationTexts::error(response), true);
                             return;
                         }
                         finished_ = true;
                         const bool waiting = response.object.value("operation").toObject().value("status").toString()
                                              == QLatin1String("WAITING");
                         showMessage(waiting
                                         ? QObject::tr(
                                        "Approved. Central will carry out the operation in %1. Until then it can be cancelled on the "
                                        "Operations page.")
                                               .arg(OperationTexts::duration(preview_.value("wait_seconds").toInt()))
                                         : QObject::tr(
                                        "Your approval was accepted. Now another Super Administrator must approve the operation on "
                                        "the Operations page."), false);
                         updateButtons();
                     });
}

void ProtectedOperationDialog::cancelOperation()
{
    setBusy(true);
    api_->request("POST", kOperations + QLatin1Char('/') + operationId_ + QStringLiteral("/cancel"),
                  [self = QPointer<ProtectedOperationDialog>(this)](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      self->finished_ = response.ok;
                      self->setBusy(false);
                      self->showMessage(response.ok ? QObject::tr("The operation was cancelled, nothing was changed.")
                                                    : OperationTexts::error(response), !response.ok);
                  },
                  {{"reason", QObject::tr("Cancelled by the requester before approval")}});
}

void ProtectedOperationDialog::setBusy(bool busy)
{
    busy_ = busy;
    updateButtons();
}

void ProtectedOperationDialog::updateButtons()
{
    const bool requested = !operationId_.isEmpty();
    const bool complete = !preview_.isEmpty() && preview_.value("blockers").toArray().isEmpty()
                          && reason_->text().trimmed().size() >= kMinimumReason
                          && (!preview_.value("has_children").toBool() || children_->isChecked());
    reason_->setEnabled(!busy_ && !requested);
    children_->setEnabled(!busy_ && !requested);
    proceed_->setText(requested ? QObject::tr("Confirm") : QObject::tr("Request and approve"));
    proceed_->setEnabled(!busy_ && (requested || complete));
    proceed_->setVisible(!finished_);
    withdraw_->setEnabled(!busy_);
    withdraw_->setVisible(requested && !finished_);
    close_->setEnabled(!busy_);
}

void ProtectedOperationDialog::showMessage(const QString& text, bool error)
{
    message_->setText(text);
    message_->setStyleSheet(error ? QStringLiteral("color: #C62828; font-weight: 600;") : QString());
}
