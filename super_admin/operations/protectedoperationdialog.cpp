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
    add("data_center", QStringLiteral("Дата-центров: %1"));
    add("network_zone", QStringLiteral("Сетей: %1"));
    add("server_group", QStringLiteral("Групп: %1"));
    add("server", QStringLiteral("Серверов: %1"));
    add("online_servers", QStringLiteral("Из них сейчас на связи: %1"));
    add("agent", QStringLiteral("Агентов потеряют доступ: %1"));
    add("controllers", QStringLiteral("Контроллеров: %1"));
    add("servers_losing_controller", QStringLiteral("Других серверов останутся без контроллера: %1"));
    add("pending_agent_changes", QStringLiteral("Агентов с неприменёнными настройками: %1"));
    add("open_enrollments", QStringLiteral("Незавершённых установок агента: %1"));
    add("subnet", QStringLiteral("Подсетей: %1"));
    add("gateway", QStringLiteral("Шлюзов: %1"));
    add("vpn_network", QStringLiteral("VPN-сетей: %1"));
    return lines.join('\n');
}

QString requirementsText(const QJsonObject& preview)
{
    QStringList steps{preview.value("needs_key").toBool() ? QStringLiteral("ваш пароль и ключ безопасности")
                                                          : QStringLiteral("ваш пароль")};
    if (preview.value("needs_second").toBool())
        steps.append(QStringLiteral("подтверждение второго Super Administrator"));
    const int wait = preview.value("wait_seconds").toInt();
    if (wait > 0)
        steps.append(QStringLiteral("ожидание ") + OperationTexts::duration(wait));
    return QStringLiteral("Нужно: ") + steps.join(QStringLiteral(", ")) + QLatin1Char('.');
}

} // namespace

ProtectedOperationDialog::ProtectedOperationDialog(ApiClient *api, const Target& target, QWidget *parent)
    : QDialog(parent), api_(api), target_(target)
{
    setWindowTitle(QStringLiteral("Защищённая операция"));
    resize(620, 560);
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(22, 20, 22, 18);
    layout->setSpacing(12);

    auto *title = new QLabel(OperationTexts::action(target.action) + QStringLiteral(": ") + target.name, this);
    title->setTextFormat(Qt::PlainText);
    title->setWordWrap(true);
    title->setStyleSheet(QStringLiteral("font-size: 14pt; font-weight: 700;"));
    layout->addWidget(title);

    level_ = new QLabel(QStringLiteral("Central проверяет последствия…"), this);
    level_->setTextFormat(Qt::PlainText);
    level_->setWordWrap(true);
    layout->addWidget(level_);

    consequences_ = new QLabel(this);
    consequences_->setTextFormat(Qt::PlainText);
    consequences_->setWordWrap(true);
    layout->addWidget(consequences_);

    objects_ = new QTreeWidget(this);
    objects_->setRootIsDecorated(false);
    objects_->setHeaderLabels({QStringLiteral("Что будет затронуто"), QStringLiteral("Тип")});
    objects_->header()->setSectionResizeMode(0, QHeaderView::Stretch);
    objects_->header()->setStretchLastSection(false);
    layout->addWidget(objects_, 1);

    children_ = new QCheckBox(this);
    children_->hide();
    layout->addWidget(children_);

    auto *reasonLabel = new QLabel(QStringLiteral("Причина (останется в журнале):"), this);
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
    withdraw_ = new QPushButton(QStringLiteral("Отменить операцию"), this);
    withdraw_->hide();
    close_ = new QPushButton(QStringLiteral("Закрыть"), this);
    proceed_ = new QPushButton(QStringLiteral("Запросить и подтвердить"), this);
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
        text += QStringLiteral("\nОбъекты уйдут в архив на 90 дней. Журнал и телеметрия сохранятся.");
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
    const bool update = target_.objectType == QLatin1String("update_plan");
    children_->setText((update ? QStringLiteral("Обновить все серверы из списка: %1") : QStringLiteral("Удалить и всё внутри, всего объектов: %1")).arg(preview.value("object_count").toInt()));
    children_->setVisible(hasChildren);
    children_->setChecked(false);  // a changed object has to be looked at again

    const QJsonArray blockers = preview.value("blockers").toArray();
    const QString noSecond = QStringLiteral("no_second_super_admin");
    if (!blockers.isEmpty())
        showMessage(OperationTexts::reason(blockers.contains(noSecond) ? noSecond : update ? blockers.first().toString() : QStringLiteral("blocked")), true);
    else if (!preview.value("execution_enabled").toBool())
        showMessage(QStringLiteral("Исполнение операций на Central выключено: запрос сохранится, но выполнен не будет."), true);
    updateButtons();
}

void ProtectedOperationDialog::request()
{
    setBusy(true);
    showMessage(QStringLiteral("Central сохраняет запрос…"), false);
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
                             showMessage(QStringLiteral("Операция создана, но не подтверждена. ") + OperationTexts::error(response), true);
                             return;
                         }
                         finished_ = true;
                         const bool waiting = response.object.value("operation").toObject().value("status").toString()
                                              == QLatin1String("WAITING");
                         showMessage(waiting
                                         ? QStringLiteral("Подтверждено. Central выполнит операцию через %1. До этого её можно "
                                                          "отменить на странице Operations.")
                                               .arg(OperationTexts::duration(preview_.value("wait_seconds").toInt()))
                                         : QStringLiteral("Ваше подтверждение принято. Теперь операцию должен подтвердить другой "
                                                          "Super Administrator на странице Operations."), false);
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
                      self->showMessage(response.ok ? QStringLiteral("Операция отменена, ничего не изменено.")
                                                    : OperationTexts::error(response), !response.ok);
                  },
                  {{"reason", QStringLiteral("Отменено инициатором до подтверждения")}});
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
    proceed_->setText(requested ? QStringLiteral("Подтвердить") : QStringLiteral("Запросить и подтвердить"));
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
