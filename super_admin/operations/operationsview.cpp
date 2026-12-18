#include "operationsview.h"

#include "common/notifications/notificationtexts.h"
#include "common/securitykey.h"
#include "operationtexts.h"

#include <QCheckBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QInputDialog>
#include <QJsonArray>
#include <QLabel>
#include <QPointer>
#include <QPushButton>
#include <QScrollArea>
#include <QSignalBlocker>
#include <QSplitter>
#include <QTimer>
#include <QTreeWidget>
#include <QVBoxLayout>

namespace
{

const QString kOperations = QStringLiteral("/api/v1/operations");
constexpr int kRefreshMs = 10000;

bool isOpen(const QString& status)
{
    return status == QLatin1String("PENDING_APPROVAL") || status == QLatin1String("WAITING");
}

bool hasApproval(const QJsonObject& operation, const QString& part)
{
    for (const QJsonValue& value : operation.value("approvals").toArray())
        if (value.toObject().value("part").toString() == part)
            return true;
    return false;
}

QString detailsHtml(const QJsonObject& operation)
{
    QString html;
    const auto row = [&html](const QString& name, const QString& value)
    {
        if (!value.isEmpty())
            html += QStringLiteral("<p style='margin:0 0 8px 0'><span style='color:#89877F'>%1</span><br>%2</p>")
                        .arg(name, value.toHtmlEscaped().replace('\n', QStringLiteral("<br>")));
    };
    const QString status = operation.value("status").toString();
    row(QStringLiteral("Состояние"), OperationTexts::status(status));
    row(QStringLiteral("Почему не выполнена"), OperationTexts::reason(operation.value("error").toString()));
    row(QStringLiteral("Что"), OperationTexts::action(operation.value("action").toString()) + QStringLiteral(": ")
                                  + operation.value("object_name").toString());
    row(QStringLiteral("Причина"), operation.value("reason").toString());
    row(QStringLiteral("Запросил"), operation.value("initiator").toString());
    if (status == QLatin1String("PENDING_APPROVAL"))
        row(QStringLiteral("Подтвердить до"), OperationTexts::time(operation.value("approve_before")));
    if (status == QLatin1String("WAITING"))
        row(QStringLiteral("Будет выполнена после"), OperationTexts::time(operation.value("execute_after")));

    QStringList approvals;
    for (const QJsonValue& value : operation.value("approvals").toArray())
    {
        const QJsonObject approval = value.toObject();
        const bool withKey = approval.value("method").toString() == QLatin1String("security_key");
        approvals.append(QStringLiteral("%1, %2, %3").arg(
            approval.value("username").toString(), OperationTexts::time(approval.value("approved_at")),
            withKey ? QStringLiteral("ключ «%1»").arg(approval.value("key_label").toString()) : QStringLiteral("пароль")));
    }
    if (approvals.isEmpty())
        approvals.append(QStringLiteral("пока нет"));
    if (operation.value("needs_second").toBool() && !hasApproval(operation, QStringLiteral("second")))
        approvals.append(QStringLiteral("нужен второй Super Administrator"));
    row(QStringLiteral("Подтверждения"), approvals.join('\n'));

    QStringList objects;
    const QJsonArray items = operation.value("consequences").toObject().value("items").toArray();
    for (const QJsonValue& value : items)
    {
        if (objects.size() == 30)
        {
            objects.append(QStringLiteral("и ещё %1").arg(items.size() - objects.size()));
            break;
        }
        objects.append(OperationTexts::objectType(value.toObject().value("type").toString()) + QStringLiteral(": ")
                       + value.toObject().value("name").toString());
    }
    row(QStringLiteral("Объектов: %1").arg(operation.value("object_count").toInt()), objects.join('\n'));

    QStringList history;
    for (const QJsonValue& value : operation.value("history").toArray())
    {
        const QJsonObject entry = value.toObject();
        const QString who = entry.value("username").toString();
        const QString why = entry.value("event").toString() == QLatin1String("created")
                                ? QString() : entry.value("details").toObject().value("reason").toString();
        history.append(OperationTexts::time(entry.value("occurred_at")) + QStringLiteral("  ")
                       + OperationTexts::event(entry.value("event").toString())
                       + (who.isEmpty() ? QString() : QStringLiteral(" — ") + who)
                       + (why.isEmpty() ? QString() : QStringLiteral(" (%1)").arg(why)));
    }
    row(QStringLiteral("История"), history.join('\n'));
    return html;
}

} // namespace

OperationsView::OperationsView(ApiClient *api, QWidget *parent)
    : QWidget(parent), api_(api)
{
    auto *layout = new QVBoxLayout(this);
    auto *header = new QHBoxLayout;
    status_ = new QLabel(this);
    status_->setTextFormat(Qt::PlainText);
    status_->setWordWrap(true);
    openOnly_ = new QCheckBox(QStringLiteral("Только открытые"), this);
    auto *refresh = new QPushButton(QStringLiteral("Обновить"), this);
    header->addWidget(status_, 1);
    header->addWidget(openOnly_);
    header->addWidget(refresh);
    layout->addLayout(header);

    auto *splitter = new QSplitter(this);
    list_ = new QTreeWidget(splitter);
    list_->setRootIsDecorated(false);
    list_->setHeaderLabels({QStringLiteral("Создана"), QStringLiteral("Операция"), QStringLiteral("Объект"),
                            QStringLiteral("Уровень"), QStringLiteral("Состояние"), QStringLiteral("Запросил")});
    list_->header()->setSectionResizeMode(QHeaderView::ResizeToContents);

    auto *scroll = new QScrollArea(splitter);
    scroll->setWidgetResizable(true);
    details_ = new QLabel(scroll);
    details_->setTextFormat(Qt::RichText);
    details_->setWordWrap(true);
    details_->setAlignment(Qt::AlignLeft | Qt::AlignTop);
    details_->setMargin(12);
    details_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    scroll->setWidget(details_);
    splitter->setStretchFactor(0, 3);
    splitter->setStretchFactor(1, 2);
    splitter->setSizes({700, 450});
    layout->addWidget(splitter, 1);

    auto *buttons = new QHBoxLayout;
    approve_ = new QPushButton(QStringLiteral("Подтвердить"), this);
    approve_->setObjectName(QStringLiteral("approve"));
    reject_ = new QPushButton(QStringLiteral("Отклонить"), this);
    cancel_ = new QPushButton(QStringLiteral("Отменить операцию"), this);
    buttons->addWidget(approve_);
    buttons->addWidget(reject_);
    buttons->addWidget(cancel_);
    buttons->addStretch();
    layout->addLayout(buttons);

    timer_ = new QTimer(this);
    timer_->setInterval(kRefreshMs);
    connect(timer_, &QTimer::timeout, this, &OperationsView::reload);
    connect(refresh, &QPushButton::clicked, this, &OperationsView::reload);
    connect(openOnly_, &QCheckBox::toggled, this, &OperationsView::reload);
    connect(approve_, &QPushButton::clicked, this, &OperationsView::approve);
    connect(reject_, &QPushButton::clicked, this, [this]()
            { end(QStringLiteral("reject"), QStringLiteral("Почему вы отклоняете операцию?")); });
    connect(cancel_, &QPushButton::clicked, this, [this]()
            { end(QStringLiteral("cancel"), QStringLiteral("Почему вы отменяете операцию?")); });
    connect(list_, &QTreeWidget::itemSelectionChanged, this, [this]()
            {
                const QList<QTreeWidgetItem*> selected = list_->selectedItems();
                selectedId_ = selected.isEmpty() ? QString() : selected.first()->data(0, Qt::UserRole).toString();
                showDetails({});
                loadDetails();
            });
    showDetails({});
}

void OperationsView::showEvent(QShowEvent *event)
{
    QWidget::showEvent(event);
    reload();
    timer_->start();
}

void OperationsView::hideEvent(QHideEvent *event)
{
    timer_->stop();
    QWidget::hideEvent(event);
}

void OperationsView::reload()
{
    api_->request("GET", kOperations + (openOnly_->isChecked() ? QStringLiteral("?open_only=true") : QString()),
                  [self = QPointer<OperationsView>(this)](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (response.ok)
                          self->showList(response.object.value("operations").toArray());
                      else if (!self->working_)
                          self->showStatus(OperationTexts::error(response), true);
                  });
}

void OperationsView::showList(const QJsonArray& operations)
{
    int open = 0;
    double executed = 0;
    {
        const QSignalBlocker blocker(list_);
        list_->clear();
        for (const QJsonValue& value : operations)
        {
            const QJsonObject operation = value.toObject();
            const QString status = operation.value("status").toString();
            const QString level = operation.value("level").toString();
            open += isOpen(status) ? 1 : 0;
            if (status == QLatin1String("EXECUTED"))
                executed = qMax(executed, operation.value("finished_at").toDouble());
            auto *item = new QTreeWidgetItem(
                list_, {OperationTexts::time(operation.value("created_at")),
                        OperationTexts::action(operation.value("action").toString()),
                        operation.value("object_name").toString(), level, OperationTexts::status(status),
                        operation.value("initiator").toString()});
            item->setForeground(3, NotificationTexts::levelColor(level.toLower()));
            item->setData(0, Qt::UserRole, operation.value("id").toString());
            if (operation.value("id").toString() == selectedId_)
                list_->setCurrentItem(item);
        }
        if (list_->selectedItems().isEmpty())
            selectedId_.clear();
    }
    if (!working_)
        showStatus(operations.isEmpty() ? QStringLiteral("Операций нет.") : QStringLiteral("Открытых операций: %1").arg(open), false);
    if (selectedId_.isEmpty())
        showDetails({});
    else
        loadDetails();

    const bool news = lastExecuted_ >= 0 && executed > lastExecuted_;
    if (!openOnly_->isChecked())
        lastExecuted_ = executed;
    if (news && onExecuted)
        onExecuted();
}

void OperationsView::loadDetails()
{
    if (selectedId_.isEmpty())
        return;
    api_->request("GET", kOperations + QLatin1Char('/') + selectedId_,
                  [self = QPointer<OperationsView>(this), id = selectedId_](const ApiClient::Response& response)
                  {
                      if (self && id == self->selectedId_)
                          self->showDetails(response.ok ? response.object.value("operation").toObject() : QJsonObject());
                  });
}

void OperationsView::showDetails(const QJsonObject& operation)
{
    if (!operation.isEmpty())
        needsKey_ = operation.value("needs_key").toBool();
    const bool own = operation.value("own").toBool();
    const bool pending = operation.value("status").toString() == QLatin1String("PENDING_APPROVAL");
    const bool missing = own ? !hasApproval(operation, QStringLiteral("initiator"))
                             : operation.value("needs_second").toBool() && !hasApproval(operation, QStringLiteral("second"));
    const bool canEnd = operation.value("can_cancel").toBool() && !working_;
    approve_->setEnabled(pending && missing && !working_);
    reject_->setEnabled(canEnd && !own);
    cancel_->setEnabled(canEnd);

    const QString html = operation.isEmpty() ? QStringLiteral("<span style='color:#89877F'>Выберите операцию.</span>")
                                             : detailsHtml(operation);
    if (details_->text() != html)  // a refresh must not lose the marked text
        details_->setText(html);
}

void OperationsView::approve()
{
    working_ = true;
    showDetails({});
    showStatus(OperationTexts::confirmationHint(needsKey_), false);
    const QString path = kOperations + QLatin1Char('/') + selectedId_;
    SecurityKey::confirm(api_, path + QStringLiteral("/challenge"), path + QStringLiteral("/approve"), this,
                     [this](const ApiClient::Response& response)
                     {
                         showStatus(response.ok ? QStringLiteral("Подтверждение принято.") : OperationTexts::error(response),
                                    !response.ok);
                         reload();  // while working_ is set, so that the message stays
                         QTimer::singleShot(0, this, [this]() { working_ = false; });
                     });
}

void OperationsView::end(const QString& action, const QString& question)
{
    const QString id = selectedId_;
    bool accepted = false;
    QPointer<OperationsView> self(this);
    const QString reason = QInputDialog::getText(this, QStringLiteral("Защищённая операция"), question,
                                                 QLineEdit::Normal, QString(), &accepted).trimmed();
    if (!self || !accepted)
        return;
    api_->request("POST", kOperations + QLatin1Char('/') + id + QLatin1Char('/') + action,
                  [self](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      self->reload();
                      if (!response.ok)
                          self->showStatus(OperationTexts::error(response), true);
                  },
                  {{"reason", reason}});
}

void OperationsView::showStatus(const QString& text, bool error)
{
    status_->setText(text);
    status_->setStyleSheet(error ? QStringLiteral("color: #C62828; font-weight: 600;") : QString());
}
