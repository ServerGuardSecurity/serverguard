#include "maintenanceview.h"

#include "workparts.h"

#include "common/uistrings.h"
#include "common/workspace.h"

#include <QCheckBox>
#include <QComboBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QInputDialog>
#include <QJsonArray>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QSplitter>
#include <QTimer>
#include <QTreeWidget>
#include <QTreeWidgetItem>
#include <QUrlQuery>
#include <QVBoxLayout>

using namespace WorkParts;

MaintenanceView::MaintenanceView(ApiClient* api, QWidget* parent) : QWidget(parent), api_(api)
{
    buildUi();
    ticker_ = new QTimer(this);
    connect(ticker_, &QTimer::timeout, this, &MaintenanceView::updateTimer);
    ticker_->start(30000);
}

void MaintenanceView::buildUi()
{
    auto* layout = new QVBoxLayout(this);
    timer_ = new QLabel(this);
    timer_->setVisible(false);
    timer_->setStyleSheet(
        "background: #F8F1E3; color: #7A5418; border: 1px solid #E8D6B0; border-radius: 6px; padding: 8px;"_s);
    layout->addWidget(timer_);

    auto* filters = new QHBoxLayout;
    statusFilter_ = new QComboBox(this);
    statusFilter_->addItem(QObject::tr("Not finished"), "open,assigned,in_progress"_s);
    statusFilter_->addItem(QObject::tr("All"), QString());
    for (const char* code : {"open", "assigned", "in_progress", "done", "cancelled"})
        statusFilter_->addItem(taskStatusText(QString::fromLatin1(code)), QString::fromLatin1(code));
    mineOnly_ = new QCheckBox(QObject::tr("Assigned to me"), this);
    auto* refresh = new QPushButton(QObject::tr("Refresh"), this);
    createButton_ = new QPushButton(QObject::tr("New request..."), this);
    createButton_->setVisible(false);
    filters->addWidget(statusFilter_);
    filters->addWidget(mineOnly_);
    filters->addStretch(1);
    filters->addWidget(refresh);
    filters->addWidget(createButton_);
    layout->addLayout(filters);

    auto* splitter = new QSplitter(Qt::Horizontal, this);
    list_ = table({QObject::tr("Number"), QObject::tr("Work"), QObject::tr("Server"), QObject::tr("Priority"),
                   QObject::tr("Status"), QObject::tr("Assignee"), QObject::tr("Due")}, splitter);
    splitter->addWidget(list_);
    auto* detail = new QWidget(splitter);
    auto* detailLayout = new QVBoxLayout(detail);
    detailLayout->setContentsMargins(0, 0, 0, 0);
    title_ = new QLabel(QObject::tr("Choose a task."), detail);
    title_->setWordWrap(true);
    title_->setStyleSheet("font-size: 15px; font-weight: 600;"_s);
    details_ = new QPlainTextEdit(detail);
    details_->setReadOnly(true);
    auto* actions = new QHBoxLayout;
    assignButton_ = new QPushButton(QObject::tr("Assign..."), detail);
    startButton_ = new QPushButton(QObject::tr("Start work"), detail);
    completeButton_ = new QPushButton(QObject::tr("Finish with a report..."), detail);
    cancelButton_ = new QPushButton(QObject::tr("Cancel..."), detail);
    commentButton_ = new QPushButton(QObject::tr("Comment..."), detail);
    for (QPushButton* button : {assignButton_, startButton_, completeButton_, cancelButton_, commentButton_})
    {
        button->setEnabled(false);
        actions->addWidget(button);
    }
    actions->addStretch(1);
    history_ = table({QObject::tr("When"), QObject::tr("Who"), QObject::tr("What"), QObject::tr("Text")}, detail);
    detailLayout->addWidget(title_);
    detailLayout->addWidget(details_, 2);
    detailLayout->addLayout(actions);
    detailLayout->addWidget(history_, 3);
    splitter->addWidget(detail);
    splitter->setStretchFactor(0, 3);
    splitter->setStretchFactor(1, 2);
    layout->addWidget(splitter, 1);
    status_ = statusLine(this);
    layout->addWidget(status_);

    connect(refresh, &QPushButton::clicked, this, &MaintenanceView::reload);
    connect(statusFilter_, &QComboBox::currentIndexChanged, this, &MaintenanceView::reload);
    connect(mineOnly_, &QCheckBox::toggled, this, &MaintenanceView::reload);
    connect(createButton_, &QPushButton::clicked, this, &MaintenanceView::create);
    connect(list_, &QTreeWidget::itemSelectionChanged, this, [this]()
            {
                const QList<QTreeWidgetItem*> chosen = list_->selectedItems();
                if (!chosen.isEmpty())
                    showTask(chosen.first()->data(0, Qt::UserRole).toString());
            });
    connect(assignButton_, &QPushButton::clicked, this, &MaintenanceView::assign);
    connect(startButton_, &QPushButton::clicked, this, [this]() { step("start"_s); });
    connect(completeButton_, &QPushButton::clicked, this, [this]() { step("complete"_s); });
    connect(cancelButton_, &QPushButton::clicked, this, [this]() { step("cancel"_s); });
    connect(commentButton_, &QPushButton::clicked, this, &MaintenanceView::comment);
}

void MaintenanceView::setAccessEnd(const QDateTime& end)
{
    accessEnd_ = end;
    updateTimer();
}

void MaintenanceView::updateTimer()
{
    if (!accessEnd_.isValid())
    {
        timer_->setVisible(false);
        return;
    }
    timer_->setVisible(true);
    if (accessEnd_ <= QDateTime::currentDateTimeUtc())
    {
        timer_->setText(QObject::tr("Your temporary access has ended. Central refuses every further action; "
                                    "ask a Super Administrator for a new period."));
        return;
    }
    timer_->setText(QObject::tr("Temporary access until %1 (%2 left). It is not extended automatically.")
                        .arg(accessEnd_.toLocalTime().toString("dd.MM.yyyy HH:mm"_s), timeLeftText(accessEnd_)));
}

void MaintenanceView::reload()
{
    QUrlQuery query;
    if (!statusFilter_->currentData().toString().isEmpty())
        query.addQueryItem("status"_s, statusFilter_->currentData().toString());
    if (mineOnly_->isChecked())
        query.addQueryItem("mine"_s, "true"_s);
    api_->request("GET", "/api/v1/maintenance/tasks?"_s + query.toString(QUrl::FullyEncoded),
                  [self = QPointer<MaintenanceView>(this)](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (!response.ok)
                          return showRefusal(self->status_, response);
                      const QJsonObject can = response.object.value("can"_s).toObject();
                      self->canAssign_ = can.value("assign"_s).toBool();
                      self->createButton_->setVisible(can.value("request"_s).toBool() || self->canAssign_);
                      self->list_->clear();
                      QTreeWidgetItem* again = nullptr;
                      for (const QJsonValue& value : response.object.value("tasks"_s).toArray())
                      {
                          const QJsonObject task = value.toObject();
                          auto* item = new QTreeWidgetItem(self->list_);
                          item->setText(0, task.value("reference"_s).toString());
                          item->setText(1, task.value("title"_s).toString());
                          item->setText(2, task.value("server"_s).toObject().value("name"_s).toString());
                          item->setText(3, priorityText(task.value("priority"_s).toString()));
                          item->setText(4, taskStatusText(task.value("status"_s).toString()));
                          item->setText(5, task.value("assignee"_s).toObject().value("username"_s).toString());
                          item->setText(6, when(task.value("due_at"_s).toString()));
                          item->setData(0, Qt::UserRole, task.value("public_id"_s).toString());
                          if (task.value("public_id"_s).toString() == self->current_)
                              again = item;
                      }
                      showStatus(self->status_, QObject::tr("%n task(s).", nullptr, self->list_->topLevelItemCount()));
                      if (again)
                          self->list_->setCurrentItem(again);
                  });
}

void MaintenanceView::showTask(const QString& publicId)
{
    current_ = publicId;
    api_->request("GET", "/api/v1/maintenance/tasks/"_s + publicId,
                  [self = QPointer<MaintenanceView>(this), publicId](const ApiClient::Response& response)
                  {
                      if (!self || self->current_ != publicId)
                          return;
                      if (!response.ok)
                          return showRefusal(self->status_, response);
                      self->render(response.object);
                  });
}

void MaintenanceView::render(const QJsonObject& answer)
{
    shown_ = answer;
    const QJsonObject task = answer.value("task"_s).toObject();
    title_->setText("%1  %2"_s.arg(task.value("reference"_s).toString(), task.value("title"_s).toString()));
    const QJsonObject server = task.value("server"_s).toObject();
    QStringList lines = {
        QObject::tr("Server: %1 (%2)").arg(server.value("name"_s).toString(), server.value("network"_s).toString()),
        QObject::tr("Status: %1").arg(taskStatusText(task.value("status"_s).toString())),
        QObject::tr("Priority: %1").arg(priorityText(task.value("priority"_s).toString())),
        QObject::tr("Requested by: %1, %2").arg(task.value("requested_by"_s).toString(),
                                                when(task.value("created_at"_s).toString())),
        QObject::tr("Assignee: %1").arg(task.value("assignee"_s).toObject().value("username"_s).toString(
            QObject::tr("nobody yet"))),
        QObject::tr("Due: %1").arg(when(task.value("due_at"_s).toString())),
        QString(),
        task.value("description"_s).toString(),
    };
    if (!task.value("report"_s).toString().isEmpty())
        lines << QString() << QObject::tr("Report of the work:") << task.value("report"_s).toString();
    details_->setPlainText(lines.join('\n'));

    history_->clear();
    for (const QJsonValue& value : answer.value("history"_s).toArray())
    {
        const QJsonObject entry = value.toObject();
        auto* item = new QTreeWidgetItem(history_);
        item->setText(0, when(entry.value("at"_s).toString()));
        item->setText(1, entry.value("actor"_s).toString());
        QString what = historyKindText(entry.value("kind"_s).toString());
        if (entry.value("kind"_s).toString() == "status"_s)
            what += ": %1 → %2"_s.arg(taskStatusText(entry.value("from"_s).toString()),
                                      taskStatusText(entry.value("to"_s).toString()));
        else if (!entry.value("to"_s).toString().isEmpty())
            what += ": %1"_s.arg(entry.value("to"_s).toString());
        item->setText(2, what);
        item->setText(3, entry.value("body"_s).toString().left(300));
        item->setToolTip(3, entry.value("body"_s).toString());
    }
    const QJsonObject can = answer.value("can"_s).toObject();
    assignButton_->setEnabled(can.value("assign"_s).toBool());
    startButton_->setEnabled(can.value("start"_s).toBool());
    completeButton_->setEnabled(can.value("complete"_s).toBool());
    cancelButton_->setEnabled(can.value("cancel"_s).toBool());
    commentButton_->setEnabled(can.value("comment"_s).toBool());
}

void MaintenanceView::send(const QString& path, const QJsonObject& body, const QString& done)
{
    api_->request("POST", path,
                  [self = QPointer<MaintenanceView>(this), done](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (!response.ok)
                          return showRefusal(self->status_, response);
                      showStatus(self->status_, done);
                      self->reload();
                      if (!self->current_.isEmpty())
                          self->showTask(self->current_);
                  },
                  body);
}

void MaintenanceView::create()
{
    QDialog dialog(this);
    dialog.setWindowTitle(canAssign_ ? QObject::tr("New maintenance task") : QObject::tr("New maintenance request"));
    auto* form = new QFormLayout(&dialog);
    auto* title = new QLineEdit(&dialog);
    auto* description = new QPlainTextEdit(&dialog);
    auto* server = new ServerChoice(api_, &dialog);
    server->load();
    auto* priority = new QComboBox(&dialog);
    for (const char* code : {"normal", "high", "urgent", "low"})
        priority->addItem(priorityText(QString::fromLatin1(code)), QString::fromLatin1(code));
    form->addRow(QObject::tr("Work"), title);
    form->addRow(QObject::tr("Server"), server);
    form->addRow(QObject::tr("Priority"), priority);
    form->addRow(QObject::tr("Description"), description);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
    form->addRow(buttons);
    connect(buttons, &QDialogButtonBox::accepted, &dialog, [&dialog, title, server]()
            {
                if (title->text().trimmed().size() >= 3 && !server->serverId().isEmpty())
                    dialog.accept();
            });
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    dialog.resize(520, 380);
    if (dialog.exec() != QDialog::Accepted)
        return;
    send("/api/v1/maintenance/tasks"_s,
         {{"title"_s, title->text().trimmed()}, {"description"_s, description->toPlainText()},
          {"server"_s, server->serverId()}, {"priority"_s, priority->currentData().toString()}},
         QObject::tr("The request is registered. Assign it to somebody to make it a task."));
}

void MaintenanceView::assign()
{
    const QString server = shown_.value("task"_s).toObject().value("server"_s).toObject().value("public_id"_s).toString();
    api_->request("GET", "/api/v1/maintenance/assignees?server="_s + server,
                  [self = QPointer<MaintenanceView>(this)](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (!response.ok)
                          return showRefusal(self->status_, response);
                      QStringList labels;
                      QStringList ids;
                      for (const QJsonValue& value : response.object.value("assignees"_s).toArray())
                      {
                          const QJsonObject person = value.toObject();
                          QString label = "%1 (%2)"_s.arg(person.value("name"_s).toString(),
                                                          Workspace::roleName(person.value("role"_s).toString()));
                          if (!person.value("access_ends_at"_s).toString().isEmpty())
                              label += QObject::tr(", access until %1").arg(when(person.value("access_ends_at"_s).toString()));
                          labels.append(label);
                          ids.append(person.value("public_id"_s).toString());
                      }
                      if (ids.isEmpty())
                          return showStatus(self->status_,
                                            QObject::tr("Nobody may carry out maintenance on this server now."), true);
                      bool accepted = false;
                      const QString chosen = QInputDialog::getItem(self, QObject::tr("Assign"),
                                                                   QObject::tr("Who carries out the work"), labels, 0,
                                                                   false, &accepted);
                      if (accepted)
                          self->send("/api/v1/maintenance/tasks/%1/assign"_s.arg(self->current_),
                                     {{"assignee"_s, ids.value(labels.indexOf(chosen))}}, QObject::tr("Assigned."));
                  });
}

void MaintenanceView::step(const QString& action)
{
    QJsonObject body;
    if (action == "complete"_s)
    {
        QString report;
        if (!askText(this, QObject::tr("Report of the work"),
                     QObject::tr("What was done, what was found, what remains:"), report))
            return;
        body.insert("report"_s, report);
    }
    else if (action == "cancel"_s)
    {
        QString reason;
        if (!askText(this, QObject::tr("Cancel"), QObject::tr("Why is the work cancelled?"), reason))
            return;
        body.insert("reason"_s, reason);
    }
    send("/api/v1/maintenance/tasks/%1/%2"_s.arg(current_, action), body, QObject::tr("Saved."));
}

void MaintenanceView::comment()
{
    QString text;
    if (askText(this, QObject::tr("Comment"), QObject::tr("Comment:"), text))
        send("/api/v1/maintenance/tasks/%1/comments"_s.arg(current_), {{"body"_s, text}},
             QObject::tr("The comment is added."));
}
