#include "incidentsview.h"

#include "workparts.h"

#include "common/uistrings.h"

#include <QCheckBox>
#include <QComboBox>
#include <QDateTime>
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
#include <QTreeWidget>
#include <QTreeWidgetItem>
#include <QUrlQuery>
#include <QVBoxLayout>

using namespace WorkParts;

namespace
{

const QStringList kStatuses = {"detected"_s, "registered"_s, "analyzing"_s, "response_required"_s,
                               "remediation"_s, "resolved"_s, "closed"_s};

QString typeText(const QString& code)
{
    static const QHash<QString, const char*> names = {
        {"unauthorized_access"_s, QT_TRANSLATE_NOOP("QObject", "Unauthorized access")},
        {"brute_force"_s, QT_TRANSLATE_NOOP("QObject", "Password guessing")},
        {"malware"_s, QT_TRANSLATE_NOOP("QObject", "Malware")},
        {"suspicious_connection"_s, QT_TRANSLATE_NOOP("QObject", "Suspicious connection")},
        {"policy_violation"_s, QT_TRANSLATE_NOOP("QObject", "Policy violation")},
        {"account_compromise"_s, QT_TRANSLATE_NOOP("QObject", "Compromised account")},
        {"data_leak"_s, QT_TRANSLATE_NOOP("QObject", "Data leak")},
        {"configuration_change"_s, QT_TRANSLATE_NOOP("QObject", "Configuration change")},
        {"service_outage"_s, QT_TRANSLATE_NOOP("QObject", "Service outage")},
        {"ot_process_anomaly"_s, QT_TRANSLATE_NOOP("QObject", "OT process anomaly")},
        {"other"_s, QT_TRANSLATE_NOOP("QObject", "Other")},
    };
    const auto found = names.constFind(code);
    return found == names.cend() ? code : QObject::tr(found.value());
}

}

IncidentsView::IncidentsView(ApiClient* api, QWidget* parent) : QWidget(parent), api_(api)
{
    buildUi();
}

void IncidentsView::buildUi()
{
    auto* layout = new QVBoxLayout(this);

    auto* filters = new QHBoxLayout;
    statusFilter_ = new QComboBox(this);
    statusFilter_->addItem(QObject::tr("Open incidents"),
                           "detected,registered,analyzing,response_required,remediation,resolved"_s);
    statusFilter_->addItem(QObject::tr("All incidents"), QString());
    for (const QString& code : kStatuses)
        statusFilter_->addItem(incidentStatusText(code), code);
    severityFilter_ = new QComboBox(this);
    severityFilter_->addItem(QObject::tr("Any severity"), QString());
    for (const char* code : {"critical", "high", "medium", "low"})
        severityFilter_->addItem(severityText(QString::fromLatin1(code)), QString::fromLatin1(code));
    mineOnly_ = new QCheckBox(QObject::tr("Assigned to me"), this);
    search_ = new QLineEdit(this);
    search_->setPlaceholderText(QObject::tr("Search by title"));
    search_->setClearButtonEnabled(true);
    auto* refresh = new QPushButton(QObject::tr("Refresh"), this);
    createButton_ = new QPushButton(QObject::tr("Register incident"), this);
    createButton_->setVisible(false);
    for (QWidget* widget : std::initializer_list<QWidget*>{statusFilter_, severityFilter_, mineOnly_})
        filters->addWidget(widget);
    filters->addWidget(search_, 1);
    filters->addWidget(refresh);
    filters->addWidget(createButton_);
    layout->addLayout(filters);

    counts_ = statusLine(this);
    layout->addWidget(counts_);

    auto* splitter = new QSplitter(Qt::Horizontal, this);
    list_ = table({QObject::tr("Number"), QObject::tr("Title"), QObject::tr("Severity"), QObject::tr("Status"),
                   QObject::tr("Server"), QObject::tr("Responsible"), QObject::tr("Detected")}, splitter);
    splitter->addWidget(list_);

    auto* detail = new QWidget(splitter);
    auto* detailLayout = new QVBoxLayout(detail);
    detailLayout->setContentsMargins(0, 0, 0, 0);
    title_ = new QLabel(QObject::tr("Choose an incident."), detail);
    title_->setWordWrap(true);
    title_->setStyleSheet("font-size: 15px; font-weight: 600;"_s);
    details_ = new QPlainTextEdit(detail);
    details_->setReadOnly(true);
    history_ = table({QObject::tr("When"), QObject::tr("Who"), QObject::tr("What"), QObject::tr("Text")}, detail);
    auto* actions = new QHBoxLayout;
    statusButton_ = new QPushButton(QObject::tr("Next step..."), detail);
    assignButton_ = new QPushButton(QObject::tr("Responsible..."), detail);
    commentButton_ = new QPushButton(QObject::tr("Comment..."), detail);
    investigationButton_ = new QPushButton(QObject::tr("Investigation..."), detail);
    recommendationsButton_ = new QPushButton(QObject::tr("Recommendations..."), detail);
    severityButton_ = new QPushButton(QObject::tr("Severity..."), detail);
    for (QPushButton* button : {statusButton_, assignButton_, commentButton_, investigationButton_,
                                recommendationsButton_, severityButton_})
    {
        button->setEnabled(false);
        actions->addWidget(button);
    }
    actions->addStretch(1);
    detailLayout->addWidget(title_);
    detailLayout->addWidget(details_, 2);
    detailLayout->addLayout(actions);
    detailLayout->addWidget(new QLabel(QObject::tr("History (kept after closing)"), detail));
    detailLayout->addWidget(history_, 3);
    splitter->addWidget(detail);
    splitter->setStretchFactor(0, 3);
    splitter->setStretchFactor(1, 2);
    layout->addWidget(splitter, 1);

    status_ = statusLine(this);
    layout->addWidget(status_);

    connect(refresh, &QPushButton::clicked, this, &IncidentsView::reload);
    connect(statusFilter_, &QComboBox::currentIndexChanged, this, &IncidentsView::reload);
    connect(severityFilter_, &QComboBox::currentIndexChanged, this, &IncidentsView::reload);
    connect(mineOnly_, &QCheckBox::toggled, this, &IncidentsView::reload);
    connect(search_, &QLineEdit::returnPressed, this, &IncidentsView::reload);
    connect(createButton_, &QPushButton::clicked, this, &IncidentsView::create);
    connect(list_, &QTreeWidget::itemSelectionChanged, this, [this]()
            {
                const QList<QTreeWidgetItem*> chosen = list_->selectedItems();
                if (!chosen.isEmpty())
                    showIncident(chosen.first()->data(0, Qt::UserRole).toString());
            });
    connect(statusButton_, &QPushButton::clicked, this, &IncidentsView::changeStatus);
    connect(assignButton_, &QPushButton::clicked, this, &IncidentsView::assign);
    connect(commentButton_, &QPushButton::clicked, this, &IncidentsView::comment);
    connect(investigationButton_, &QPushButton::clicked, this,
            [this]() { editText("investigation"_s, QObject::tr("Results of the investigation")); });
    connect(recommendationsButton_, &QPushButton::clicked, this,
            [this]() { editText("recommendations"_s, QObject::tr("Recommendations for remediation")); });
    connect(severityButton_, &QPushButton::clicked, this, &IncidentsView::changeSeverity);
}

void IncidentsView::reload()
{
    QUrlQuery query;
    if (!statusFilter_->currentData().toString().isEmpty())
        query.addQueryItem("status"_s, statusFilter_->currentData().toString());
    if (!severityFilter_->currentData().toString().isEmpty())
        query.addQueryItem("severity"_s, severityFilter_->currentData().toString());
    if (mineOnly_->isChecked())
        query.addQueryItem("assignee"_s, "me"_s);
    if (!search_->text().trimmed().isEmpty())
        query.addQueryItem("search"_s, search_->text().trimmed());
    query.addQueryItem("page_size"_s, "200"_s);
    showStatus(status_, QObject::tr("Loading..."));
    api_->request("GET", "/api/v1/security/incidents?"_s + query.toString(QUrl::FullyEncoded),
                  [self = QPointer<IncidentsView>(this)](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (!response.ok)
                          return showRefusal(self->status_, response);
                      self->list_->clear();
                      self->types_.clear();
                      for (const QJsonValue& type : response.object.value("types"_s).toArray())
                          self->types_.append(type.toString());
                      self->createButton_->setVisible(response.object.value("can_create"_s).toBool());
                      QTreeWidgetItem* again = nullptr;
                      for (const QJsonValue& value : response.object.value("incidents"_s).toArray())
                      {
                          const QJsonObject incident = value.toObject();
                          auto* item = new QTreeWidgetItem(self->list_);
                          item->setText(0, incident.value("reference"_s).toString());
                          item->setText(1, incident.value("title"_s).toString());
                          item->setText(2, severityText(incident.value("severity"_s).toString()));
                          markSeverity(item, 2, incident.value("severity"_s).toString());
                          item->setText(3, incidentStatusText(incident.value("status"_s).toString()));
                          item->setText(4, incident.value("server"_s).toObject().value("name"_s).toString());
                          item->setText(5, incident.value("assignee"_s).toObject().value("username"_s).toString());
                          item->setText(6, when(incident.value("detected_at"_s).toString()));
                          item->setData(0, Qt::UserRole, incident.value("public_id"_s).toString());
                          if (incident.value("public_id"_s).toString() == self->current_)
                              again = item;
                      }
                      QStringList counts;
                      const QJsonObject byStatus = response.object.value("counts"_s).toObject();
                      for (const QString& code : kStatuses)
                          if (byStatus.contains(code))
                              counts.append("%1: %2"_s.arg(incidentStatusText(code)).arg(byStatus.value(code).toInt()));
                      showStatus(self->counts_, counts.isEmpty() ? QObject::tr("No incidents.") : counts.join("   "_s));
                      showStatus(self->status_, QString());
                      if (again)
                          self->list_->setCurrentItem(again);
                  });
}

void IncidentsView::showIncident(const QString& publicId)
{
    current_ = publicId;
    api_->request("GET", "/api/v1/security/incidents/"_s + publicId,
                  [self = QPointer<IncidentsView>(this), publicId](const ApiClient::Response& response)
                  {
                      if (!self || self->current_ != publicId)
                          return;
                      if (!response.ok)
                          return showRefusal(self->status_, response);
                      self->renderDetails(response.object);
                  });
}

void IncidentsView::renderDetails(const QJsonObject& answer)
{
    shown_ = answer;
    const QJsonObject incident = answer.value("incident"_s).toObject();
    title_->setText("%1  %2"_s.arg(incident.value("reference"_s).toString(), incident.value("title"_s).toString()));
    QStringList lines = {
        QObject::tr("Status: %1").arg(incidentStatusText(incident.value("status"_s).toString())),
        QObject::tr("Severity: %1").arg(severityText(incident.value("severity"_s).toString())),
        QObject::tr("Type: %1").arg(typeText(incident.value("incident_type"_s).toString())),
        QObject::tr("Server: %1").arg(incident.value("server"_s).toObject().value("name"_s).toString(
            QObject::tr("not tied to a server"))),
        QObject::tr("Network / data center: %1 / %2")
            .arg(incident.value("network"_s).toString("—"_s), incident.value("data_center"_s).toString("—"_s)),
        QObject::tr("Responsible: %1").arg(incident.value("assignee"_s).toObject().value("username"_s).toString(
            QObject::tr("nobody yet"))),
        QObject::tr("Registered by %1, detected %2")
            .arg(incident.value("created_by"_s).toString(), when(incident.value("detected_at"_s).toString())),
        QString(),
        incident.value("description"_s).toString(),
    };
    for (const auto& [key, label] : {std::pair{"investigation", QT_TRANSLATE_NOOP("QObject", "Investigation")},
                                     std::pair{"recommendations", QT_TRANSLATE_NOOP("QObject", "Recommendations")},
                                     std::pair{"resolution", QT_TRANSLATE_NOOP("QObject", "Result")}})
    {
        const QString text = incident.value(QString::fromLatin1(key)).toString();
        if (!text.isEmpty())
            lines << QString() << QObject::tr(label) + ":"_s << text;
    }
    const QJsonArray events = answer.value("security_events"_s).toArray();
    if (!events.isEmpty())
    {
        lines << QString() << QObject::tr("Linked security events:");
        for (const QJsonValue& value : events)
        {
            const QJsonObject event = value.toObject();
            lines << "  %1  %2  %3"_s.arg(when(event.value("occurred_at"_s).toString()),
                                           severityText(event.value("severity"_s).toString()),
                                           event.value("title"_s).toString());
        }
    }
    details_->setPlainText(lines.join('\n'));

    history_->clear();
    for (const QJsonValue& value : answer.value("history"_s).toArray())
    {
        const QJsonObject entry = value.toObject();
        auto* item = new QTreeWidgetItem(history_);
        item->setText(0, when(entry.value("at"_s).toString()));
        item->setText(1, entry.value("actor"_s).toString());
        QString what = historyKindText(entry.value("kind"_s).toString());
        const QString from = entry.value("from"_s).toString();
        const QString to = entry.value("to"_s).toString();
        if (entry.value("kind"_s).toString() == "status"_s || entry.value("kind"_s).toString() == "closed"_s)
            what += ": %1 → %2"_s.arg(incidentStatusText(from), incidentStatusText(to));
        else if (!to.isEmpty() && entry.value("kind"_s).toString() != "event_linked"_s)
            what += ": %1"_s.arg(to);
        item->setText(2, what);
        item->setText(3, entry.value("body"_s).toString().left(300));
        item->setToolTip(3, entry.value("body"_s).toString());
    }

    const QJsonObject can = answer.value("can"_s).toObject();
    const bool update = can.value("update"_s).toBool();
    statusButton_->setEnabled(update && !answer.value("next_statuses"_s).toArray().isEmpty());
    assignButton_->setEnabled(can.value("assign"_s).toBool());
    for (QPushButton* button : {commentButton_, investigationButton_, recommendationsButton_, severityButton_})
        button->setEnabled(update);
}

void IncidentsView::send(const QByteArray& method, const QString& path, const QJsonObject& body, const QString& done)
{
    api_->request(method, path,
                  [self = QPointer<IncidentsView>(this), done](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (!response.ok)
                          return showRefusal(self->status_, response);
                      showStatus(self->status_, done);
                      self->reload();
                      if (!self->current_.isEmpty())
                          self->showIncident(self->current_);
                  },
                  body);
}

void IncidentsView::create()
{
    QDialog dialog(this);
    dialog.setWindowTitle(QObject::tr("Register incident"));
    auto* form = new QFormLayout(&dialog);
    auto* title = new QLineEdit(&dialog);
    auto* description = new QPlainTextEdit(&dialog);
    auto* type = new QComboBox(&dialog);
    for (const QString& code : types_)
        type->addItem(typeText(code), code);
    auto* severity = new QComboBox(&dialog);
    for (const char* code : {"medium", "high", "critical", "low"})
        severity->addItem(severityText(QString::fromLatin1(code)), QString::fromLatin1(code));
    auto* server = new ServerChoice(api_, &dialog);
    server->load([server]() { server->insertItem(0, QObject::tr("Not tied to a server"), QString()); });
    form->addRow(QObject::tr("Title"), title);
    form->addRow(QObject::tr("Type"), type);
    form->addRow(QObject::tr("Severity"), severity);
    form->addRow(QObject::tr("Server"), server);
    form->addRow(QObject::tr("Description"), description);
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
    form->addRow(buttons);
    connect(buttons, &QDialogButtonBox::accepted, &dialog, [&dialog, title]()
            {
                if (title->text().trimmed().size() >= 3)
                    dialog.accept();
            });
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    dialog.resize(520, 420);
    if (dialog.exec() != QDialog::Accepted)
        return;
    QJsonObject body{{"title"_s, title->text().trimmed()},
                     {"description"_s, description->toPlainText()},
                     {"incident_type"_s, type->currentData().toString()},
                     {"severity"_s, severity->currentData().toString()}};
    if (!server->serverId().isEmpty())
        body.insert("server"_s, server->serverId());
    send("POST", "/api/v1/security/incidents"_s, body, QObject::tr("The incident is registered."));
}

void IncidentsView::changeStatus()
{
    QStringList labels;
    QStringList codes;
    for (const QJsonValue& value : shown_.value("next_statuses"_s).toArray())
    {
        const QString code = value.toString();
        if (code == "closed"_s && !shown_.value("can"_s).toObject().value("close"_s).toBool())
            continue;
        codes.append(code);
        labels.append(incidentStatusText(code));
    }
    if (codes.isEmpty())
        return;
    bool accepted = false;
    const QString chosen = QInputDialog::getItem(this, QObject::tr("Next step"), QObject::tr("New status"), labels, 0,
                                                 false, &accepted);
    if (!accepted)
        return;
    const QString code = codes.value(labels.indexOf(chosen));
    QJsonObject body{{"status"_s, code}};
    QString text;
    if (code == "closed"_s || code == "resolved"_s)
    {
        text = shown_.value("incident"_s).toObject().value("resolution"_s).toString();
        if (!askText(this, QObject::tr("Result"), QObject::tr("What was found and done (required to close):"), text,
                     code == "closed"_s))
            return;
        body.insert("resolution"_s, text);
    }
    else
    {
        if (!askText(this, QObject::tr("Next step"), QObject::tr("Comment (optional):"), text, false))
            return;
        body.insert("comment"_s, text);
    }
    send("POST", "/api/v1/security/incidents/%1/status"_s.arg(current_), body, QObject::tr("The status is changed."));
}

void IncidentsView::assign()
{
    api_->request("GET", "/api/v1/security/incidents/%1/assignees"_s.arg(current_),
                  [self = QPointer<IncidentsView>(this)](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (!response.ok)
                          return showRefusal(self->status_, response);
                      QStringList labels = {QObject::tr("Nobody")};
                      QStringList ids = {QString()};
                      for (const QJsonValue& value : response.object.value("assignees"_s).toArray())
                      {
                          const QJsonObject person = value.toObject();
                          labels.append("%1 (%2)"_s.arg(person.value("name"_s).toString(),
                                                        person.value("username"_s).toString()));
                          ids.append(person.value("public_id"_s).toString());
                      }
                      bool accepted = false;
                      const QString chosen = QInputDialog::getItem(
                          self, QObject::tr("Responsible"),
                          QObject::tr("Only administrators who may work on this incident are listed."), labels,
                          0, false, &accepted);
                      if (!accepted)
                          return;
                      QJsonObject body;
                      const QString id = ids.value(labels.indexOf(chosen));
                      if (!id.isEmpty())
                          body.insert("assignee"_s, id);
                      self->send("POST", "/api/v1/security/incidents/%1/assign"_s.arg(self->current_), body,
                                 QObject::tr("The responsible person is set."));
                  });
}

void IncidentsView::comment()
{
    QString text;
    if (askText(this, QObject::tr("Comment"), QObject::tr("Comment:"), text))
        send("POST", "/api/v1/security/incidents/%1/comments"_s.arg(current_), {{"body"_s, text}},
             QObject::tr("The comment is added."));
}

void IncidentsView::editText(const QString& field, const QString& title)
{
    QString text = shown_.value("incident"_s).toObject().value(field).toString();
    if (askText(this, title, title + ":"_s, text, false))
        send("PATCH", "/api/v1/security/incidents/"_s + current_, {{field, text}}, QObject::tr("Saved."));
}

void IncidentsView::changeSeverity()
{
    const QStringList codes = {"low"_s, "medium"_s, "high"_s, "critical"_s};
    QStringList labels;
    for (const QString& code : codes)
        labels.append(severityText(code));
    const int now = codes.indexOf(shown_.value("incident"_s).toObject().value("severity"_s).toString());
    bool accepted = false;
    const QString chosen = QInputDialog::getItem(this, QObject::tr("Severity"), QObject::tr("Severity"), labels,
                                                 qMax(0, now), false, &accepted);
    if (accepted)
        send("PATCH", "/api/v1/security/incidents/"_s + current_,
             {{"severity"_s, codes.value(labels.indexOf(chosen))}}, QObject::tr("Saved."));
}
