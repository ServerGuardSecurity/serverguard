#include "workparts.h"

#include "common/uistrings.h"
#include "common/workspace.h"

#include <QAbstractItemView>
#include <QColor>
#include <QDateTime>
#include <QHeaderView>
#include <QInputDialog>
#include <QJsonArray>
#include <QLabel>
#include <QSignalBlocker>
#include <QObject>
#include <QPointer>
#include <QTreeWidget>
#include <QTreeWidgetItem>

namespace WorkParts
{

QTreeWidget* table(const QStringList& headers, QWidget* parent)
{
    auto* tree = new QTreeWidget(parent);
    tree->setHeaderLabels(headers);
    tree->setRootIsDecorated(false);
    tree->setUniformRowHeights(true);
    tree->setAlternatingRowColors(true);
    tree->setSelectionMode(QAbstractItemView::SingleSelection);
    tree->setSortingEnabled(false);
    tree->header()->setStretchLastSection(true);
    tree->header()->setSectionResizeMode(QHeaderView::Interactive);
    return tree;
}

QLabel* statusLine(QWidget* parent)
{
    auto* label = new QLabel(parent);
    label->setWordWrap(true);
    label->setTextFormat(Qt::PlainText);
    return label;
}

void showStatus(QLabel* label, const QString& text, bool error)
{
    label->setStyleSheet(error ? "color: #B64236;"_s : "color: #77736C;"_s);
    label->setText(text);
}

QString refusal(const ApiClient::Response& response)
{
    const QString known = refusalText(response.code);
    return known.isEmpty() ? response.error : known;
}

void showRefusal(QLabel* label, const ApiClient::Response& response)
{
    showStatus(label, refusal(response), true);
}

QString when(const QString& iso)
{
    const QDateTime moment = QDateTime::fromString(iso, Qt::ISODate);
    return moment.isValid() ? moment.toLocalTime().toString("dd.MM.yyyy HH:mm"_s) : "—"_s;
}

QString severityText(const QString& code)
{
    if (code == "critical"_s)
        return QObject::tr("Critical");
    if (code == "high"_s)
        return QObject::tr("High");
    if (code == "medium"_s)
        return QObject::tr("Medium");
    if (code == "low"_s)
        return QObject::tr("Low");
    if (code == "info"_s)
        return QObject::tr("Information");
    return code;
}

void markSeverity(QTreeWidgetItem* item, int column, const QString& severity)
{
    const QColor color = severity == "critical"_s ? QColor("#B64236"_s)
                         : severity == "high"_s   ? QColor("#C2662D"_s)
                         : severity == "medium"_s ? QColor("#9A6A22"_s)
                                                  : QColor("#77736C"_s);
    item->setForeground(column, color);
}

QString incidentStatusText(const QString& code)
{
    if (code == "detected"_s)
        return QObject::tr("Detected");
    if (code == "registered"_s)
        return QObject::tr("Registered");
    if (code == "analyzing"_s)
        return QObject::tr("Under analysis");
    if (code == "response_required"_s)
        return QObject::tr("Response required");
    if (code == "remediation"_s)
        return QObject::tr("Being remediated");
    if (code == "resolved"_s)
        return QObject::tr("Resolved");
    if (code == "closed"_s)
        return QObject::tr("Closed");
    return code;
}

QString taskStatusText(const QString& code)
{
    if (code == "open"_s)
        return QObject::tr("Requested");
    if (code == "assigned"_s)
        return QObject::tr("Assigned");
    if (code == "in_progress"_s)
        return QObject::tr("In progress");
    if (code == "done"_s)
        return QObject::tr("Done");
    if (code == "cancelled"_s)
        return QObject::tr("Cancelled");
    return code;
}

QString priorityText(const QString& code)
{
    if (code == "urgent"_s)
        return QObject::tr("Urgent");
    if (code == "high"_s)
        return QObject::tr("High");
    if (code == "normal"_s)
        return QObject::tr("Normal");
    if (code == "low"_s)
        return QObject::tr("Low");
    return code;
}

QString historyKindText(const QString& kind)
{
    if (kind == "created"_s)
        return QObject::tr("Created");
    if (kind == "status"_s)
        return QObject::tr("Status changed");
    if (kind == "assigned"_s)
        return QObject::tr("Responsible changed");
    if (kind == "updated"_s)
        return QObject::tr("Changed");
    if (kind == "comment"_s)
        return QObject::tr("Comment");
    if (kind == "investigation"_s)
        return QObject::tr("Investigation");
    if (kind == "recommendations"_s)
        return QObject::tr("Recommendations");
    if (kind == "event_linked"_s)
        return QObject::tr("Event linked");
    if (kind == "closed"_s)
        return QObject::tr("Closed");
    if (kind == "report"_s)
        return QObject::tr("Work report");
    return kind;
}

bool askText(QWidget* parent, const QString& title, const QString& label, QString& text, bool required,
             bool multiline)
{
    bool accepted = false;
    const QString answer = multiline ? QInputDialog::getMultiLineText(parent, title, label, text, &accepted)
                                     : QInputDialog::getText(parent, title, label, QLineEdit::Normal, text, &accepted);
    if (!accepted || (required && answer.trimmed().isEmpty()))
        return false;
    text = answer.trimmed();
    return true;
}

}

ServerChoice::ServerChoice(ApiClient* api, QWidget* parent) : QComboBox(parent), api_(api)
{
    setMinimumContentsLength(28);
}

void ServerChoice::load(const std::function<void()>& done)
{
    if (loading_)
        return;
    loading_ = true;
    loaded_ = false;
    {
        const QSignalBlocker quiet(this);
        clear();
        addItem(QObject::tr("Loading servers..."), QString());
    }
    api_->request("GET", "/api/v1/infrastructure/servers"_s,
                  [self = QPointer<ServerChoice>(this), done](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      self->loading_ = false;
                      QSignalBlocker quiet(self.data());
                      self->clear();
                      if (!response.ok)
                      {
                          self->addItem(WorkParts::refusal(response), QString());
                          return;
                      }
                      for (const QJsonValue& value : response.object.value("servers"_s).toArray())
                      {
                          const QJsonObject server = value.toObject();
                          const QString network = server.value("network_name"_s).toString();
                          const QString label = network.isEmpty()
                                                    ? server.value("name"_s).toString()
                                                    : "%1 — %2"_s.arg(server.value("name"_s).toString(), network);
                          self->addItem(label, server.value("public_id"_s).toString());
                      }
                      self->loaded_ = true;
                      quiet.unblock();
                      if (done)
                          done();
                  });
}
