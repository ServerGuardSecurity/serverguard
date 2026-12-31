#include "auditview.h"

#include "workparts.h"

#include "common/uistrings.h"
#include "common/workspace.h"

#include <QCheckBox>
#include <QComboBox>
#include <QDateTimeEdit>
#include <QFile>
#include <QFileDialog>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QSplitter>
#include <QStandardPaths>
#include <QTreeWidget>
#include <QTreeWidgetItem>
#include <QVBoxLayout>

using namespace WorkParts;

namespace
{

QString resultText(const QString& code)
{
    if (code == "success"_s)
        return QObject::tr("Success");
    if (code == "denied"_s)
        return QObject::tr("Refused");
    if (code == "failure"_s)
        return QObject::tr("Failure");
    return code;
}

// A cell that a spreadsheet does not run as a formula.
QString csvCell(QString text)
{
    if (!text.isEmpty() && QStringLiteral("=+-@\t\r").contains(text.front()))
        text.prepend('\'');
    if (text.contains('"') || text.contains(',') || text.contains('\n') || text.contains(';'))
        text = '"' + text.replace("\""_s, "\"\""_s) + '"';
    return text;
}

}

AuditView::AuditView(ApiClient* api, QWidget* parent) : QWidget(parent), api_(api)
{
    buildUi();
}

void AuditView::buildUi()
{
    auto* layout = new QVBoxLayout(this);
    auto* grid = new QGridLayout;
    user_ = new QLineEdit(this);
    user_->setPlaceholderText(QObject::tr("User name"));
    role_ = new QComboBox(this);
    role_->addItem(QObject::tr("Any role"), QString());
    // The retired roles stay in the filter: the audit log keeps their history.
    for (const char* code : {"super_admin", "viewer", "infrastructure_admin", "security_admin", "ot_admin", "operator",
                             "auditor", "maintenance_support"})
        role_->addItem(Workspace::roleName(QString::fromLatin1(code)), QString::fromLatin1(code));
    action_ = new QLineEdit(this);
    action_->setPlaceholderText(QObject::tr("Action, e.g. role. or server.update"));
    result_ = new QComboBox(this);
    result_->addItem(QObject::tr("Any result"), QString());
    for (const char* code : {"success", "denied", "failure"})
        result_->addItem(resultText(QString::fromLatin1(code)), QString::fromLatin1(code));
    objectType_ = new QComboBox(this);
    objectType_->addItem(QObject::tr("Any object"), QString());
    const std::pair<const char*, const char*> types[] = {
        {"server", QT_TRANSLATE_NOOP("QObject", "Server")},
        {"network_zone", QT_TRANSLATE_NOOP("QObject", "Network")},
        {"server_group", QT_TRANSLATE_NOOP("QObject", "Server group")},
        {"data_center", QT_TRANSLATE_NOOP("QObject", "Data center")},
        {"user", QT_TRANSLATE_NOOP("QObject", "Administrator")},
        {"incident", QT_TRANSLATE_NOOP("QObject", "Incident")},
        {"maintenance_task", QT_TRANSLATE_NOOP("QObject", "Maintenance task")},
        {"security_policy", QT_TRANSLATE_NOOP("QObject", "Security policy")},
        {"route", QT_TRANSLATE_NOOP("QObject", "Request (refusals)")},
    };
    for (const auto& [code, name] : types)
        objectType_->addItem(QObject::tr(name), QString::fromLatin1(code));
    objectId_ = new QLineEdit(this);
    objectId_->setPlaceholderText(QObject::tr("Object identifier"));
    ip_ = new QLineEdit(this);
    ip_->setPlaceholderText(QObject::tr("IP address"));
    useSince_ = new QCheckBox(QObject::tr("From"), this);
    since_ = new QDateTimeEdit(QDateTime::currentDateTime().addDays(-7), this);
    since_->setCalendarPopup(true);
    useUntil_ = new QCheckBox(QObject::tr("To"), this);
    until_ = new QDateTimeEdit(QDateTime::currentDateTime(), this);
    until_->setCalendarPopup(true);
    auto* search = new QPushButton(QObject::tr("Show"), this);
    exportButton_ = new QPushButton(QObject::tr("Export..."), this);
    exportButton_->setVisible(false);

    grid->addWidget(user_, 0, 0);
    grid->addWidget(role_, 0, 1);
    grid->addWidget(action_, 0, 2);
    grid->addWidget(result_, 0, 3);
    grid->addWidget(ip_, 0, 4);
    grid->addWidget(objectType_, 1, 0);
    grid->addWidget(objectId_, 1, 1);
    auto* period = new QHBoxLayout;
    period->addWidget(useSince_);
    period->addWidget(since_);
    period->addWidget(useUntil_);
    period->addWidget(until_);
    grid->addLayout(period, 1, 2, 1, 2);
    auto* buttons = new QHBoxLayout;
    buttons->addWidget(search);
    buttons->addWidget(exportButton_);
    grid->addLayout(buttons, 1, 4);
    layout->addLayout(grid);

    auto* splitter = new QSplitter(Qt::Vertical, this);
    list_ = table({QObject::tr("When"), QObject::tr("Who"), QObject::tr("Role"), QObject::tr("Action"),
                   QObject::tr("Object"), QObject::tr("Result"), QObject::tr("IP address"), QObject::tr("Permission")},
                  splitter);
    details_ = new QPlainTextEdit(splitter);
    details_->setReadOnly(true);
    splitter->addWidget(list_);
    splitter->addWidget(details_);
    splitter->setStretchFactor(0, 4);
    splitter->setStretchFactor(1, 1);
    layout->addWidget(splitter, 1);

    auto* pages = new QHBoxLayout;
    status_ = statusLine(this);
    previous_ = new QPushButton(QObject::tr("Previous"), this);
    next_ = new QPushButton(QObject::tr("Next"), this);
    page_ = new QLabel(this);
    pages->addWidget(status_, 1);
    pages->addWidget(previous_);
    pages->addWidget(page_);
    pages->addWidget(next_);
    layout->addLayout(pages);

    connect(search, &QPushButton::clicked, this, [this]() { pageNumber_ = 1; reload(); });
    for (QLineEdit* edit : {user_, action_, objectId_, ip_})
        connect(edit, &QLineEdit::returnPressed, this, [this]() { pageNumber_ = 1; reload(); });
    connect(previous_, &QPushButton::clicked, this, [this]() { pageNumber_ = qMax(1, pageNumber_ - 1); reload(); });
    connect(next_, &QPushButton::clicked, this, [this]() { ++pageNumber_; reload(); });
    connect(exportButton_, &QPushButton::clicked, this, &AuditView::exportRecords);
    connect(list_, &QTreeWidget::itemSelectionChanged, this, [this]()
            {
                const QList<QTreeWidgetItem*> chosen = list_->selectedItems();
                if (chosen.isEmpty())
                    return;
                const QJsonObject record = records_.at(chosen.first()->data(0, Qt::UserRole).toInt()).toObject();
                details_->setPlainText(QString::fromUtf8(QJsonDocument(record).toJson(QJsonDocument::Indented)));
            });
    // A double click follows the object: everything that happened to it.
    connect(list_, &QTreeWidget::itemDoubleClicked, this, [this](QTreeWidgetItem* item)
            {
                const QJsonObject record = records_.at(item->data(0, Qt::UserRole).toInt()).toObject();
                if (!record.value("resource_id"_s).toString().isEmpty())
                    showObject(record.value("resource_type"_s).toString(), record.value("resource_id"_s).toString());
            });
}

QUrlQuery AuditView::filters() const
{
    QUrlQuery query;
    const auto add = [&query](const char* key, const QString& value)
    {
        if (!value.trimmed().isEmpty())
            query.addQueryItem(QString::fromLatin1(key), value.trimmed());
    };
    add("user", user_->text());
    add("role", role_->currentData().toString());
    add("action", action_->text());
    add("result", result_->currentData().toString());
    add("resource_type", objectType_->currentData().toString());
    add("resource_id", objectId_->text());
    add("ip", ip_->text());
    if (useSince_->isChecked())
        add("since", since_->dateTime().toUTC().toString(Qt::ISODate));
    if (useUntil_->isChecked())
        add("until", until_->dateTime().toUTC().toString(Qt::ISODate));
    return query;
}

void AuditView::reload()
{
    QUrlQuery query = filters();
    query.addQueryItem("page"_s, QString::number(pageNumber_));
    query.addQueryItem("page_size"_s, QString::number(kPageSize));
    showStatus(status_, QObject::tr("Loading..."));
    api_->request("GET", "/api/v1/audit/logs?"_s + query.toString(QUrl::FullyEncoded),
                  [self = QPointer<AuditView>(this)](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (!response.ok)
                          return showRefusal(self->status_, response);
                      self->exportButton_->setVisible(response.object.value("can_export"_s).toBool());
                      self->total_ = response.object.value("pagination"_s).toObject().value("total"_s).toInt();
                      self->render(response.object.value("records"_s).toArray());
                  });
}

void AuditView::showObject(const QString& type, const QString& publicId)
{
    const int index = objectType_->findData(type);
    objectType_->setCurrentIndex(index < 0 ? 0 : index);
    objectId_->setText(publicId);
    for (QLineEdit* edit : {user_, action_, ip_})
        edit->clear();
    role_->setCurrentIndex(0);
    result_->setCurrentIndex(0);
    pageNumber_ = 1;
    reload();
}

void AuditView::render(const QJsonArray& records)
{
    records_ = records;
    list_->clear();
    details_->clear();
    for (int index = 0; index < records.size(); ++index)
    {
        const QJsonObject record = records.at(index).toObject();
        auto* item = new QTreeWidgetItem(list_);
        QStringList roles;
        for (const QJsonValue& role : record.value("roles"_s).toArray())
            roles.append(Workspace::roleName(role.toString()));
        item->setText(0, when(record.value("at"_s).toString()));
        item->setText(1, record.value("user"_s).toString());
        item->setText(2, roles.join(", "_s));
        item->setText(3, record.value("action"_s).toString());
        item->setText(4, "%1 %2"_s.arg(record.value("resource_type"_s).toString(),
                                       record.value("resource_id"_s).toString()));
        item->setText(5, resultText(record.value("result"_s).toString()));
        if (record.value("result"_s).toString() != "success"_s)
            item->setForeground(5, QColor("#B64236"_s));
        item->setText(6, record.value("ip"_s).toString());
        item->setText(7, record.value("permission"_s).toString());
        item->setData(0, Qt::UserRole, index);
    }
    const int pages = qMax(1, (total_ + kPageSize - 1) / kPageSize);
    page_->setText(QObject::tr("Page %1 of %2").arg(pageNumber_).arg(pages));
    previous_->setEnabled(pageNumber_ > 1);
    next_->setEnabled(pageNumber_ < pages);
    showStatus(status_, QObject::tr("%n record(s) found.", nullptr, total_));
}

void AuditView::exportRecords()
{
    const QString file = QFileDialog::getSaveFileName(
        this, QObject::tr("Export the audit log"),
        QStandardPaths::writableLocation(QStandardPaths::DocumentsLocation) + "/serverguard-audit.csv"_s,
        QObject::tr("CSV table (*.csv)"));
    if (file.isEmpty())
        return;
    QUrlQuery query = filters();
    query.addQueryItem("format"_s, "json"_s);  // written to CSV here; Central records the export
    api_->request("GET", "/api/v1/audit/logs/export?"_s + query.toString(QUrl::FullyEncoded),
                  [self = QPointer<AuditView>(this), file](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (!response.ok)
                          return showRefusal(self->status_, response);
                      QFile output(file);
                      if (!output.open(QIODevice::WriteOnly | QIODevice::Truncate))
                          return showStatus(self->status_, output.errorString(), true);
                      const QStringList columns = {"at"_s, "user"_s, "roles"_s, "permission"_s, "action"_s,
                                                   "resource_type"_s, "resource_id"_s, "result"_s, "reason"_s,
                                                   "ip"_s, "request_id"_s};
                      QString text = "\xEF\xBB\xBF"_s + columns.join(',') + '\n';
                      const QJsonArray records = response.object.value("records"_s).toArray();
                      for (const QJsonValue& value : records)
                      {
                          const QJsonObject record = value.toObject();
                          QStringList cells;
                          for (const QString& column : columns)
                          {
                              QString cell = record.value(column).toString();
                              if (column == "roles"_s)
                              {
                                  QStringList roles;
                                  for (const QJsonValue& role : record.value(column).toArray())
                                      roles.append(role.toString());
                                  cell = roles.join(';');
                              }
                              cells.append(csvCell(cell));
                          }
                          text += cells.join(',') + '\n';
                      }
                      output.write(text.toUtf8());
                      showStatus(self->status_, response.object.value("truncated"_s).toBool()
                                                    ? QObject::tr("%1 records written; narrow the filters for the rest.")
                                                          .arg(records.size())
                                                    : QObject::tr("%1 records written.").arg(records.size()));
                  });
}
