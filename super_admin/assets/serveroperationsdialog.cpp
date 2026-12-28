#include "serveroperationsdialog.h"

#include "common/ssh/sshsessionmanager.h"
#include "super_admin/workspace/workparts.h"

#include "common/uistrings.h"

#include <QComboBox>
#include <QFontDatabase>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QSpinBox>
#include <QVBoxLayout>

using namespace WorkParts;

namespace
{
QString operationName(const QString& code, const QString& fallback)
{
    static const QHash<QString, const char*> names = {
        {"uptime", QT_TRANSLATE_NOOP("ServerOperationsDialog", "Uptime and load")},
        {"disk_usage", QT_TRANSLATE_NOOP("ServerOperationsDialog", "Disk usage")},
        {"memory", QT_TRANSLATE_NOOP("ServerOperationsDialog", "Memory")},
        {"service_status", QT_TRANSLATE_NOOP("ServerOperationsDialog", "Service status")},
        {"journal_tail", QT_TRANSLATE_NOOP("ServerOperationsDialog", "Last log lines of a service")},
        {"packages_pending", QT_TRANSLATE_NOOP("ServerOperationsDialog", "Pending package updates")},
        {"service_restart", QT_TRANSLATE_NOOP("ServerOperationsDialog", "Restart a service")},
        {"packages_upgrade", QT_TRANSLATE_NOOP("ServerOperationsDialog", "Install package updates")},
        {"reboot", QT_TRANSLATE_NOOP("ServerOperationsDialog", "Reboot the server")},
        {"db_list", QT_TRANSLATE_NOOP("ServerOperationsDialog", "List databases")},
        {"db_schemas", QT_TRANSLATE_NOOP("ServerOperationsDialog", "List schemas")},
        {"db_query_read", QT_TRANSLATE_NOOP("ServerOperationsDialog", "Read data")},
        {"db_backup", QT_TRANSLATE_NOOP("ServerOperationsDialog", "Back up a database")},
        {"db_restore", QT_TRANSLATE_NOOP("ServerOperationsDialog", "Restore a database from a backup")},
    };
    const auto found = names.constFind(code);
    return found == names.constEnd() ? fallback : QObject::tr(found.value());
}
}

QJsonObject ServerOperationsDialog::requestBody(const QJsonObject& operation, const QHash<QString, QString>& values,
                                                const QString& login)
{
    QJsonObject parameters;
    for (const auto& value : operation.value("parameters"_s).toArray())
    {
        const QJsonObject parameter = value.toObject();
        const QString name = parameter.value("name"_s).toString();
        const QString text = values.value(name).trimmed();
        if (text.isEmpty())
            continue;
        if (!parameter.value("minimum"_s).isNull())
            parameters.insert(name, text.toInt());
        else
            parameters.insert(name, name == "query"_s ? values.value(name) : text);
    }
    return QJsonObject{{"operation"_s, operation.value("code"_s).toString()}, {"login_user"_s, login.trimmed()},
                       {"parameters"_s, parameters}};
}

ServerOperationsDialog::ServerOperationsDialog(ApiClient* api, SshSessionManager* sessions, const QString& serverId,
                                               const QString& serverName, const QString& defaultUser, QWidget* parent)
    : QDialog(parent), api_(api), sessions_(sessions), serverId_(serverId)
{
    setWindowTitle(QObject::tr("Operations on %1").arg(serverName));
    resize(820, 620);
    auto* layout = new QVBoxLayout(this);
    auto* form = new QFormLayout;
    operations_ = new QComboBox(this);
    login_ = new QLineEdit(defaultUser.isEmpty() ? "root"_s : defaultUser, this);
    form->addRow(QObject::tr("Operation"), operations_);
    form->addRow(QObject::tr("Sign in as"), login_);
    layout->addLayout(form);
    parameters_ = new QFormLayout;
    layout->addLayout(parameters_);
    query_ = new QPlainTextEdit(this);
    query_->setPlaceholderText("SELECT ..."_s);
    query_->setMaximumHeight(110);
    query_->hide();
    layout->addWidget(query_);
    auto* buttons = new QHBoxLayout;
    runButton_ = new QPushButton(QObject::tr("Run"), this);
    auto* close = new QPushButton(QObject::tr("Close"), this);
    buttons->addStretch(1);
    buttons->addWidget(runButton_);
    buttons->addWidget(close);
    layout->addLayout(buttons);
    output_ = new QPlainTextEdit(this);
    output_->setReadOnly(true);
    output_->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    layout->addWidget(output_, 1);
    status_ = statusLine(this);
    layout->addWidget(status_);
    connect(operations_, &QComboBox::currentIndexChanged, this, &ServerOperationsDialog::showOperation);
    connect(runButton_, &QPushButton::clicked, this, &ServerOperationsDialog::run);
    connect(close, &QPushButton::clicked, this, &QDialog::close);
    load();
}

void ServerOperationsDialog::load()
{
    QPointer<ServerOperationsDialog> self(this);
    api_->request("GET", "/api/v1/servers/"_s + serverId_ + "/operations"_s,
                  [self](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (!response.ok)
                      {
                          showRefusal(self->status_, response);
                          return;
                      }
                      self->catalog_ = QJsonArray();
                      QSignalBlocker blocker(self->operations_);
                      self->operations_->clear();
                      for (const auto& value : response.object.value("operations"_s).toArray())
                      {
                          const QJsonObject operation = value.toObject();
                          if (!operation.value("allowed"_s).toBool())
                              continue;  // only what this administrator may run here
                          self->catalog_.append(operation);
                          QString text = operationName(operation.value("code"_s).toString(),
                                                       operation.value("name"_s).toString());
                          if (operation.value("approval"_s).toBool())
                              text += QObject::tr(" (needs a second administrator)");
                          self->operations_->addItem(text, operation.value("code"_s).toString());
                      }
                      blocker.unblock();
                      self->showOperation();
                      if (self->catalog_.isEmpty())
                          showStatus(self->status_, QObject::tr("You may run no operation on this server."), true);
                  });
}

void ServerOperationsDialog::showOperation()
{
    while (parameters_->rowCount() > 0)
        parameters_->removeRow(0);
    fields_.clear();
    query_->hide();
    const int index = operations_->currentIndex();
    runButton_->setEnabled(index >= 0);
    if (index < 0)
        return;
    const QJsonObject operation = catalog_.at(index).toObject();
    for (const auto& value : operation.value("parameters"_s).toArray())
    {
        const QJsonObject parameter = value.toObject();
        const QString name = parameter.value("name"_s).toString();
        if (name == "query"_s)
        {
            query_->show();
            continue;
        }
        QWidget* field = nullptr;
        if (!parameter.value("minimum"_s).isNull())
        {
            auto* spin = new QSpinBox(this);
            spin->setRange(parameter.value("minimum"_s).toInt(), parameter.value("maximum"_s).toInt());
            spin->setValue(parameter.value("default"_s).toInt(spin->minimum()));
            field = spin;
        }
        else
        {
            field = new QLineEdit(parameter.value("default"_s).toString(), this);
        }
        fields_.insert(name, field);
        parameters_->addRow(name, field);
    }
}

void ServerOperationsDialog::run()
{
    const int index = operations_->currentIndex();
    if (index < 0)
        return;
    const QJsonObject operation = catalog_.at(index).toObject();
    QHash<QString, QString> values;
    for (auto it = fields_.cbegin(); it != fields_.cend(); ++it)
    {
        if (auto* spin = qobject_cast<QSpinBox*>(it.value()))
            values.insert(it.key(), QString::number(spin->value()));
        else if (auto* edit = qobject_cast<QLineEdit*>(it.value()))
            values.insert(it.key(), edit->text());
    }
    if (query_->isVisible())
        values.insert("query"_s, query_->toPlainText());
    runButton_->setEnabled(false);
    output_->clear();
    showStatus(status_, QObject::tr("Asking Central…"));
    QPointer<ServerOperationsDialog> self(this);
    api_->request("POST", "/api/v1/servers/"_s + serverId_ + "/operations"_s,
                  [self](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (!response.ok)
                      {
                          self->runButton_->setEnabled(true);
                          showRefusal(self->status_, response);
                          return;
                      }
                      const QJsonObject run = response.object.value("run"_s).toObject();
                      self->output_->setPlainText(QObject::tr("$ %1").arg(run.value("command"_s).toString()));
                      if (run.value("status"_s).toString() == "pending_approval"_s)
                      {
                          self->runButton_->setEnabled(true);
                          showStatus(self->status_, QObject::tr("Waiting for a second administrator to approve. "
                                                                "Run it from the journal of operations once approved."));
                          return;
                      }
                      showStatus(self->status_, QObject::tr("Running on the server…"));
                      self->sessions_->runOperation(run, [self](int exitCode, const QString& output)
                                                    {
                                                        if (!self)
                                                            return;
                                                        self->runButton_->setEnabled(true);
                                                        self->output_->appendPlainText(output);
                                                        showStatus(self->status_,
                                                                   QObject::tr("Finished with exit code %1.").arg(exitCode),
                                                                   exitCode != 0);
                                                    });
                  },
                  requestBody(operation, values, login_->text()));
}
