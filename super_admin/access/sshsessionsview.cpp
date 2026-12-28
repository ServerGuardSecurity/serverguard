#include "sshsessionsview.h"

#include "common/ssh/sshsessionmanager.h"
#include "super_admin/workspace/workparts.h"

#include "common/uistrings.h"

#include <QCheckBox>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QLabel>
#include <QPointer>
#include <QPushButton>
#include <QTreeWidget>
#include <QVBoxLayout>

using namespace WorkParts;

namespace
{
QString stateText(const QString& state)
{
    if (state == "active"_s)
        return QObject::tr("Open");
    if (state == "terminating"_s)
        return QObject::tr("Being ended");
    if (state == "lost"_s)
        return QObject::tr("No contact");
    return QObject::tr("Ended");
}

QString bytesText(const QJsonValue& value)
{
    if (value.isNull())
        return QString();
    const double bytes = value.toDouble();
    if (bytes >= 1024.0 * 1024.0)
        return QString::number(bytes / (1024.0 * 1024.0), 'f', 1) + " MB"_s;
    if (bytes >= 1024.0)
        return QString::number(bytes / 1024.0, 'f', 1) + " KB"_s;
    return QString::number(static_cast<qint64>(bytes)) + " B"_s;
}
}

SshSessionsView::SshSessionsView(ApiClient* api, QWidget* parent) : QWidget(parent), api_(api)
{
    auto* layout = new QVBoxLayout(this);
    auto* top = new QHBoxLayout;
    activeOnly_ = new QCheckBox(QObject::tr("Only open sessions"), this);
    terminateButton_ = new QPushButton(QObject::tr("End session..."), this);
    terminateButton_->setEnabled(false);
    auto* refresh = new QPushButton(QObject::tr("Refresh"), this);
    top->addWidget(activeOnly_);
    top->addStretch(1);
    top->addWidget(terminateButton_);
    top->addWidget(refresh);
    layout->addLayout(top);
    sessions_ = table({QObject::tr("Server"), QObject::tr("Administrator"), QObject::tr("As"), QObject::tr("From"),
                       QObject::tr("Started"), QObject::tr("Ended"), QObject::tr("State"), QObject::tr("How it ended"),
                       QObject::tr("Received"), QObject::tr("Sent")},
                      this);
    layout->addWidget(sessions_, 1);
    auto* hint = new QLabel(QObject::tr("Sessions run directly between the administrator's computer and the server; "
                                        "Central keeps only this journal, never what was typed or shown."),
                            this);
    hint->setWordWrap(true);
    layout->addWidget(hint);
    status_ = statusLine(this);
    layout->addWidget(status_);
    connect(refresh, &QPushButton::clicked, this, &SshSessionsView::reload);
    connect(activeOnly_, &QCheckBox::toggled, this, &SshSessionsView::reload);
    connect(terminateButton_, &QPushButton::clicked, this, &SshSessionsView::terminate);
    connect(sessions_, &QTreeWidget::currentItemChanged, this, [this](QTreeWidgetItem* item)
            { terminateButton_->setEnabled(item && item->data(0, Qt::UserRole + 1).toBool()); });
}

void SshSessionsView::reload()
{
    QPointer<SshSessionsView> self(this);
    api_->request("GET", activeOnly_->isChecked() ? "/api/v1/ssh/sessions?active=true"_s : "/api/v1/ssh/sessions"_s,
                  [self](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (!response.ok)
                      {
                          showRefusal(self->status_, response);
                          return;
                      }
                      self->sessions_->clear();
                      for (const auto& value : response.object.value("sessions"_s).toArray())
                      {
                          const QJsonObject session = value.toObject();
                          QString login = session.value("login_user"_s).toString();
                          if (session.value("privileged"_s).toBool())
                              login += " ⚠"_s;
                          auto* item = new QTreeWidgetItem(
                              {session.value("server"_s).toObject().value("name"_s).toString(),
                               session.value("administrator"_s).toString(), login,
                               session.value("client_ip"_s).toString(), when(session.value("started_at"_s).toString()),
                               when(session.value("ended_at"_s).toString()),
                               stateText(session.value("state"_s).toString()),
                               session.value("end_reason"_s).isNull()
                                   ? QString()
                                   : SshSessionManager::endText(session.value("end_reason"_s).toString()),
                               bytesText(session.value("bytes_in"_s)), bytesText(session.value("bytes_out"_s))});
                          item->setData(0, Qt::UserRole, session.value("id"_s).toString());
                          item->setData(0, Qt::UserRole + 1, session.value("can_terminate"_s).toBool());
                          self->sessions_->addTopLevelItem(item);
                      }
                      showStatus(self->status_, QObject::tr("%n session(s)", nullptr,
                                                            self->sessions_->topLevelItemCount()));
                  });
}

void SshSessionsView::terminate()
{
    QTreeWidgetItem* item = sessions_->currentItem();
    if (!item)
        return;
    QString reason;
    if (!askText(this, QObject::tr("End session"),
                 QObject::tr("The program of %1 closes the session within a minute. Why?").arg(item->text(1)), reason))
        return;
    QPointer<SshSessionsView> self(this);
    api_->request("POST", "/api/v1/ssh/sessions/"_s + item->data(0, Qt::UserRole).toString() + "/terminate"_s,
                  [self](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (!response.ok)
                          showRefusal(self->status_, response);
                      else
                          showStatus(self->status_, QObject::tr("The session will be closed."));
                      self->reload();
                  },
                  QJsonObject{{"reason"_s, reason}});
}
