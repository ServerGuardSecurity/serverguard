#include "sessionsview.h"

#include "apiclient.h"

#include <QDateTime>
#include <QDialog>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QJsonArray>
#include <QLabel>
#include <QMessageBox>
#include <QObject>
#include <QPointer>
#include <QPushButton>
#include <QTreeWidget>
#include <QVBoxLayout>

namespace
{

QString localTime(const QJsonValue& value)
{
    return value.isDouble() ? QDateTime::fromSecsSinceEpoch(static_cast<qint64>(value.toDouble()))
                                  .toString(QStringLiteral("dd.MM.yyyy HH:mm"))
                            : QStringLiteral("—");
}

} // namespace

SessionsView::SessionsView(ApiClient *api, const QString& path, QWidget *parent)
    : QWidget(parent), api_(api), path_(path)
{
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);

    list_ = new QTreeWidget(this);
    list_->setRootIsDecorated(false);
    list_->setHeaderLabels({QObject::tr("Computer"), QObject::tr("System"), QObject::tr("IP address"),
                            QObject::tr("Signed in"), QObject::tr("Last activity"),
                            QObject::tr("Valid until")});
    list_->header()->setSectionResizeMode(QHeaderView::ResizeToContents);
    layout->addWidget(list_, 1);

    status_ = new QLabel(this);
    status_->setWordWrap(true);
    layout->addWidget(status_);

    auto *buttons = new QHBoxLayout;
    revokeOne_ = new QPushButton(QObject::tr("End the selected session"), this);
    revokeOne_->setEnabled(false);
    auto *revokeAll = new QPushButton(
        path.startsWith(QLatin1String("/api/v1/auth/")) ? QObject::tr("End all others")
                                                        : QObject::tr("End all sessions"), this);
    auto *refresh = new QPushButton(QObject::tr("Refresh"), this);
    buttons->addWidget(revokeOne_);
    buttons->addWidget(revokeAll);
    buttons->addStretch();
    buttons->addWidget(refresh);
    layout->addLayout(buttons);

    connect(list_, &QTreeWidget::itemSelectionChanged, this,
            [this]() { revokeOne_->setEnabled(!list_->selectedItems().isEmpty()); });
    connect(refresh, &QPushButton::clicked, this, &SessionsView::reload);
    connect(revokeOne_, &QPushButton::clicked, this, [this]()
            {
                const QList<QTreeWidgetItem*> selected = list_->selectedItems();
                if (!selected.isEmpty())
                    revoke(QStringLiteral("%1/%2/revoke").arg(path_, selected.first()->data(0, Qt::UserRole).toString()),
                           QObject::tr("End the session on the computer “%1”?").arg(selected.first()->text(0)));
            });
    connect(revokeAll, &QPushButton::clicked, this, [this, revokeAll]()
            {
                revoke(path_ + QStringLiteral("/revoke-all"), revokeAll->text() + QLatin1Char('?'));
            });
}

void SessionsView::open(ApiClient *api, const QString& path, const QString& title, QWidget *parent)
{
    QDialog dialog(parent);
    dialog.setWindowTitle(title);
    dialog.resize(900, 420);
    auto *layout = new QVBoxLayout(&dialog);
    layout->addWidget(new SessionsView(api, path, &dialog));
    dialog.exec();
}

void SessionsView::showEvent(QShowEvent *event)
{
    QWidget::showEvent(event);
    reload();
}

void SessionsView::reload()
{
    api_->request("GET", path_, [self = QPointer<SessionsView>(this)](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      self->list_->clear();
                      if (!response.ok)
                      {
                          self->status_->setText(response.statusCode == 404
                                                     ? QObject::tr(
                                        "Central does not support session management. Update it.")
                                                     : response.error);
                          return;
                      }
                      for (const QJsonValue& value : response.object.value("sessions").toArray())
                      {
                          const QJsonObject session = value.toObject();
                          const QString device = session.value("device").toString(QObject::tr("Unknown"));
                          auto *item = new QTreeWidgetItem(
                              self->list_,
                              {session.value("current").toBool() ? device + QObject::tr(" (this one)") : device,
                               session.value("operating_system").toString(), session.value("ip").toString(),
                               localTime(session.value("authenticated_at")), localTime(session.value("last_activity_at")),
                               localTime(session.value("expires_at"))});
                          item->setData(0, Qt::UserRole, session.value("id").toString());
                      }
                      self->status_->setText(QObject::tr("Active sessions: %1").arg(self->list_->topLevelItemCount()));
                  });
}

void SessionsView::revoke(const QString& path, const QString& question)
{
    if (QMessageBox::question(this, QObject::tr("Sessions"), question) != QMessageBox::Yes)
        return;
    api_->request("POST", path, [self = QPointer<SessionsView>(this)](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (!response.ok)
                          QMessageBox::warning(self, QObject::tr("Sessions"), response.error);
                      self->reload();
                  });
}
