#include "databasesview.h"

#include "super_admin/workspace/workparts.h"

#include "common/uistrings.h"

#include <QHBoxLayout>
#include <QInputDialog>
#include <QJsonArray>
#include <QLabel>
#include <QPointer>
#include <QPushButton>
#include <QTreeWidget>
#include <QVBoxLayout>

using namespace WorkParts;

DatabasesView::DatabasesView(ApiClient* api, bool canRegister, QWidget* parent) : QWidget(parent), api_(api)
{
    auto* layout = new QVBoxLayout(this);
    auto* top = new QHBoxLayout;
    servers_ = new ServerChoice(api, this);
    registerButton_ = new QPushButton(QObject::tr("Register a database server..."), this);
    registerButton_->setVisible(canRegister);
    operationsButton_ = new QPushButton(QObject::tr("Operations on the server..."), this);
    auto* refresh = new QPushButton(QObject::tr("Refresh"), this);
    top->addWidget(new QLabel(QObject::tr("Server:"), this));
    top->addWidget(servers_, 1);
    top->addWidget(registerButton_);
    top->addWidget(operationsButton_);
    top->addWidget(refresh);
    layout->addLayout(top);
    tree_ = new QTreeWidget(this);
    tree_->setHeaderLabels({QObject::tr("Database"), QObject::tr("Kind"), QObject::tr("You may")});
    layout->addWidget(tree_, 1);
    auto* hint = new QLabel(QObject::tr("Databases appear after the operation \"List databases\" on the server. "
                                        "Queries run through the client of the database on the server; no password "
                                        "of a database is kept anywhere."),
                            this);
    hint->setWordWrap(true);
    layout->addWidget(hint);
    status_ = statusLine(this);
    layout->addWidget(status_);
    connect(refresh, &QPushButton::clicked, this, &DatabasesView::reload);
    connect(servers_, &QComboBox::currentIndexChanged, this, &DatabasesView::reload);
    connect(registerButton_, &QPushButton::clicked, this, &DatabasesView::registerServer);
    connect(operationsButton_, &QPushButton::clicked, this, [this]()
            {
                if (openOperations && !servers_->serverId().isEmpty())
                    openOperations(servers_->serverId(), servers_->currentText());
            });
}

void DatabasesView::reload()
{
    if (servers_->loading())
        return;
    if (!servers_->loaded())
    {
        // One request per reload: if it fails, the list shows why and the
        // next try is the Refresh button, not another automatic round.
        QPointer<DatabasesView> self(this);
        servers_->load([self]() { if (self && self->servers_->loaded()) self->reload(); });
        return;
    }
    if (servers_->serverId().isEmpty())
    {
        tree_->clear();
        showStatus(status_, QObject::tr("No server is available."));
        return;
    }
    QPointer<DatabasesView> self(this);
    api_->request("GET", "/api/v1/databases?server="_s + servers_->serverId(), [self](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (!response.ok)
                      {
                          showRefusal(self->status_, response);
                          return;
                      }
                      self->tree_->clear();
                      for (const auto& value : response.object.value("databases"_s).toArray())
                      {
                          const QJsonObject instance = value.toObject();
                          auto* top = new QTreeWidgetItem({instance.value("name"_s).toString(),
                                                           QObject::tr("PostgreSQL, port %1").arg(instance.value("port"_s).toInt()),
                                                           QString()});
                          self->tree_->addTopLevelItem(top);
                          for (const auto& db : instance.value("databases"_s).toArray())
                          {
                              const QJsonObject database = db.toObject();
                              QStringList rights{QObject::tr("see")};
                              if (database.value("can_read"_s).toBool())
                                  rights << QObject::tr("read data");
                              if (database.value("can_backup"_s).toBool())
                                  rights << QObject::tr("back up");
                              if (database.value("can_restore"_s).toBool())
                                  rights << QObject::tr("restore");
                              auto* item = new QTreeWidgetItem({database.value("name"_s).toString(), QObject::tr("database"),
                                                                rights.join(", "_s)});
                              top->addChild(item);
                              for (const auto& schema : database.value("schemas"_s).toArray())
                                  item->addChild(new QTreeWidgetItem({schema.toObject().value("name"_s).toString(),
                                                                      QObject::tr("schema"), QString()}));
                          }
                      }
                      self->tree_->expandAll();
                      showStatus(self->status_, self->tree_->topLevelItemCount() == 0
                                                    ? QObject::tr("No database server is registered on this server.")
                                                    : QString());
                  });
}

void DatabasesView::registerServer()
{
    bool accepted = false;
    const QString name = QInputDialog::getText(this, QObject::tr("Register a database server"),
                                               QObject::tr("Name of the PostgreSQL server on %1 (port 5432):")
                                                   .arg(servers_->currentText()),
                                               QLineEdit::Normal, "PostgreSQL"_s, &accepted);
    if (!accepted || name.trimmed().isEmpty())
        return;
    QPointer<DatabasesView> self(this);
    api_->request("POST", "/api/v1/databases"_s, [self](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (!response.ok)
                          showRefusal(self->status_, response);
                      self->reload();
                  },
                  QJsonObject{{"server"_s, servers_->serverId()}, {"name"_s, name.trimmed()}});
}
