#include "relayview.h"

#include "super_admin/workspace/workparts.h"

#include "common/uistrings.h"

#include <QCheckBox>
#include <QComboBox>
#include <QDateTime>
#include <QDateTimeEdit>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QJsonDocument>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPointer>
#include <QPushButton>
#include <QSpinBox>
#include <QTabWidget>
#include <QTreeWidget>
#include <QTreeWidgetItem>
#include <QVBoxLayout>

using namespace WorkParts;

namespace
{

constexpr int DataRole = Qt::UserRole + 1;

QString yes(bool value)
{
    return value ? QObject::tr("yes") : QObject::tr("no");
}

QString statusText(const QString& code)
{
    if (code == "off"_s)
        return QObject::tr("Off");
    if (code == "pending"_s)
        return QObject::tr("Waiting for the agent");
    if (code == "ok"_s)
        return QObject::tr("Working");
    if (code == "degraded"_s)
        return QObject::tr("With problems");
    if (code == "isolated"_s)
        return QObject::tr("No way to Central");
    if (code == "revoked"_s)
        return QObject::tr("Revoked");
    return code;
}

QString originText(const QString& code)
{
    if (code == "admin"_s)
        return QObject::tr("Administrator");
    if (code == "rule"_s)
        return QObject::tr("Suggested by Central");
    if (code == "discovered"_s)
        return QObject::tr("Found by the agent");
    return code;
}

QString distanceText(const QJsonValue& value)
{
    if (value.isNull() || value.isUndefined())
        return QObject::tr("unknown");
    const int distance = value.toInt();
    if (distance == 0)
        return QObject::tr("directly");
    if (distance >= 99)
        return QObject::tr("no way");
    return QObject::tr("%n neighbour(s)", nullptr, distance);
}

QStringList listOf(const QJsonValue& value)
{
    QStringList items;
    for (const QJsonValue& item : value.toArray())
        items.append(item.toString());
    return items;
}

QJsonArray splitList(const QString& text)
{
    QJsonArray items;
    for (const QString& part : text.split(QLatin1Char(','), Qt::SkipEmptyParts))
        if (!part.trimmed().isEmpty())
            items.append(part.trimmed());
    return items;
}

QPushButton* button(const QString& text, QHBoxLayout* bar, bool visible = true)
{
    auto* pushButton = new QPushButton(text);
    pushButton->setVisible(visible);
    bar->addWidget(pushButton);
    return pushButton;
}

bool runDialog(QDialog& dialog, QFormLayout* form)
{
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
    QObject::connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    QObject::connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    form->addRow(buttons);
    return dialog.exec() == QDialog::Accepted;
}

}

RelayView::RelayView(ApiClient* api, Rights rights, QWidget* parent) : QWidget(parent), api_(api), rights_(rights)
{
    auto* layout = new QVBoxLayout(this);
    summary_ = statusLine(this);
    layout->addWidget(summary_);
    tabs_ = new QTabWidget(this);

    // Nodes -----------------------------------------------------------------
    auto* nodesPage = new QWidget;
    auto* nodesLayout = new QVBoxLayout(nodesPage);
    auto* nodesBar = new QHBoxLayout;
    nodes_ = table({QObject::tr("Server"), QObject::tr("State"), QObject::tr("Relay"),
                    QObject::tr("Takes events of others"), QObject::tr("Passes them on"),
                    QObject::tr("Directly to Central"), QObject::tr("Only through neighbours"),
                    QObject::tr("Way to Central"), QObject::tr("Last report"), QObject::tr("Certificate until"),
                    QObject::tr("Waiting / handed over / of others")},
                   nodesPage);
    auto* refresh = button(QObject::tr("Refresh"), nodesBar);
    auto* settingsButton = button(QObject::tr("Settings..."), nodesBar, rights_.configure);
    nodesBar->addStretch(1);
    auto* change = button(QObject::tr("Change..."), nodesBar, rights_.configure);
    auto* registration = button(QObject::tr("Register over SSH..."), nodesBar, rights_.enroll);
    auto* revokeButton = button(QObject::tr("Revoke certificate..."), nodesBar, rights_.revoke);
    nodesLayout->addLayout(nodesBar);
    nodesLayout->addWidget(nodes_, 1);
    tabs_->addTab(nodesPage, QObject::tr("Servers"));

    // Neighbours --------------------------------------------------------------
    auto* linksPage = new QWidget;
    auto* linksLayout = new QVBoxLayout(linksPage);
    auto* linksBar = new QHBoxLayout;
    links_ = table({QObject::tr("Hands events"), QObject::tr("To"), QObject::tr("Priority"), QObject::tr("On"),
                    QObject::tr("Approved"), QObject::tr("Set by"), QObject::tr("State"), QObject::tr("Last error")},
                   linksPage);
    auto* addLink = button(QObject::tr("Add..."), linksBar, rights_.configure);
    auto* changeLink = button(QObject::tr("Change..."), linksBar, rights_.configure);
    auto* removeLink = button(QObject::tr("Delete"), linksBar, rights_.configure);
    approve_ = button(QObject::tr("Approve"), linksBar, false);
    linksBar->addStretch(1);
    linksLayout->addWidget(new QLabel(
        QObject::tr("A server hands its events only to the neighbours listed here, and takes them only from them."),
        linksPage));
    linksLayout->addLayout(linksBar);
    linksLayout->addWidget(links_, 1);
    tabs_->addTab(linksPage, QObject::tr("Neighbours"));

    // State -----------------------------------------------------------------
    auto* statePage = new QWidget;
    auto* stateLayout = new QVBoxLayout(statePage);
    undelivered_ = table({QObject::tr("Server"), QObject::tr("Waiting"), QObject::tr("Handed over, no receipt"),
                          QObject::tr("Of others, held here"), QObject::tr("Last number"),
                          QObject::tr("Numbers that never arrived")},
                         statePage);
    stats_ = table({QObject::tr("Server"), QObject::tr("Own events"), QObject::tr("Carried for others"),
                    QObject::tr("Sent twice"), QObject::tr("Refused")},
                   statePage);
    errors_ = table({QObject::tr("When"), QObject::tr("Server"), QObject::tr("What"), QObject::tr("Details")}, statePage);
    stateLayout->addWidget(new QLabel(QObject::tr("Queues of the servers (from their last report)"), statePage));
    stateLayout->addWidget(undelivered_, 2);
    stateLayout->addWidget(new QLabel(QObject::tr("Last 24 hours"), statePage));
    stateLayout->addWidget(stats_, 2);
    stateLayout->addWidget(new QLabel(QObject::tr("Refused envelopes, lost events, failing neighbours"), statePage));
    stateLayout->addWidget(errors_, 2);
    tabs_->addTab(statePage, QObject::tr("State"));

    layout->addWidget(tabs_, 1);
    status_ = statusLine(this);
    layout->addWidget(status_);

    connect(refresh, &QPushButton::clicked, this, &RelayView::reload);
    connect(settingsButton, &QPushButton::clicked, this, &RelayView::editSettings);
    connect(change, &QPushButton::clicked, this, &RelayView::editNode);
    connect(nodes_, &QTreeWidget::itemDoubleClicked, this, [this]() { if (rights_.configure) editNode(); });
    connect(registration, &QPushButton::clicked, this, &RelayView::startRegistration);
    connect(revokeButton, &QPushButton::clicked, this, &RelayView::revoke);
    connect(addLink, &QPushButton::clicked, this, [this]() { editLink({}); });
    connect(changeLink, &QPushButton::clicked, this, [this]()
            {
                if (!selectedLink().isEmpty())
                    editLink(selectedLink());
            });
    connect(removeLink, &QPushButton::clicked, this, &RelayView::deleteLink);
    connect(approve_, &QPushButton::clicked, this, &RelayView::approveLink);
    connect(links_, &QTreeWidget::currentItemChanged, this, [this]()
            {
                const QJsonObject link = selectedLink();
                approve_->setVisible(rights_.configure && !link.isEmpty() && !link.value("approved"_s).toBool());
            });
    connect(tabs_, &QTabWidget::currentChanged, this, [this](int index)
            {
                if (index == 2)
                    loadState();
            });
}

void RelayView::reload()
{
    loadNodes();
    loadLinks();
    if (tabs_->currentIndex() == 2)
        loadState();
    // Management addresses and users: for the registration over SSH.
    QPointer<RelayView> self(this);
    api_->request("GET", "/api/v1/infrastructure/servers"_s, [self](const ApiClient::Response& response)
                  {
                      if (self && response.ok)
                          self->servers_ = response.object.value("servers"_s).toArray();
                  });
}

void RelayView::loadNodes()
{
    QPointer<RelayView> self(this);
    api_->request("GET", "/api/v1/admin/relay/settings"_s, [self](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (!response.ok)
                      {
                          showRefusal(self->status_, response);
                          return;
                      }
                      self->settings_ = response.object.value("settings"_s).toObject();
                      const bool on = self->settings_.value("enabled"_s).toBool();
                      QString text = on ? QObject::tr("Agent Relay is on: port %1, at most %2 neighbours on the way.")
                                              .arg(self->settings_.value("port"_s).toInt())
                                              .arg(self->settings_.value("max_hops"_s).toInt())
                                        : QObject::tr("Agent Relay is switched off in Central: no server carries "
                                                      "events of others.");
                      if (!response.object.value("keys_installed"_s).toBool())
                          text += QObject::tr(" The keys of Central are missing: run relay_keys.py --init on Central.");
                      QStringList old;
                      for (const QJsonValue& name : response.object.value("v1_servers"_s).toArray())
                          old.append(name.toString());
                      if (!old.isEmpty())
                          text += QObject::tr(" Still on relay v1, now switched off: %1. Update their agents and register "
                                              "them over SSH.")
                                      .arg(old.join(", "_s));
                      showStatus(self->summary_, text, !on);
                  });
    api_->request("GET", "/api/v1/admin/relay/nodes"_s, [self](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (!response.ok)
                      {
                          showRefusal(self->status_, response);
                          return;
                      }
                      self->nodeList_ = response.object.value("nodes"_s).toArray();
                      self->nodes_->clear();
                      for (const QJsonValue& value : self->nodeList_)
                      {
                          const QJsonObject node = value.toObject();
                          const QJsonObject queue = node.value("state"_s).toObject().value("queue"_s).toObject();
                          const QJsonArray certificates = node.value("certificates"_s).toArray();
                          QString certificate = QObject::tr("none");
                          for (const QJsonValue& item : certificates)
                          {
                              const QJsonObject c = item.toObject();
                              if (c.value("revoked_at"_s).isNull())
                              {
                                  certificate = when(c.value("not_after"_s).toString());
                                  break;
                              }
                              certificate = QObject::tr("revoked");
                          }
                          auto* item = new QTreeWidgetItem(
                              {node.value("server_name"_s).toString(), statusText(node.value("status"_s).toString()),
                               yes(node.value("enabled"_s).toBool()), yes(node.value("accept_transit"_s).toBool()),
                               yes(node.value("forward_transit"_s).toBool()), yes(node.value("direct_allowed"_s).toBool()),
                               yes(node.value("relay_only"_s).toBool()), distanceText(node.value("distance"_s)),
                               when(node.value("last_relay_seen_at"_s).toString()), certificate,
                               queue.isEmpty() ? QObject::tr("no report yet")
                                               : "%1 / %2 / %3"_s.arg(queue.value("events"_s).toInt())
                                                     .arg(queue.value("in_custody"_s).toInt())
                                                     .arg(queue.value("transit"_s).toInt())});
                          item->setData(0, DataRole, node.value("server"_s).toString());
                          if (node.value("status"_s).toString() == "revoked"_s)
                              markSeverity(item, 1, "high"_s);
                          self->nodes_->addTopLevelItem(item);
                      }
                      if (self->nodeList_.isEmpty())
                          showStatus(self->status_, QObject::tr("No server takes part yet: register a server over "
                                                                "SSH, then switch its relay on."));
                      else
                          showStatus(self->status_, QString());
                  });
}

void RelayView::loadLinks()
{
    QPointer<RelayView> self(this);
    api_->request("GET", "/api/v1/admin/relay/links"_s, [self](const ApiClient::Response& response)
                  {
                      if (!self || !response.ok)
                          return;
                      self->linkList_ = response.object.value("links"_s).toArray();
                      self->links_->clear();
                      for (const QJsonValue& value : self->linkList_)
                      {
                          const QJsonObject link = value.toObject();
                          auto* item = new QTreeWidgetItem(
                              {link.value("from_name"_s).toString(), link.value("to_name"_s).toString(),
                               QString::number(link.value("priority"_s).toInt()), yes(link.value("enabled"_s).toBool()),
                               yes(link.value("approved"_s).toBool()), originText(link.value("origin"_s).toString()),
                               link.value("state"_s).toString(), link.value("last_error"_s).toString()});
                          item->setData(0, DataRole, QJsonDocument(link).toJson(QJsonDocument::Compact));
                          if (!link.value("approved"_s).toBool())
                              markSeverity(item, 4, "medium"_s);
                          self->links_->addTopLevelItem(item);
                      }
                  });
}

void RelayView::loadState()
{
    QPointer<RelayView> self(this);
    api_->request("GET", "/api/v1/admin/relay/undelivered"_s, [self](const ApiClient::Response& response)
                  {
                      if (!self || !response.ok)
                          return;
                      self->undelivered_->clear();
                      for (const QJsonValue& value : response.object.value("servers"_s).toArray())
                      {
                          const QJsonObject row = value.toObject();
                          const QJsonObject queue = row.value("queue"_s).toObject();
                          const QString missing = row.value("missing"_s).toString();
                          auto* item = new QTreeWidgetItem(
                              {row.value("server_name"_s).toString(), QString::number(queue.value("events"_s).toInt()),
                               QString::number(queue.value("in_custody"_s).toInt()),
                               QString::number(queue.value("transit"_s).toInt()),
                               QString::number(row.value("max_seq"_s).toInteger()),
                               missing == "{}"_s ? QObject::tr("none") : missing});
                          if (missing != "{}"_s)
                              markSeverity(item, 5, "high"_s);
                          self->undelivered_->addTopLevelItem(item);
                      }
                  });
    api_->request("GET", "/api/v1/admin/relay/stats?hours=24"_s, [self](const ApiClient::Response& response)
                  {
                      if (!self || !response.ok)
                          return;
                      self->stats_->clear();
                      for (const QJsonValue& value : response.object.value("servers"_s).toArray())
                      {
                          const QJsonObject row = value.toObject();
                          auto* item = new QTreeWidgetItem(
                              {row.value("server_name"_s).toString(), QString::number(row.value("originated"_s).toInt()),
                               QString::number(row.value("carried"_s).toInt()),
                               QString::number(row.value("duplicates"_s).toInt()),
                               QString::number(row.value("rejected"_s).toInt())});
                          if (row.value("rejected"_s).toInt() > 0)
                              markSeverity(item, 4, "high"_s);
                          self->stats_->addTopLevelItem(item);
                      }
                  });
    api_->request("GET", "/api/v1/admin/relay/errors"_s, [self](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      self->errors_->clear();
                      if (!response.ok)
                      {
                          // Without the right to see security events the rest of the page still works.
                          self->errors_->addTopLevelItem(new QTreeWidgetItem({QString(), QString(), refusal(response)}));
                          return;
                      }
                      for (const QJsonValue& value : response.object.value("events"_s).toArray())
                      {
                          const QJsonObject event = value.toObject();
                          auto* item = new QTreeWidgetItem(
                              {when(event.value("occurred_at"_s).toString()), event.value("server_name"_s).toString(),
                               event.value("title"_s).toString(),
                               QString::fromUtf8(QJsonDocument(event.value("details"_s).toObject())
                                                     .toJson(QJsonDocument::Compact))});
                          markSeverity(item, 2, event.value("severity"_s).toString());
                          self->errors_->addTopLevelItem(item);
                      }
                      for (const QJsonValue& value : response.object.value("links"_s).toArray())
                      {
                          const QJsonObject link = value.toObject();
                          self->errors_->addTopLevelItem(new QTreeWidgetItem(
                              {when(link.value("last_checked_at"_s).toString()),
                               link.value("from_name"_s).toString() + " → "_s + link.value("to_name"_s).toString(),
                               QObject::tr("Neighbour not reached"), link.value("last_error"_s).toString()}));
                      }
                  });
}

QJsonObject RelayView::selectedNode() const
{
    const QTreeWidgetItem* item = nodes_->currentItem();
    if (!item)
        return {};
    const QString server = item->data(0, DataRole).toString();
    for (const QJsonValue& value : nodeList_)
        if (value.toObject().value("server"_s).toString() == server)
            return value.toObject();
    return {};
}

QJsonObject RelayView::selectedLink() const
{
    const QTreeWidgetItem* item = links_->currentItem();
    return item ? QJsonDocument::fromJson(item->data(0, DataRole).toByteArray()).object() : QJsonObject();
}

QJsonObject RelayView::serverOf(const QString& publicId) const
{
    for (const QJsonValue& value : servers_)
        if (value.toObject().value("public_id"_s).toString() == publicId)
            return value.toObject();
    return {};
}

void RelayView::editSettings()
{
    QDialog dialog(this);
    dialog.setWindowTitle(QObject::tr("Agent Relay settings"));
    auto* form = new QFormLayout(&dialog);
    auto* enabled = new QCheckBox(QObject::tr("Servers may carry events of others"), &dialog);
    enabled->setChecked(settings_.value("enabled"_s).toBool());
    auto* port = new QSpinBox(&dialog);
    port->setRange(1024, 65535);
    port->setValue(settings_.value("port"_s).toInt(51821));
    auto* hops = new QSpinBox(&dialog);
    hops->setRange(1, 8);
    hops->setValue(settings_.value("max_hops"_s).toInt(4));
    auto* certificateDays = new QSpinBox(&dialog);
    certificateDays->setRange(7, 90);
    certificateDays->setValue(settings_.value("certificate_days"_s).toInt(30));
    auto* configDays = new QSpinBox(&dialog);
    configDays->setRange(1, 60);
    configDays->setValue(settings_.value("config_valid_days"_s).toInt(14));
    auto* ageDays = new QSpinBox(&dialog);
    ageDays->setRange(1, 90);
    ageDays->setValue(settings_.value("max_event_age_days"_s).toInt(7));
    auto* gapMinutes = new QSpinBox(&dialog);
    gapMinutes->setRange(5, 10080);
    gapMinutes->setValue(settings_.value("gap_timeout_minutes"_s).toInt(60));
    form->addRow(enabled);
    form->addRow(QObject::tr("Port between agents"), port);
    form->addRow(QObject::tr("Neighbours on the way, at most"), hops);
    form->addRow(QObject::tr("Certificate of an agent, days"), certificateDays);
    form->addRow(QObject::tr("Configuration valid without Central, days"), configDays);
    form->addRow(QObject::tr("Oldest event Central takes, days"), ageDays);
    form->addRow(QObject::tr("Missing numbers reported after, minutes"), gapMinutes);
    if (!runDialog(dialog, form))
        return;
    const QJsonObject body{{"enabled"_s, enabled->isChecked()},      {"port"_s, port->value()},
                           {"max_hops"_s, hops->value()},             {"certificate_days"_s, certificateDays->value()},
                           {"config_valid_days"_s, configDays->value()}, {"max_event_age_days"_s, ageDays->value()},
                           {"gap_timeout_minutes"_s, gapMinutes->value()}};
    QPointer<RelayView> self(this);
    api_->request("PUT", "/api/v1/admin/relay/settings"_s, [self](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (!response.ok)
                          showRefusal(self->status_, response);
                      self->loadNodes();
                  },
                  body);
}

void RelayView::editNode()
{
    const QJsonObject node = selectedNode();
    if (node.isEmpty())
    {
        showStatus(status_, QObject::tr("Choose a server first."), true);
        return;
    }
    QDialog dialog(this);
    dialog.setWindowTitle(QObject::tr("Relay of %1").arg(node.value("server_name"_s).toString()));
    auto* form = new QFormLayout(&dialog);
    auto check = [&](const QString& text, const QString& key)
    {
        auto* box = new QCheckBox(text, &dialog);
        box->setChecked(node.value(key).toBool());
        form->addRow(box);
        return box;
    };
    auto* enabled = check(QObject::tr("Relay on for this server"), "enabled"_s);
    auto* accept = check(QObject::tr("Takes events of its neighbours (opens the port)"), "accept_transit"_s);
    auto* forward = check(QObject::tr("Passes events of others on"), "forward_transit"_s);
    auto* direct = check(QObject::tr("May send directly to Central"), "direct_allowed"_s);
    auto* only = check(QObject::tr("Has no way to Central of its own"), "relay_only"_s);
    auto* port = new QSpinBox(&dialog);
    port->setRange(1024, 65535);
    port->setValue(node.value("port"_s).toInt(51821));
    auto* listen = new QLineEdit(listOf(node.value("listen_addresses"_s)).join(", "_s), &dialog);
    listen->setPlaceholderText(QObject::tr("empty: the management address of the server"));
    auto* networks = new QLineEdit(listOf(node.value("allowed_networks"_s)).join(", "_s), &dialog);
    networks->setPlaceholderText(QObject::tr("for example 10.20.0.0/24; empty: any address of a neighbour"));
    auto* hops = new QSpinBox(&dialog);
    hops->setRange(1, 8);
    hops->setValue(node.value("max_hops"_s).toInt(4));
    form->addRow(QObject::tr("Port"), port);
    form->addRow(QObject::tr("Listens on"), listen);
    form->addRow(QObject::tr("Neighbours may connect from"), networks);
    form->addRow(QObject::tr("Neighbours on the way, at most"), hops);
    if (!runDialog(dialog, form))
        return;
    const QJsonObject body{{"enabled"_s, enabled->isChecked()},
                           {"accept_transit"_s, accept->isChecked()},
                           {"forward_transit"_s, forward->isChecked()},
                           {"direct_allowed"_s, direct->isChecked()},
                           {"relay_only"_s, only->isChecked()},
                           {"port"_s, port->value()},
                           {"listen_addresses"_s, splitList(listen->text())},
                           {"allowed_networks"_s, splitList(networks->text())},
                           {"max_hops"_s, hops->value()}};
    QPointer<RelayView> self(this);
    api_->request("PUT", "/api/v1/admin/relay/nodes/"_s + node.value("server"_s).toString(),
                  [self](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (!response.ok)
                          showRefusal(self->status_, response);
                      self->loadNodes();
                  },
                  body);
}

void RelayView::startRegistration()
{
    // Any server the administrator sees, not only those that take part already.
    QDialog dialog(this);
    dialog.setWindowTitle(QObject::tr("Register a server for Agent Relay"));
    auto* form = new QFormLayout(&dialog);
    auto* server = new QComboBox(&dialog);
    for (const QJsonValue& value : servers_)
    {
        const QJsonObject item = value.toObject();
        server->addItem(item.value("name"_s).toString(), item.value("public_id"_s).toString());
    }
    const QJsonObject current = selectedNode();
    if (!current.isEmpty())
        server->setCurrentIndex(qMax(0, server->findData(current.value("server"_s).toString())));
    auto* newKey = new QCheckBox(QObject::tr("New key (the old one may be stolen)"), &dialog);
    form->addRow(new QLabel(QObject::tr("The key is made on the server and never leaves it. Desktop takes the request "
                                        "to Central with a one-time token and brings the certificate back."),
                            &dialog));
    form->addRow(QObject::tr("Server"), server);
    form->addRow(newKey);
    if (servers_.isEmpty())
    {
        showStatus(status_, QObject::tr("The list of servers is not loaded yet, try again."), true);
        return;
    }
    if (!runDialog(dialog, form))
        return;
    const QJsonObject chosen = serverOf(server->currentData().toString());
    if (chosen.value("management_ip"_s).toString().isEmpty())
    {
        QMessageBox::warning(this, dialog.windowTitle(),
                             QObject::tr("The server has no management address you may see, so Desktop cannot sign "
                                         "in to it over SSH."));
        return;
    }
    if (registerOverSsh)
        registerOverSsh(chosen, newKey->isChecked());
}

void RelayView::revoke()
{
    const QJsonObject node = selectedNode();
    if (node.isEmpty())
    {
        showStatus(status_, QObject::tr("Choose a server first."), true);
        return;
    }
    QDialog dialog(this);
    dialog.setWindowTitle(QObject::tr("Revoke the relay certificate of %1").arg(node.value("server_name"_s).toString()));
    auto* form = new QFormLayout(&dialog);
    form->addRow(new QLabel(QObject::tr("From now on Central and the neighbours take nothing signed with this key, "
                                        "whatever time it claims. Events of others held there are not lost: their "
                                        "servers keep them until Central confirms."),
                            &dialog));
    auto* reason = new QLineEdit(&dialog);
    auto* knownSince = new QCheckBox(QObject::tr("Compromised since"), &dialog);
    auto* since = new QDateTimeEdit(QDateTime::currentDateTime().addSecs(-3600), &dialog);
    since->setCalendarPopup(true);
    since->setEnabled(false);
    connect(knownSince, &QCheckBox::toggled, since, &QWidget::setEnabled);
    form->addRow(QObject::tr("Reason"), reason);
    form->addRow(knownSince, since);
    if (!runDialog(dialog, form))
        return;
    if (reason->text().trimmed().length() < 3)
    {
        showStatus(status_, QObject::tr("Give the reason of the revocation."), true);
        return;
    }
    QJsonObject body{{"reason"_s, reason->text().trimmed()}};
    if (knownSince->isChecked())
        body.insert("compromised_since"_s, since->dateTime().toUTC().toString(Qt::ISODate));
    QPointer<RelayView> self(this);
    api_->request("POST", "/api/v1/admin/relay/nodes/"_s + node.value("server"_s).toString() + "/revoke"_s,
                  [self](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (!response.ok)
                      {
                          showRefusal(self->status_, response);
                          return;
                      }
                      const int suspicious = response.object.value("suspicious_events"_s).toInt();
                      showStatus(self->status_,
                                 suspicious > 0
                                     ? QObject::tr("Revoked. %n event(s) already in the journal were signed with this "
                                                   "key after the compromise: check them.",
                                                   nullptr, suspicious)
                                     : QObject::tr("Revoked."),
                                 suspicious > 0);
                      self->loadNodes();
                  },
                  body);
}

void RelayView::editLink(const QJsonObject& link)
{
    QDialog dialog(this);
    dialog.setWindowTitle(link.isEmpty() ? QObject::tr("New neighbour") : QObject::tr("Neighbour"));
    auto* form = new QFormLayout(&dialog);
    auto* from = new QComboBox(&dialog);
    auto* to = new QComboBox(&dialog);
    for (const QJsonValue& value : servers_)
    {
        const QJsonObject item = value.toObject();
        from->addItem(item.value("name"_s).toString(), item.value("public_id"_s).toString());
        to->addItem(item.value("name"_s).toString(), item.value("public_id"_s).toString());
    }
    if (!link.isEmpty())
    {
        from->setCurrentIndex(qMax(0, from->findData(link.value("from_server"_s).toString())));
        to->setCurrentIndex(qMax(0, to->findData(link.value("to_server"_s).toString())));
        from->setEnabled(false);
        to->setEnabled(false);
    }
    auto* priority = new QSpinBox(&dialog);
    priority->setRange(0, 1000);
    priority->setValue(link.value("priority"_s).toInt(100));
    priority->setToolTip(QObject::tr("Smaller first."));
    auto* enabled = new QCheckBox(QObject::tr("On"), &dialog);
    enabled->setChecked(link.isEmpty() || link.value("enabled"_s).toBool());
    form->addRow(QObject::tr("This server hands its events"), from);
    form->addRow(QObject::tr("to this one"), to);
    form->addRow(QObject::tr("Priority"), priority);
    form->addRow(enabled);
    if (!runDialog(dialog, form))
        return;
    const QJsonObject body{{"from_server"_s, from->currentData().toString()},
                           {"to_server"_s, to->currentData().toString()},
                           {"priority"_s, priority->value()},
                           {"enabled"_s, enabled->isChecked()},
                           {"approved"_s, true}};
    QPointer<RelayView> self(this);
    api_->request("PUT", "/api/v1/admin/relay/links"_s, [self](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (!response.ok)
                          showRefusal(self->status_, response);
                      self->loadLinks();
                  },
                  body);
}

void RelayView::deleteLink()
{
    const QJsonObject link = selectedLink();
    if (link.isEmpty())
        return;
    if (QMessageBox::question(this, QObject::tr("Delete neighbour"),
                              QObject::tr("%1 will no longer hand its events to %2.")
                                  .arg(link.value("from_name"_s).toString(), link.value("to_name"_s).toString()))
        != QMessageBox::Yes)
        return;
    QPointer<RelayView> self(this);
    api_->request("DELETE",
                  "/api/v1/admin/relay/links/"_s + link.value("from_server"_s).toString() + QLatin1Char('/')
                      + link.value("to_server"_s).toString(),
                  [self](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (!response.ok)
                          showRefusal(self->status_, response);
                      self->loadLinks();
                  });
}

void RelayView::approveLink()
{
    QJsonObject link = selectedLink();
    if (link.isEmpty())
        return;
    const QJsonObject body{{"from_server"_s, link.value("from_server"_s)}, {"to_server"_s, link.value("to_server"_s)},
                           {"priority"_s, link.value("priority"_s)},       {"enabled"_s, true},
                           {"approved"_s, true}};
    QPointer<RelayView> self(this);
    api_->request("PUT", "/api/v1/admin/relay/links"_s, [self](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (!response.ok)
                          showRefusal(self->status_, response);
                      self->loadLinks();
                  },
                  body);
}
