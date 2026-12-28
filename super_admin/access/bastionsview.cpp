#include "bastionsview.h"

#include "common/access/scopetree.h"
#include "super_admin/workspace/workparts.h"

#include "common/uistrings.h"

#include <QComboBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPointer>
#include <QPushButton>
#include <QRegularExpression>
#include <QSpinBox>
#include <QTreeWidget>
#include <QVBoxLayout>

using namespace WorkParts;

QJsonObject BastionsView::Bastion::toJson() const
{
    QJsonObject body{{"name"_s, name.trimmed()}, {"host"_s, host.trimmed()}, {"port"_s, port},
                     {"username"_s, username.trimmed()}};
    if (!fingerprint.trimmed().isEmpty())
        body.insert("host_key_fingerprint"_s, fingerprint.trimmed());
    if (!description.trimmed().isEmpty())
        body.insert("description"_s, description.trimmed());
    if (placeScope == "data_center"_s)
        body.insert("data_center"_s, placeId);
    else if (placeScope == "network_zone"_s)
        body.insert("network_zone"_s, placeId);
    return body;
}

QStringList BastionsView::Bastion::problems() const
{
    QStringList found;
    static const QRegularExpression hostPattern(QStringLiteral("^[A-Za-z0-9.:_-]{1,255}$"));
    static const QRegularExpression userPattern(QStringLiteral("^[A-Za-z_][A-Za-z0-9._-]{0,127}$"));
    static const QRegularExpression fingerprintPattern(QStringLiteral("^SHA256:[A-Za-z0-9+/]{43}$"));
    if (name.trimmed().isEmpty())
        found << QObject::tr("The bastion needs a name.");
    if (!hostPattern.match(host.trimmed()).hasMatch())
        found << QObject::tr("The address is a host name or an IP address.");
    if (!userPattern.match(username.trimmed()).hasMatch())
        found << QObject::tr("The user is a Linux user name.");
    if (!fingerprint.trimmed().isEmpty() && !fingerprintPattern.match(fingerprint.trimmed()).hasMatch())
        found << QObject::tr("The fingerprint looks like SHA256:… (ssh-keygen -lf on the bastion).");
    if (port < 1 || port > 65535)
        found << QObject::tr("The port is 1 to 65535.");
    return found;
}

BastionsView::BastionsView(ApiClient* api, bool canManage, QWidget* parent) : QWidget(parent), api_(api), canManage_(canManage)
{
    auto* layout = new QVBoxLayout(this);
    auto* buttons = new QHBoxLayout;
    addButton_ = new QPushButton(QObject::tr("New bastion..."), this);
    editButton_ = new QPushButton(QObject::tr("Change..."), this);
    archiveButton_ = new QPushButton(QObject::tr("Archive..."), this);
    routeButton_ = new QPushButton(QObject::tr("SSH route..."), this);
    auto* refresh = new QPushButton(QObject::tr("Refresh"), this);
    for (QPushButton* button : {addButton_, editButton_, archiveButton_, routeButton_})
    {
        button->setVisible(canManage_);
        buttons->addWidget(button);
    }
    buttons->addStretch(1);
    buttons->addWidget(refresh);
    layout->addLayout(buttons);
    bastions_ = table({QObject::tr("Bastion"), QObject::tr("Address"), QObject::tr("User"), QObject::tr("Key"),
                       QObject::tr("Where")},
                      this);
    layout->addWidget(bastions_, 1);
    auto* hint = new QLabel(QObject::tr("A server is reached through its own bastion, else through the bastion of its "
                                        "network zone, else directly. The bastion only carries the encrypted "
                                        "connection; the program checks the keys of both."),
                            this);
    hint->setWordWrap(true);
    layout->addWidget(hint);
    status_ = statusLine(this);
    layout->addWidget(status_);
    connect(refresh, &QPushButton::clicked, this, &BastionsView::reload);
    connect(addButton_, &QPushButton::clicked, this, [this]() { edit(true); });
    connect(editButton_, &QPushButton::clicked, this, [this]() { edit(false); });
    connect(archiveButton_, &QPushButton::clicked, this, &BastionsView::archive);
    connect(routeButton_, &QPushButton::clicked, this, &BastionsView::route);
}

void BastionsView::reload()
{
    QPointer<BastionsView> self(this);
    api_->request("GET", "/api/v1/infrastructure/catalog"_s, [self](const ApiClient::Response& response)
                  {
                      if (self && response.ok)
                          self->catalog_ = response.object;
                  });
    api_->request("GET", "/api/v1/ssh/bastions"_s, [self](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (!response.ok)
                      {
                          showRefusal(self->status_, response);
                          return;
                      }
                      self->items_ = response.object.value("bastions"_s).toArray();
                      self->bastions_->clear();
                      for (const auto& value : self->items_)
                      {
                          const QJsonObject bastion = value.toObject();
                          QString where = QObject::tr("whole company");
                          for (const auto& dc : self->catalog_.value("data_centers"_s).toArray())
                              if (dc.toObject().value("public_id"_s).toString() == bastion.value("data_center"_s).toString())
                                  where = dc.toObject().value("name"_s).toString();
                          for (const auto& zone : self->catalog_.value("networks"_s).toArray())
                              if (zone.toObject().value("public_id"_s).toString() == bastion.value("network_zone"_s).toString())
                                  where = zone.toObject().value("name"_s).toString();
                          auto* item = new QTreeWidgetItem(
                              {bastion.value("name"_s).toString(),
                               bastion.value("host"_s).toString() + u':' + QString::number(bastion.value("port"_s).toInt()),
                               bastion.value("username"_s).toString(),
                               bastion.value("host_key_fingerprint"_s).toString(QObject::tr("not given")), where});
                          item->setData(0, Qt::UserRole, bastion.value("id"_s).toString());
                          self->bastions_->addTopLevelItem(item);
                      }
                      showStatus(self->status_, QString());
                  });
}

void BastionsView::edit(bool creating)
{
    QJsonObject current;
    if (!creating)
    {
        QTreeWidgetItem* item = bastions_->currentItem();
        if (!item)
            return;
        for (const auto& value : items_)
            if (value.toObject().value("id"_s).toString() == item->data(0, Qt::UserRole).toString())
                current = value.toObject();
    }
    QDialog dialog(this);
    dialog.setWindowTitle(creating ? QObject::tr("New bastion") : QObject::tr("Change bastion"));
    auto* form = new QFormLayout(&dialog);
    auto* name = new QLineEdit(current.value("name"_s).toString(), &dialog);
    auto* host = new QLineEdit(current.value("host"_s).toString(), &dialog);
    auto* port = new QSpinBox(&dialog);
    port->setRange(1, 65535);
    port->setValue(current.value("port"_s).toInt(22));
    auto* user = new QLineEdit(current.value("username"_s).toString(), &dialog);
    auto* fingerprint = new QLineEdit(current.value("host_key_fingerprint"_s).toString(), &dialog);
    fingerprint->setPlaceholderText("SHA256:..."_s);
    auto* place = new QComboBox(&dialog);
    place->addItem(QObject::tr("The whole company"), QString());
    for (const auto& dc : catalog_.value("data_centers"_s).toArray())
        place->addItem(QObject::tr("Data center %1").arg(dc.toObject().value("name"_s).toString()),
                       "data_center|"_s + dc.toObject().value("public_id"_s).toString());
    for (const auto& zone : catalog_.value("networks"_s).toArray())
        place->addItem(QObject::tr("Network zone %1").arg(zone.toObject().value("name"_s).toString()),
                       "network_zone|"_s + zone.toObject().value("public_id"_s).toString());
    const QString currentPlace = !current.value("network_zone"_s).isNull() && current.contains("network_zone"_s)
                                     ? "network_zone|"_s + current.value("network_zone"_s).toString()
                                     : "data_center|"_s + current.value("data_center"_s).toString();
    place->setCurrentIndex(qMax(0, place->findData(currentPlace)));
    form->addRow(QObject::tr("Name"), name);
    form->addRow(QObject::tr("Address"), host);
    form->addRow(QObject::tr("Port"), port);
    form->addRow(QObject::tr("User"), user);
    form->addRow(QObject::tr("Key fingerprint"), fingerprint);
    form->addRow(QObject::tr("Where"), place);
    auto* box = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
    form->addRow(box);
    Bastion bastion;
    connect(box, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    connect(box, &QDialogButtonBox::accepted, &dialog, [&]()
            {
                bastion.name = name->text();
                bastion.host = host->text();
                bastion.port = port->value();
                bastion.username = user->text();
                bastion.fingerprint = fingerprint->text();
                const QString chosen = place->currentData().toString();
                bastion.placeScope = chosen.section(u'|', 0, 0);
                bastion.placeId = chosen.section(u'|', 1);
                const QStringList problems = bastion.problems();
                if (!problems.isEmpty())
                {
                    QMessageBox::warning(&dialog, dialog.windowTitle(), problems.join("\n"_s));
                    return;
                }
                dialog.accept();
            });
    if (dialog.exec() != QDialog::Accepted)
        return;
    QPointer<BastionsView> self(this);
    api_->request(creating ? QByteArray("POST") : QByteArray("PATCH"),
                  creating ? "/api/v1/ssh/bastions"_s : "/api/v1/ssh/bastions/"_s + current.value("id"_s).toString(),
                  [self](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (!response.ok)
                          showRefusal(self->status_, response);
                      else
                          showStatus(self->status_, QObject::tr("Saved."));
                      self->reload();
                  },
                  bastion.toJson());
}

void BastionsView::archive()
{
    QTreeWidgetItem* item = bastions_->currentItem();
    if (!item)
        return;
    QString reason;
    if (!askText(this, QObject::tr("Archive bastion"), QObject::tr("Why?"), reason))
        return;
    QPointer<BastionsView> self(this);
    api_->request("POST", "/api/v1/ssh/bastions/"_s + item->data(0, Qt::UserRole).toString() + "/archive"_s,
                  [self](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (!response.ok)
                          showRefusal(self->status_, response);
                      self->reload();
                  },
                  QJsonObject{{"reason"_s, reason}});
}

void BastionsView::route()
{
    QDialog dialog(this);
    dialog.setWindowTitle(QObject::tr("SSH route"));
    dialog.resize(560, 520);
    auto* layout = new QVBoxLayout(&dialog);
    layout->addWidget(new QLabel(QObject::tr("Check network zones or servers:"), &dialog));
    auto* tree = new ScopeTree(&dialog);
    tree->fetch(api_);
    layout->addWidget(tree, 1);
    auto* bastion = new QComboBox(&dialog);
    bastion->addItem(QObject::tr("Directly (no bastion)"), QString());
    for (const auto& value : items_)
        bastion->addItem(value.toObject().value("name"_s).toString(), value.toObject().value("id"_s).toString());
    layout->addWidget(bastion);
    auto* box = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
    layout->addWidget(box);
    connect(box, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    connect(box, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    if (dialog.exec() != QDialog::Accepted)
        return;
    QPointer<BastionsView> self(this);
    for (const ScopeTree::Node& node : tree->checkedNodes())
    {
        if (node.scope != "network_zone"_s && node.scope != "server"_s)
            continue;
        QJsonObject body{{"scope_type"_s, node.scope}, {"target_id"_s, node.publicId}};
        body.insert("bastion"_s, bastion->currentData().toString().isEmpty() ? QJsonValue()
                                                                              : QJsonValue(bastion->currentData().toString()));
        api_->request("PUT", "/api/v1/ssh/routes"_s,
                      [self, name = node.name](const ApiClient::Response& response)
                      {
                          if (self && !response.ok)
                              showStatus(self->status_, name + ": "_s + refusal(response), true);
                          else if (self)
                              showStatus(self->status_, QObject::tr("The route was saved."));
                      },
                      body);
    }
}
