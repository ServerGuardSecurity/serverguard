#include "securitykeysview.h"

#include "common/securitykey.h"
#include "operationtexts.h"

#include <QHBoxLayout>
#include <QHeaderView>
#include <QInputDialog>
#include <QJsonArray>
#include <QLabel>
#include <QMessageBox>
#include <QObject>
#include <QPointer>
#include <QPushButton>
#include <QSignalBlocker>
#include <QTreeWidget>
#include <QVBoxLayout>

namespace
{

const QString kKeys = QStringLiteral("/api/v1/security-keys");

QString kindText(const QString& kind)
{
    return kind == QLatin1String("primary") ? QObject::tr("Primary") : QObject::tr("Backup");
}

QString stateText(const QJsonObject& key)
{
    if (key.value("model_disabled").toBool())
        return QObject::tr("Model not allowed");
    if (key.value("confirmed_at").isNull())
        return QObject::tr("Waiting for approval");
    return key.value("vouched").toBool() ? QObject::tr("Valid, checked on Central") : QObject::tr("Valid");
}

} // namespace

SecurityKeysView::SecurityKeysView(ApiClient *api, QWidget *parent)
    : QWidget(parent), api_(api)
{
    auto *layout = new QVBoxLayout(this);
    auto *text = new QLabel(
        QObject::tr("A FIDO2 key approves deletions, granting full access and revoking agents. Register two "
                    "different keys: a primary and a backup one. A new key starts working after it is confirmed, "
                    "and for CRITICAL operations 24 hours later."), this);
    text->setWordWrap(true);
    layout->addWidget(text);

    list_ = new QTreeWidget(this);
    list_->setRootIsDecorated(false);
    list_->setHeaderLabels({QObject::tr("Administrator"), QObject::tr("Key"), QObject::tr("Name"),
                            QObject::tr("Model"), QObject::tr("State"), QObject::tr("Last used")});
    list_->header()->setSectionResizeMode(QHeaderView::ResizeToContents);
    layout->addWidget(list_, 1);

    details_ = new QLabel(this);
    details_->setTextFormat(Qt::PlainText);
    details_->setWordWrap(true);
    details_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    layout->addWidget(details_);
    status_ = new QLabel(this);
    status_->setTextFormat(Qt::PlainText);
    status_->setWordWrap(true);
    status_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    layout->addWidget(status_);

    auto *buttons = new QHBoxLayout;
    primary_ = new QPushButton(QObject::tr("Register primary"), this);
    primary_->setObjectName(QStringLiteral("registerPrimary"));
    backup_ = new QPushButton(QObject::tr("Register backup"), this);
    backup_->setObjectName(QStringLiteral("registerBackup"));
    confirm_ = new QPushButton(QObject::tr("Confirm selected"), this);
    confirm_->setObjectName(QStringLiteral("confirmKey"));
    revoke_ = new QPushButton(QObject::tr("Revoke selected"), this);
    revoke_->setObjectName(QStringLiteral("revokeKey"));
    auto *refresh = new QPushButton(QObject::tr("Refresh"), this);
    buttons->addWidget(primary_);
    buttons->addWidget(backup_);
    buttons->addWidget(confirm_);
    buttons->addWidget(revoke_);
    buttons->addStretch();
    buttons->addWidget(refresh);
    layout->addLayout(buttons);

    connect(primary_, &QPushButton::clicked, this, [this]() { registerKey(QStringLiteral("primary")); });
    connect(backup_, &QPushButton::clicked, this, [this]() { registerKey(QStringLiteral("backup")); });
    connect(confirm_, &QPushButton::clicked, this, &SecurityKeysView::confirmKey);
    connect(revoke_, &QPushButton::clicked, this, &SecurityKeysView::revokeKey);
    connect(refresh, &QPushButton::clicked, this, [this]() { showStatus({}, false); reload(); });
    connect(list_, &QTreeWidget::itemSelectionChanged, this, &SecurityKeysView::updateButtons);
    updateButtons();
}

void SecurityKeysView::showEvent(QShowEvent *event)
{
    QWidget::showEvent(event);
    reload();
}

void SecurityKeysView::reload()
{
    api_->request("GET", kKeys, [self = QPointer<SecurityKeysView>(this)](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (!response.ok)
                      {
                          self->showStatus(OperationTexts::error(response), true);
                          return;
                      }
                      const QString chosen = self->selected().value("id").toString();
                      {
                          const QSignalBlocker blocker(self->list_);
                          self->list_->clear();
                          self->keys_.clear();
                          for (const QJsonValue& value : response.object.value("security_keys").toArray())
                          {
                              const QJsonObject key = value.toObject();
                              const QString id = key.value("id").toString();
                              const QString used = OperationTexts::time(key.value("last_used_at"));
                              const QString name = key.value("username").toString();
                              auto *item = new QTreeWidgetItem(
                                  self->list_, {key.value("own").toBool() ? name + QObject::tr(" (you)") : name,
                                                kindText(key.value("kind").toString()), key.value("label").toString(),
                                                key.value("model").toString(), stateText(key),
                                                used.isEmpty() ? QStringLiteral("—") : used});
                              item->setData(0, Qt::UserRole, id);
                              self->keys_.insert(id, key);
                              if (id == chosen)
                                  self->list_->setCurrentItem(item);
                          }
                      }
                      self->updateButtons();
                  });
}

QJsonObject SecurityKeysView::selected() const
{
    const QList<QTreeWidgetItem*> items = list_->selectedItems();
    return items.isEmpty() ? QJsonObject() : keys_.value(items.first()->data(0, Qt::UserRole).toString());
}

void SecurityKeysView::registerKey(const QString& kind)
{
    bool accepted = false;
    QPointer<SecurityKeysView> self(this);
    const QString label = QInputDialog::getText(
        this, QObject::tr("Register a key"),
        QObject::tr("%1 key. Insert it and give it a clear name, for example “Blue, in the safe”:").arg(kindText(kind)),
        QLineEdit::Normal, QString(), &accepted).trimmed();
    if (!self || !accepted)
        return;

    working_ = true;
    updateButtons();
    showStatus(QObject::tr("Enter the password, then follow the Windows dialog. If it asks for permission to share "
                           "information about the key, agree: this is how Central learns the model."), false);
    SecurityKey::run(api_, SecurityKey::Action::Register, kKeys + QStringLiteral("/register/begin"),
                     kKeys + QStringLiteral("/register/finish"), {{"kind", kind}, {"label", label.left(128)}}, this,
                     [this](const ApiClient::Response& response)
                     {
                         working_ = false;
                         updateButtons();
                         reload();
                         if (!response.ok)
                         {
                             showStatus(QObject::tr("The key was not registered. ") + OperationTexts::error(response), true);
                             return;
                         }
                         const QJsonObject key = response.object.value("security_key").toObject();
                         showStatus(QObject::tr(
                                        "The key is registered but does not work yet. If you already have a working key, confirm the "
                                        "new one with it. If not, ask another Super Administrator or run on Central:\n"
                                        "security_admin.py confirm-key %1\nFingerprint to compare: %2")
                                        .arg(key.value("id").toString(), key.value("fingerprint").toString()), false);
                     });
}

void SecurityKeysView::confirmKey()
{
    const QJsonObject key = selected();
    const bool own = key.value("own").toBool();
    QPointer<SecurityKeysView> self(this);
    if (QMessageBox::question(
            this, QObject::tr("Confirm a key"),
            QObject::tr("Fingerprint of the new key:\n\n%1\n\n%2").arg(
                key.value("fingerprint").toString(),
                own ? QObject::tr("Confirm it with your working key? Insert the working key, not the new one.")
                    : QObject::tr("Ask %1 to read the fingerprint from their screen, in person or by phone. Does it match?")
                          .arg(key.value("username").toString())),
            QMessageBox::Yes | QMessageBox::No, QMessageBox::No) != QMessageBox::Yes || !self)
        return;

    working_ = true;
    updateButtons();
    showStatus(QObject::tr("Enter the password, then the PIN of your working key, and touch it."), false);
    const QString path = kKeys + QLatin1Char('/') + key.value("id").toString() + QStringLiteral("/confirm/");
    SecurityKey::run(api_, SecurityKey::Action::Sign, path + QStringLiteral("begin"), path + QStringLiteral("finish"), {}, this,
                     [this](const ApiClient::Response& response)
                     {
                         working_ = false;
                         updateButtons();
                         showStatus(response.ok ? QObject::tr("The key is confirmed and works.")
                                                : QObject::tr("The key was not confirmed. ") + OperationTexts::error(response),
                                    !response.ok);
                         reload();
                     });
}

void SecurityKeysView::revokeKey()
{
    const QJsonObject key = selected();
    bool accepted = false;
    QPointer<SecurityKeysView> self(this);
    const QString reason = QInputDialog::getText(
        this, QObject::tr("Revoke a key"),
        QObject::tr("The key “%1” (%2) will stop working at once, and open operations approved with it will be "
                    "cancelled.\nThe key cannot be restored, only registered again. Reason:")
            .arg(key.value("label").toString(), key.value("username").toString()),
        QLineEdit::Normal, QString(), &accepted).trimmed();
    if (!self || !accepted)
        return;
    api_->request("POST", kKeys + QLatin1Char('/') + key.value("id").toString() + QStringLiteral("/revoke"),
                  [self](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      self->showStatus(response.ok ? QObject::tr("The key was revoked. Operations cancelled: %1")
                                                         .arg(response.object.value("cancelled_operations").toInt())
                                                   : OperationTexts::error(response), !response.ok);
                      self->reload();
                  },
                  {{"reason", reason}});
}

void SecurityKeysView::updateButtons()
{
    bool hasPrimary = false;
    bool hasBackup = false;
    for (const QJsonObject& key : std::as_const(keys_))
    {
        if (!key.value("own").toBool() || key.value("confirmed_at").isNull())
            continue;  // a key that nobody confirmed may be replaced
        (key.value("kind").toString() == QLatin1String("primary") ? hasPrimary : hasBackup) = true;
    }
    const QJsonObject key = selected();
    primary_->setEnabled(!working_ && !hasPrimary);
    backup_->setEnabled(!working_ && !hasBackup);
    confirm_->setEnabled(!working_ && !key.isEmpty() && key.value("confirmed_at").isNull());
    revoke_->setEnabled(!working_ && !key.isEmpty());
    details_->setText(key.isEmpty() ? QString() : QObject::tr("Fingerprint: %1\nKey number: %2")
                                                      .arg(key.value("fingerprint").toString(), key.value("id").toString()));
}

void SecurityKeysView::showStatus(const QString& text, bool error)
{
    status_->setText(text);
    status_->setStyleSheet(error ? QStringLiteral("color: #C62828; font-weight: 600;") : QString());
}
