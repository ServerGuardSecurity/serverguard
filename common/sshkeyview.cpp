#include "sshkeyview.h"
#include "sshclient.h"
#include "sshidentity.h"

#include <QApplication>
#include <QClipboard>
#include <QHBoxLayout>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QRegularExpression>
#include <QVBoxLayout>

SshKeyView::SshKeyView(QWidget* parent) : QWidget(parent)
{
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);

    auto* title = new QLabel(tr("SSH key of this computer"), this);
    title->setStyleSheet(QStringLiteral("font-weight: 700;"));
    layout->addWidget(title);

    auto* explanation = new QLabel(
        tr("With this key the program signs in to Central and managed servers without a password. The private key "
           "never leaves this computer and is stored encrypted for your Windows account. On a server it can only run "
           "commands: forwarding of ports and agents is switched off. If this computer may have been compromised, "
           "remove the key from your servers and create a new one."),
        this);
    explanation->setWordWrap(true);
    layout->addWidget(explanation);

    status_ = new QLabel(this);
    status_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    layout->addWidget(status_);

    auto* keyRow = new QHBoxLayout;
    publicKey_ = new QLineEdit(this);
    publicKey_->setReadOnly(true);
    publicKey_->setPlaceholderText(tr("No key yet"));
    copy_ = new QPushButton(tr("Copy public key"), this);
    keyRow->addWidget(publicKey_, 1);
    keyRow->addWidget(copy_);
    layout->addLayout(keyRow);

    auto* buttons = new QHBoxLayout;
    create_ = new QPushButton(tr("Create key"), this);
    revoke_ = new QPushButton(tr("Remove from a server..."), this);
    replace_ = new QPushButton(tr("Replace key"), this);
    delete_ = new QPushButton(tr("Delete from this computer"), this);
    for (QPushButton* button : {create_, revoke_, replace_, delete_})
        buttons->addWidget(button);
    buttons->addStretch(1);
    layout->addLayout(buttons);

    connect(copy_, &QPushButton::clicked, this, [this]() { QApplication::clipboard()->setText(publicKey_->text()); });
    connect(create_, &QPushButton::clicked, this, &SshKeyView::create);
    connect(replace_, &QPushButton::clicked, this, &SshKeyView::replace);
    connect(delete_, &QPushButton::clicked, this, &SshKeyView::deleteLocal);
    connect(revoke_, &QPushButton::clicked, this, &SshKeyView::revokeOnServer);
    reload();
}

void SshKeyView::reload()
{
    SshIdentity::Info identity;
    QString error;
    const bool present = SshIdentity::exists();
    const bool readable = present && SshIdentity::info(identity, error);

    if (!present)
        status_->setText(tr("There is no key yet. It is created when you first agree to add it on a server, or here."));
    else if (!readable)
        status_->setText(error);
    else
        status_->setText(tr("Ed25519, fingerprint %1").arg(identity.fingerprint));

    publicKey_->setText(identity.publicKey);
    copy_->setEnabled(readable);
    create_->setVisible(!present);
    revoke_->setEnabled(readable);
    replace_->setVisible(present);
    delete_->setVisible(present);
}

void SshKeyView::create()
{
    QString error;
    if (!SshIdentity::create(error))
        QMessageBox::warning(this, tr("SSH key"), error);
    reload();
}

void SshKeyView::replace()
{
    if (QMessageBox::question(
            this, tr("Replace SSH key"),
            tr("The new key has to be added on every server again: the program asks for the password once and offers "
               "to add it.\n\nThe old key stays in authorized_keys of the servers until it is removed. If it may "
               "have been stolen, first remove it from your servers with \"Remove from a server...\".\n\nReplace the "
               "key now?"),
            QMessageBox::Yes | QMessageBox::No, QMessageBox::No)
        != QMessageBox::Yes)
        return;
    create();
}

void SshKeyView::deleteLocal()
{
    if (QMessageBox::question(this, tr("Delete SSH key"),
                              tr("Delete the key from this computer? The program will sign in with passwords again. "
                                 "The key stays on servers where it was added until it is removed there."),
                              QMessageBox::Yes | QMessageBox::No, QMessageBox::No)
        != QMessageBox::Yes)
        return;
    QString error;
    if (!SshIdentity::remove(error))
        QMessageBox::warning(this, tr("SSH key"), error);
    reload();
}

void SshKeyView::revokeOnServer()
{
    bool accepted = false;
    const QString target = QInputDialog::getText(this, tr("Remove SSH key from a server"),
                                                 tr("Server as user@host or user@host:port:"), QLineEdit::Normal,
                                                 QStringLiteral("root@"), &accepted)
                               .trimmed();
    if (!accepted)
        return;

    static const QRegularExpression format(QStringLiteral("^([A-Za-z0-9._-]+)@([^\\s@:/]+|\\[[0-9A-Fa-f:.]+\\])(?::(\\d{1,5}))?$"));
    const QRegularExpressionMatch match = format.match(target);
    const unsigned int port = match.captured(3).isEmpty() ? 22u : match.captured(3).toUInt();
    if (!match.hasMatch() || port == 0 || port > 65535)
    {
        QMessageBox::warning(this, tr("SSH key"), tr("Write the server as user@host or user@host:port."));
        return;
    }
    QString host = match.captured(2);
    host.remove(QLatin1Char('[')).remove(QLatin1Char(']'));

    SshPrompts prompts = SshPrompts::dialogs(this);
    prompts.installKey = nullptr;  // removing, not adding

    SshClient ssh;
    QString error;
    QApplication::setOverrideCursor(Qt::WaitCursor);
    const bool removed = ssh.open(host, port, match.captured(1), prompts, error) && ssh.revokeIdentity(error);
    QApplication::restoreOverrideCursor();

    if (removed)
        QMessageBox::information(this, tr("SSH key"),
                                 tr("The key of this computer was removed from authorized_keys of %1. The next "
                                    "connection to this server asks for the password.")
                                     .arg(ssh.target()));
    else
        QMessageBox::warning(this, tr("SSH key"), tr("The key was not removed:\n%1").arg(error));
}
