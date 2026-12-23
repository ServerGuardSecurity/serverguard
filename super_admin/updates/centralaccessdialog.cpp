#include "centralaccessdialog.h"

#include "common/sshclient.h"

#include <QComboBox>
#include <QDialogButtonBox>
#include <QDir>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QObject>
#include <QPushButton>
#include <QSpinBox>
#include <QVBoxLayout>

CentralAccessDialog::CentralAccessDialog(const QString& host, unsigned int port, const QString& user, QWidget* parent)
    : QDialog(parent), host_(host)
{
    setObjectName(QStringLiteral("CentralAccessDialog"));
    setWindowTitle(QObject::tr("Central update"));
    setMinimumWidth(560);

    auto* layout = new QVBoxLayout(this);
    layout->setSpacing(12);

    auto* about = new QLabel(QObject::tr("Central will be unavailable for about a minute, agents will send their data "
                                         "later.\n\nHow to sign in over SSH to %1?").arg(host), this);
    about->setTextFormat(Qt::PlainText);
    about->setWordWrap(true);
    layout->addWidget(about);

    form_ = new QFormLayout();
    layout->addLayout(form_);

    auto* account = new QHBoxLayout();
    user_ = new QLineEdit(this);
    user_->setObjectName(QStringLiteral("userEdit"));
    account->addWidget(user_, 1);
    account->addWidget(new QLabel(QObject::tr("Port"), this));
    port_ = new QSpinBox(this);
    port_->setRange(1, 65535);
    account->addWidget(port_);
    form_->addRow(QObject::tr("SSH user"), account);

    method_ = new QComboBox(this);
    method_->setObjectName(QStringLiteral("accessBox"));
    method_->addItem(QObject::tr("SSH key file"), static_cast<int>(SshAccess::Method::KeyFile));
    method_->addItem(QObject::tr("Password"), static_cast<int>(SshAccess::Method::Password));
    method_->addItem(QObject::tr("Key of this program, or a password if it is not accepted"),
                     static_cast<int>(SshAccess::Method::Automatic));
    form_->addRow(QObject::tr("Sign in with"), method_);

    keyRow_ = new QWidget(this);
    auto* keyLayout = new QHBoxLayout(keyRow_);
    keyLayout->setContentsMargins(0, 0, 0, 0);
    keyFile_ = new QLineEdit(keyRow_);
    keyFile_->setObjectName(QStringLiteral("keyFileEdit"));
    keyLayout->addWidget(keyFile_, 1);
    auto* browse = new QPushButton(QObject::tr("Browse..."), keyRow_);
    browse->setAutoDefault(false);
    keyLayout->addWidget(browse);
    form_->addRow(QObject::tr("Key file"), keyRow_);

    auto* hint = new QLabel(QObject::tr("This is a user of the server itself, not of ServerGuard. If it is not root, it "
                                        "needs the right to use sudo. Many servers do not let root sign in with a "
                                        "password."), this);
    hint->setWordWrap(true);
    hint->setStyleSheet(QStringLiteral("color: #69675F; font-size: 12px;"));
    layout->addWidget(hint);

    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Cancel, this);
    auto* update = buttons->addButton(QObject::tr("Update Central"), QDialogButtonBox::AcceptRole);
    update->setDefault(true);
    connect(buttons, &QDialogButtonBox::accepted, this, &CentralAccessDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, this, &CentralAccessDialog::reject);
    layout->addWidget(buttons);

    connect(browse, &QPushButton::clicked, this, [this]() {
        const QString chosen = SshPrompts::chooseKeyFile(this, keyFile_->text());
        if (!chosen.isEmpty())
            keyFile_->setText(QDir::toNativeSeparators(chosen));
    });
    connect(method_, &QComboBox::currentIndexChanged, this, &CentralAccessDialog::updateRows);

    SshAccess::Account account_{user, port};
    QString error;  // what cannot be read is reported when it is saved
    SshAccess::loadAccount(host, account_, error);
    user_->setText(account_.user);
    port_->setValue(static_cast<int>(account_.port));
    loadAccess();
    // Every user has an own way to sign in.
    connect(user_, &QLineEdit::editingFinished, this, &CentralAccessDialog::loadAccess);
}

QString CentralAccessDialog::user() const
{
    return user_->text().trimmed();
}

unsigned int CentralAccessDialog::port() const
{
    return static_cast<unsigned int>(port_->value());
}

SshAccess::Method CentralAccessDialog::method() const
{
    return static_cast<SshAccess::Method>(method_->currentData().toInt());
}

void CentralAccessDialog::loadAccess()
{
    SshAccess::Choice saved;
    QString error;
    // Nothing remembered must not undo what was just chosen in the window.
    if (SshAccess::load(host_, port(), user(), saved, error)
        && (saved.method != SshAccess::Method::Automatic || !isVisible()))
        showAccess(saved);
}

void CentralAccessDialog::showAccess(const SshAccess::Choice& access)
{
    method_->setCurrentIndex(method_->findData(static_cast<int>(access.method)));
    if (!access.keyFile.isEmpty())
        keyFile_->setText(QDir::toNativeSeparators(access.keyFile));
    updateRows();
}

void CentralAccessDialog::updateRows()
{
    form_->setRowVisible(keyRow_, method() == SshAccess::Method::KeyFile);
    layout()->activate();
    resize(width(), layout()->totalHeightForWidth(width()));
}

void CentralAccessDialog::accept()
{
    SshAccess::Choice access{method(), QString()};
    QString error;
    if (user().isEmpty())
        error = QObject::tr("Enter the SSH user.");
    else if (access.method == SshAccess::Method::KeyFile)
    {
        // "Copy as path" in Windows Explorer adds quotes.
        access.keyFile = QDir::fromNativeSeparators(keyFile_->text().remove(QLatin1Char('"')).trimmed());
        if (access.keyFile.isEmpty())
            error = QObject::tr("Choose the file of the private SSH key, or another way to sign in.");
        else
            SshAccess::checkKeyFile(access.keyFile, error);
    }
    if (!error.isEmpty())
    {
        QMessageBox::warning(this, windowTitle(), error);
        return;
    }

    access_ = access;
    // Without this the update still works, the window is only not filled in next time.
    if (!SshAccess::saveAccount(host_, {user(), port()}, error) || !SshAccess::save(host_, port(), user(), access, error))
        QMessageBox::warning(this, windowTitle(), error);
    QDialog::accept();
}
