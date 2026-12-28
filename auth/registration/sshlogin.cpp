#include "sshlogin.h"

#include "common/sshaccess.h"
#include "common/sshidentity.h"

#include <QDir>
#include <QInputDialog>
#include <QLineEdit>
#include <QObject>

bool sshSignIn(ssh_session session, SshLogin& login, QWidget* parent, QString& error)
{
    if (!login.usesKey())
    {
        const QByteArray password = login.password.toUtf8();
        if (ssh_userauth_password(session, nullptr, password.constData()) == SSH_AUTH_SUCCESS)
            return true;
        error = QString::fromUtf8(ssh_get_error(session));
        return false;
    }

    const QString shown = QDir::toNativeSeparators(login.keyFile);
    const SshAccess::AskPassphrase ask = [&](bool wrongBefore, QString& passphrase)
    {
        if (!wrongBefore && !login.passphrase.isEmpty())
        {
            passphrase = login.passphrase;
            return true;
        }
        bool ok = false;
        const QString question = wrongBefore ? QObject::tr("Wrong passphrase. Passphrase of the SSH key %1:").arg(shown)
                                             : QObject::tr("Passphrase of the SSH key %1:").arg(shown);
        passphrase = QInputDialog::getText(parent, QObject::tr("SSH key"), question, QLineEdit::Password, QString(), &ok);
        if (ok)
            login.passphrase = passphrase;
        return ok;
    };

    SshIdentity::Key key;
    if (!SshAccess::loadKeyFile(login.keyFile, ask, key, error))
        return false;

    switch (ssh_userauth_publickey(session, nullptr, key.get()))
    {
    case SSH_AUTH_SUCCESS:
        return true;
    case SSH_AUTH_DENIED:
        error = QObject::tr("The server did not accept the SSH key:\n%1\n\nCheck that the public part of this key is in "
                            "~/.ssh/authorized_keys of root on the server.")
                    .arg(shown);
        return false;
    case SSH_AUTH_PARTIAL:
        error = QObject::tr("The server accepted the SSH key but also asks for another confirmation. The program cannot "
                            "sign in to such servers.");
        return false;
    default:
        error = QString::fromUtf8(ssh_get_error(session));
        return false;
    }
}
