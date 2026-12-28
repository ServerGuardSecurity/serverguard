#ifndef SSHLOGIN_H
#define SSHLOGIN_H

#include <QString>

#include <libssh/libssh.h>

class QWidget;

// How the installation of Central signs in to the server: a password, or a
// private key file (OpenSSH format) like the agents' installation can use.
// Kept in memory only, for the windows of the installation.
struct SshLogin
{
    QString password;
    QString keyFile;
    QString passphrase;  // asked once if the key has one, then reused

    bool usesKey() const { return !keyFile.isEmpty(); }
};

// Authenticates an already connected and verified session. The passphrase of
// the key is asked with a dialog over parent when needed.
bool sshSignIn(ssh_session session, SshLogin& login, QWidget* parent, QString& error);

#endif // SSHLOGIN_H
