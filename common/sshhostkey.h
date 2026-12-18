#ifndef SSHHOSTKEY_H
#define SSHHOSTKEY_H

#include <libssh/libssh.h>

#include <QString>

// Makes sure that an SSH server is the same one as last time, before the
// password is sent to it.
namespace SshHostKey
{

// Connects and checks the key of the server. On the first connection the user
// is shown the fingerprint and decides. A changed key is always refused.
// Call after the options of the session are set and instead of ssh_connect().
bool connectVerified(ssh_session session, const QString& host, unsigned int port, QString& error);

}

#endif // SSHHOSTKEY_H
