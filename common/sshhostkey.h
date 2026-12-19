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

// Asks the server, through this connection, which key it shows to new ones and
// remembers that key. A freshly installed system may replace its SSH keys while
// Central is being set up; the next connection would then be refused.
// Only for a session opened by connectVerified() and signed in as root: the
// answer is trusted because the server on the other end has been verified.
// "changed" tells whether another key was remembered before.
bool rememberCurrentKey(ssh_session session, const QString& host, unsigned int port,
                        bool& changed, QString& error);

}

#endif // SSHHOSTKEY_H
