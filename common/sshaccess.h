#ifndef SSHACCESS_H
#define SSHACCESS_H

#include "sshidentity.h"

#include <QByteArray>
#include <QString>

#include <functional>

// How the program signs in to a managed server: chosen when the server is
// added and remembered on this computer, separately for every server.
//
// Only the method and the path of the key file are kept, encrypted like the
// other settings (SecureConfig). The key is read from its file every time;
// passwords and passphrases are never stored.
namespace SshAccess
{

enum class Method
{
    Automatic,  // the key of this computer, then a password (SshIdentity)
    KeyFile,    // only the private key from keyFile
    Password    // only a password
};

struct Choice
{
    Method method = Method::Automatic;
    QString keyFile;
};

// %APPDATA%\ServerGuard\Central\ssh_access.dat
QString defaultPath();

// Automatic when nothing was chosen for this server. False: the file cannot be read.
bool load(const QString& host, unsigned int port, const QString& user, Choice& choice, QString& error,
          const QString& path = defaultPath());
bool save(const QString& host, unsigned int port, const QString& user, const Choice& choice, QString& error,
          const QString& path = defaultPath());

// Asks for the passphrase of a key; false when the person cancelled.
using AskPassphrase = std::function<bool(bool wrongBefore, QString& passphrase)>;

// Is this a private key the program can use? Explains what is wrong with
// other files: a public key, a PuTTY key... The passphrase is not needed.
bool checkKeyFile(const QString& keyFile, QString& error);

// Reads the private key, for ssh_userauth_publickey().
bool loadKeyFile(const QString& keyFile, const AskPassphrase& askPassphrase, SshIdentity::Key& key, QString& error);

// Shell command, run as root: lets the user run sudo without a password. The
// rule is checked by visudo before it is put in place, because a broken file
// would stop sudo for everybody. No single quotes: it goes into sh -c '...'.
// Empty when the user name is not a plain one.
QByteArray allowSudoCommand(const QString& user);

// Takes the rule back.
QByteArray forbidSudoCommand(const QString& user);

}

#endif // SSHACCESS_H
