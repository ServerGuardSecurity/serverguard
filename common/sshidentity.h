#ifndef SSHIDENTITY_H
#define SSHIDENTITY_H

#include <libssh/libssh.h>

#include <QByteArray>
#include <QString>

#include <memory>

// The SSH key of this computer: one Ed25519 key with which the program signs
// in to Central and to managed servers instead of a password.
//
// The private key never leaves this computer and is never written in clear:
// it is kept with SecureConfig (AES-256-GCM, the AES key protected by the
// system for the current user, DPAPI on Windows). On a server the public key is added to
// authorized_keys with forwarding switched off, so a stolen key cannot be used
// to tunnel into the network behind the server.
namespace SshIdentity
{

struct KeyDeleter
{
    void operator()(ssh_key key) const { ssh_key_free(key); }
};
using Key = std::unique_ptr<std::remove_pointer_t<ssh_key>, KeyDeleter>;

struct Info
{
    QString publicKey;    // "ssh-ed25519 AAAA... serverguard@COMPUTER", as in authorized_keys
    QString fingerprint;  // SHA256:..., as ssh-keygen -l shows it
};

// <AppPaths::configDirectory()>/ssh_identity.dat
QString defaultPath();

bool exists(const QString& path = defaultPath());

// Creates a new key and replaces the stored one. Servers that know only the
// old key ask for a password again.
bool create(QString& error, const QString& path = defaultPath());

bool info(Info& result, QString& error, const QString& path = defaultPath());

// The private key, for ssh_userauth_publickey().
bool load(Key& key, QString& error, const QString& path = defaultPath());

// Deletes the key from this computer. It stays in authorized_keys of servers
// until it is revoked there.
bool remove(QString& error, const QString& path = defaultPath());

// Shell commands run as the signed-in user on a server. Both print a marker
// line when they succeeded: KeyAddedMarker / KeyRemovedMarker.
QByteArray authorizeCommand(const QString& publicKey);
QByteArray revokeCommand(const QString& publicKey);
inline constexpr const char* KeyAddedMarker = "SERVERGUARD_KEY_ADDED";
inline constexpr const char* KeyRemovedMarker = "SERVERGUARD_KEY_REMOVED";

// Options in front of the key in authorized_keys.
inline constexpr const char* AuthorizedKeyOptions = "no-agent-forwarding,no-port-forwarding,no-X11-forwarding,no-user-rc";

}

#endif // SSHIDENTITY_H
