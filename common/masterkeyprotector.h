#ifndef MASTERKEYPROTECTOR_H
#define MASTERKEYPROTECTOR_H

#include <QByteArray>
#include <QString>

// KeyProtector::Kind::SecretService without the system part: the AES key of a
// file is wrapped with a master key that the keyring of the user keeps
// (Secret Service on Linux, see keyprotector_unix.cpp). The keyring itself is
// behind Store, so the logic is the same on every system and is tested with a
// store in memory (tests/secureconfig_test.cpp).
//
// The wrapped key:
//   version    1 byte, 1
//   nonce      12 bytes
//   tag GCM    16 bytes
//   AES-256-GCM(master key, key of the file), 32 bytes
// The version byte is the AAD, together with a fixed label.
//
// The master key: 32 random bytes, created at the first save and never on
// read. It lives in memory only during wrap() and unwrap().
namespace MasterKeyProtector
{

constexpr int MASTER_KEY_SIZE = 32;

class Store
{
public:
    enum class ReadResult
    {
        Found,
        Missing,  // no such entry: never created, or deleted from the keyring
        Failed    // keyring not available, locked, access refused...
    };

    virtual ~Store() = default;

    virtual ReadResult read(QByteArray& masterKey, QString& error) = 0;
    virtual bool write(const QByteArray& masterKey, QString& error) = 0;
};

// Creates the master key in the store if there is none yet.
bool wrap(Store& store, const QByteArray& key, QByteArray& wrapped, QString& error);

// Never creates the master key: a file without one cannot be opened anyway.
bool unwrap(Store& store, const QByteArray& wrapped, QByteArray& key, QString& error);

} // namespace MasterKeyProtector

#endif // MASTERKEYPROTECTOR_H
