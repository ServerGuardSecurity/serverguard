#include "masterkeyprotector.h"

#include "aesgcm.h"

#include <QObject>

namespace
{

constexpr char WRAP_VERSION = 1;
const QByteArray WRAP_LABEL("ServerGuard master key wrap");
constexpr int WRAPPED_SIZE = 1 + AesGcm::NONCE_SIZE + AesGcm::TAG_SIZE + AesGcm::KEY_SIZE;

QByteArray aad()
{
    return WRAP_LABEL + QByteArray(1, WRAP_VERSION);
}

QString damagedEntry()
{
    return QObject::tr("The key of the encrypted files in the keyring of the user is damaged.");
}

// The master key from the store; with create, a new one when there is none.
bool obtain(MasterKeyProtector::Store& store, bool create, QByteArray& masterKey, QString& error)
{
    using ReadResult = MasterKeyProtector::Store::ReadResult;

    masterKey.clear();
    const ReadResult result = store.read(masterKey, error);

    if (result == ReadResult::Failed)
    {
        AesGcm::wipe(masterKey);
        masterKey.clear();
        return false;
    }

    if (result == ReadResult::Found)
    {
        if (masterKey.size() == MasterKeyProtector::MASTER_KEY_SIZE)
            return true;
        AesGcm::wipe(masterKey);
        masterKey.clear();
        error = damagedEntry();
        return false;
    }

    if (!create)
    {
        error = QObject::tr("The key of the encrypted files is not in the keyring of the user. The file was "
                            "saved by another user or on another computer, or the key was deleted from the "
                            "keyring.");
        return false;
    }

    QByteArray created(MasterKeyProtector::MASTER_KEY_SIZE, '\0');
    if (!AesGcm::randomBytes(created))
    {
        error = QObject::tr("Could not generate an encryption key.");
        return false;
    }

    const bool written = store.write(created, error);
    AesGcm::wipe(created);
    if (!written)
        return false;

    // Read back what the keyring keeps: if another copy of the program has
    // created its key at the same moment, both use the one that stayed.
    if (store.read(masterKey, error) != ReadResult::Found)
    {
        AesGcm::wipe(masterKey);
        masterKey.clear();
        if (error.isEmpty())
            error = QObject::tr("The keyring of the user did not keep the key of the encrypted files.");
        return false;
    }

    if (masterKey.size() != MasterKeyProtector::MASTER_KEY_SIZE)
    {
        AesGcm::wipe(masterKey);
        masterKey.clear();
        error = damagedEntry();
        return false;
    }
    return true;
}

} // namespace

namespace MasterKeyProtector
{

bool wrap(Store& store, const QByteArray& key, QByteArray& wrapped, QString& error)
{
    wrapped.clear();

    if (key.size() != AesGcm::KEY_SIZE)
    {
        error = QObject::tr("The key to protect has an invalid size.");
        return false;
    }

    QByteArray masterKey;
    if (!obtain(store, true, masterKey, error))
        return false;

    QByteArray nonce(AesGcm::NONCE_SIZE, '\0');
    QByteArray ciphertext;
    QByteArray tag;

    const bool ok = AesGcm::randomBytes(nonce) && AesGcm::encrypt(masterKey, nonce, aad(), key, ciphertext, tag);
    AesGcm::wipe(masterKey);

    if (!ok)
    {
        error = QObject::tr("Encryption of the key with the key from the keyring failed.");
        return false;
    }

    wrapped = QByteArray(1, WRAP_VERSION) + nonce + tag + ciphertext;
    return true;
}

bool unwrap(Store& store, const QByteArray& wrapped, QByteArray& key, QString& error)
{
    key.clear();

    if (wrapped.size() != WRAPPED_SIZE || wrapped.at(0) != WRAP_VERSION)
    {
        error = QObject::tr("The protected key has an invalid size.");
        return false;
    }

    QByteArray masterKey;
    if (!obtain(store, false, masterKey, error))
        return false;

    const QByteArray nonce = wrapped.mid(1, AesGcm::NONCE_SIZE);
    const QByteArray tag = wrapped.mid(1 + AesGcm::NONCE_SIZE, AesGcm::TAG_SIZE);
    const QByteArray ciphertext = wrapped.mid(1 + AesGcm::NONCE_SIZE + AesGcm::TAG_SIZE);

    const bool ok = AesGcm::decrypt(masterKey, nonce, aad(), ciphertext, tag, key);
    AesGcm::wipe(masterKey);

    if (!ok)
    {
        error = QObject::tr("The file was protected with another key of the keyring: it was saved by another "
                            "user or on another computer, or the key in the keyring was replaced.");
        return false;
    }
    return true;
}

} // namespace MasterKeyProtector
