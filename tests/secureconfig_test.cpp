// Encrypted files of the program (common/secureconfig.*, common/keyprotector.*):
// format, protection against changes and the folder of the settings.
//
// On Windows the files are protected with DPAPI, as in the program. The
// keyring of Linux (Kind::SecretService) is tested on every system with a
// store in memory in place of the keyring: the files and the master key are
// the same as in the program, only the place of the master key differs.
//
//   cmake -DSERVERGUARD_TESTS=ON ... && secureconfig_test

#include "common/apppaths.h"
#include "common/keyprotector.h"
#include "common/masterkeyprotector.h"
#include "common/secureconfig.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QTemporaryDir>
#include <QTest>

#include <openssl/evp.h>
#include <openssl/rand.h>

namespace
{

const QByteArray kSecret = QByteArrayLiteral("{\"secret\":\"value of the test\"}");

QByteArray readAll(const QString& path)
{
    QFile file(path);
    return file.open(QIODevice::ReadOnly) ? file.readAll() : QByteArray();
}

bool writeAll(const QString& path, const QByteArray& data)
{
    QFile file(path);
    return file.open(QIODevice::WriteOnly | QIODevice::Truncate) && file.write(data) == data.size();
}

QByteArray uint32(quint32 value)
{
    QByteArray bytes(4, '\0');
    for (int i = 0; i < 4; ++i)
        bytes[i] = static_cast<char>((value >> (24 - 8 * i)) & 0xFF);
    return bytes;
}

// A file in the format of version 1 (SGCFG1, up to 1.8.0): header without the
// kind, the key always under DPAPI.
QByteArray makeVersion1(const QByteArray& plaintext, QString& error)
{
    QByteArray key(32, '\0'), nonce(12, '\0');
    RAND_bytes(reinterpret_cast<unsigned char*>(key.data()), 32);
    RAND_bytes(reinterpret_cast<unsigned char*>(nonce.data()), 12);
    QByteArray wrapped;
    if (!KeyProtector::wrap(KeyProtector::Kind::Dpapi, key, wrapped, error))
        return {};
    const QByteArray header = QByteArrayLiteral("SGCFG1") + uint32(static_cast<quint32>(wrapped.size())) + wrapped + nonce;

    QByteArray ciphertext(plaintext.size(), '\0'), tag(16, '\0');
    int length = 0;
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr);
    EVP_EncryptInit_ex(ctx, nullptr, nullptr, reinterpret_cast<const unsigned char*>(key.constData()),
                       reinterpret_cast<const unsigned char*>(nonce.constData()));
    EVP_EncryptUpdate(ctx, nullptr, &length, reinterpret_cast<const unsigned char*>(header.constData()),
                      static_cast<int>(header.size()));
    EVP_EncryptUpdate(ctx, reinterpret_cast<unsigned char*>(ciphertext.data()), &length,
                      reinterpret_cast<const unsigned char*>(plaintext.constData()), static_cast<int>(plaintext.size()));
    unsigned char block[16];
    EVP_EncryptFinal_ex(ctx, block, &length);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag.data());
    EVP_CIPHER_CTX_free(ctx);
    return header + tag + ciphertext;
}

// The keyring of the user, in memory.
class MemoryStore final : public MasterKeyProtector::Store
{
public:
    QByteArray masterKey;
    bool present = false;
    QString failure;       // not empty: the keyring is not available
    bool refuseWrite = false;
    QByteArray otherCopy;  // not empty: another copy of the program wrote this key at the same time
    int writes = 0;

    ReadResult read(QByteArray& key, QString& error) override
    {
        if (!failure.isEmpty())
        {
            error = failure;
            return ReadResult::Failed;
        }
        if (!present)
            return ReadResult::Missing;
        key = masterKey;
        return ReadResult::Found;
    }

    bool write(const QByteArray& key, QString& error) override
    {
        if (refuseWrite)
        {
            error = QStringLiteral("refused by the test");
            return false;
        }
        ++writes;
        masterKey = otherCopy.isEmpty() ? key : otherCopy;
        present = true;
        return true;
    }
};

QByteArray randomKey()
{
    QByteArray key(32, '\0');
    RAND_bytes(reinterpret_cast<unsigned char*>(key.data()), 32);
    return key;
}

} // namespace

class SecureConfigTest : public QObject
{
    Q_OBJECT

private:
    QTemporaryDir directory_;
    bool systemProtector_ = false;  // DPAPI is there, the files are protected for real
    MemoryStore keyring_;           // the keyring of Linux, where it is tested

    QString file(const QString& name) const { return directory_.filePath(name); }

    QString saved(const QString& name)
    {
        const QString path = file(name);
        QString error;
        [&] { QVERIFY2(SecureConfig::saveEncrypted(path, kSecret, error), qPrintable(error)); }();
        return path;
    }

    // Back to the protector of initTestCase.
    void restoreKeyring()
    {
#ifdef Q_OS_WIN
        KeyProtector::useMasterKeyStore(nullptr);
#else
        KeyProtector::useMasterKeyStore(&keyring_);
#endif
    }

private slots:
    void initTestCase()
    {
        QVERIFY(directory_.isValid());
#ifdef Q_OS_WIN
        systemProtector_ = true;
#else
        KeyProtector::useMasterKeyStore(&keyring_);
#endif
    }

    void savedFileIsReadBack()
    {
        const QString path = saved(QStringLiteral("round/trip.dat"));
        QByteArray plaintext;
        QString error;
        QVERIFY2(SecureConfig::loadDecrypted(path, plaintext, error), qPrintable(error));
        QCOMPARE(plaintext, kSecret);
        QVERIFY(!readAll(path).contains(kSecret));
    }

    void newFilesAreVersion2WithTheKindOfTheSystem()
    {
        const QByteArray data = readAll(saved(QStringLiteral("version.dat")));
        QVERIFY(data.startsWith("SGCFG2"));
        QVERIFY(SecureConfig::isProtectedData(data));
        QCOMPARE(static_cast<quint8>(data.at(6)), static_cast<quint8>(KeyProtector::platformDefault()));
    }

    void everyChangedByteIsRefused()
    {
        const QString path = saved(QStringLiteral("tamper.dat"));
        const QByteArray original = readAll(path);
        for (qsizetype i = 0; i < original.size(); ++i)
        {
            QByteArray changed = original;
            changed[i] = static_cast<char>(changed.at(i) ^ 0x01);
            QVERIFY(writeAll(path, changed));
            QByteArray plaintext;
            QString error;
            QVERIFY2(!SecureConfig::loadDecrypted(path, plaintext, error), qPrintable(QStringLiteral("byte %1").arg(i)));
            QVERIFY(plaintext.isEmpty());
            QVERIFY(!error.isEmpty());
        }
    }

    void changedKindIsRefused()
    {
        const QString path = saved(QStringLiteral("kind.dat"));
        const QByteArray original = readAll(path);
        for (const KeyProtector::Kind kind :
             {KeyProtector::Kind::Dpapi, KeyProtector::Kind::SecretService, KeyProtector::Kind::Test})
        {
            if (static_cast<quint8>(kind) == static_cast<quint8>(original.at(6)))
                continue;
            QByteArray changed = original;
            changed[6] = static_cast<char>(kind);
            QVERIFY(writeAll(path, changed));
            QByteArray plaintext;
            QString error;
            QVERIFY(!SecureConfig::loadDecrypted(path, plaintext, error));
            QVERIFY(plaintext.isEmpty());
        }
    }

    void truncatedFileIsRefused()
    {
        const QString path = saved(QStringLiteral("short.dat"));
        const QByteArray original = readAll(path);
        for (const qsizetype size : {qsizetype(0), qsizetype(6), qsizetype(10), original.size() - 1})
        {
            QVERIFY(writeAll(path, original.left(size)));
            QByteArray plaintext;
            QString error;
            QVERIFY(!SecureConfig::loadDecrypted(path, plaintext, error));
        }
    }

    void unknownVersionAsksForUpdate()
    {
        QByteArray data = readAll(saved(QStringLiteral("future.dat")));
        data[5] = '9';
        const QString path = file(QStringLiteral("future.dat"));
        QVERIFY(writeAll(path, data));
        QByteArray plaintext;
        QString error;
        QVERIFY(!SecureConfig::loadDecrypted(path, plaintext, error));
        QVERIFY2(error.contains(QLatin1String("newer version")), qPrintable(error));
    }

    void plainFileIsNotTakenAsEncrypted()
    {
        const QString path = file(QStringLiteral("plain.dat"));
        QVERIFY(writeAll(path, kSecret));
        QVERIFY(!SecureConfig::isProtectedData(kSecret));
        QByteArray plaintext;
        QString error;
        QVERIFY(!SecureConfig::loadDecrypted(path, plaintext, error));
    }

    void version1IsStillRead()
    {
        if (!systemProtector_)
            QSKIP("Version 1 files exist only on Windows (DPAPI).");
        QString error;
        const QByteArray old = makeVersion1(kSecret, error);
        QVERIFY2(!old.isEmpty(), qPrintable(error));
        const QString path = file(QStringLiteral("version1.dat"));
        QVERIFY(writeAll(path, old));
        QByteArray plaintext;
        QVERIFY2(SecureConfig::loadDecrypted(path, plaintext, error), qPrintable(error));
        QCOMPARE(plaintext, kSecret);

        // Changed header of version 1 is refused too.
        QByteArray changed = old;
        changed[7] = static_cast<char>(changed.at(7) ^ 0x01);
        QVERIFY(writeAll(path, changed));
        QVERIFY(!SecureConfig::loadDecrypted(path, plaintext, error));
    }

    void unknownKindsAreRefused()
    {
        QVERIFY(!KeyProtector::isKnown(0));
        QVERIFY(!KeyProtector::isKnown(3));
        QVERIFY(!KeyProtector::isKnown(0xFF));
    }

    void filesAreForTheOwnerOnly()
    {
#ifdef Q_OS_WIN
        QSKIP("On Windows the profile folder is closed by its ACL.");
#else
        const QString path = saved(QStringLiteral("owner/only.dat"));
        QCOMPARE(QFileInfo(path).permissions() & ~(QFileDevice::ReadUser | QFileDevice::WriteUser),
                 QFileDevice::ReadOwner | QFileDevice::WriteOwner);
        const QFileDevice::Permissions folder = QFileInfo(QFileInfo(path).path()).permissions();
        QVERIFY(!(folder & (QFileDevice::ReadGroup | QFileDevice::ReadOther | QFileDevice::ExeGroup | QFileDevice::ExeOther)));
#endif
    }

    // --- Kind::SecretService: the master key in the keyring ----------------

    void keyringFilesAreReadBackAndProtected()
    {
        MemoryStore store;
        KeyProtector::useMasterKeyStore(&store);
        const QString path = saved(QStringLiteral("keyring/file.dat"));
        const QByteArray original = readAll(path);
        QCOMPARE(static_cast<quint8>(original.at(6)), static_cast<quint8>(KeyProtector::Kind::SecretService));
        QCOMPARE(store.writes, 1);

        QByteArray plaintext;
        QString error;
        QVERIFY2(SecureConfig::loadDecrypted(path, plaintext, error), qPrintable(error));
        QCOMPARE(plaintext, kSecret);

        for (qsizetype i = 0; i < original.size(); ++i)
        {
            QByteArray changed = original;
            changed[i] = static_cast<char>(changed.at(i) ^ 0x01);
            QVERIFY(writeAll(path, changed));
            QVERIFY2(!SecureConfig::loadDecrypted(path, plaintext, error), qPrintable(QStringLiteral("byte %1").arg(i)));
            QVERIFY(plaintext.isEmpty());
        }

        // The file of another user: another master key in the keyring.
        QVERIFY(writeAll(path, original));
        MemoryStore other;
        other.masterKey = randomKey();
        other.present = true;
        KeyProtector::useMasterKeyStore(&other);
        QVERIFY(!SecureConfig::loadDecrypted(path, plaintext, error));
        QVERIFY2(error.contains(QLatin1String("another key")), qPrintable(error));

        restoreKeyring();
    }

    void masterKeyIsCreatedOnceAndKept()
    {
        MemoryStore store;
        const QByteArray first = randomKey(), second = randomKey();
        QByteArray wrappedFirst, wrappedSecond, key;
        QString error;
        QVERIFY2(MasterKeyProtector::wrap(store, first, wrappedFirst, error), qPrintable(error));
        QVERIFY2(MasterKeyProtector::wrap(store, second, wrappedSecond, error), qPrintable(error));
        QCOMPARE(store.writes, 1);
        QCOMPARE(store.masterKey.size(), MasterKeyProtector::MASTER_KEY_SIZE);
        QVERIFY(!wrappedFirst.contains(first));
        QVERIFY(wrappedFirst != wrappedSecond);

        QVERIFY2(MasterKeyProtector::unwrap(store, wrappedFirst, key, error), qPrintable(error));
        QCOMPARE(key, first);
        QVERIFY2(MasterKeyProtector::unwrap(store, wrappedSecond, key, error), qPrintable(error));
        QCOMPARE(key, second);
    }

    void readingNeverCreatesTheMasterKey()
    {
        MemoryStore creator, empty;
        QByteArray wrapped, key;
        QString error;
        QVERIFY(MasterKeyProtector::wrap(creator, randomKey(), wrapped, error));
        QVERIFY(!MasterKeyProtector::unwrap(empty, wrapped, key, error));
        QVERIFY2(error.contains(QLatin1String("not in the keyring")), qPrintable(error));
        QCOMPARE(empty.writes, 0);
        QVERIFY(!empty.present);
        QVERIFY(key.isEmpty());
    }

    void changedWrappedKeyIsRefused()
    {
        MemoryStore store;
        QByteArray wrapped, key;
        QString error;
        QVERIFY(MasterKeyProtector::wrap(store, randomKey(), wrapped, error));
        for (qsizetype i = 0; i < wrapped.size(); ++i)
        {
            QByteArray changed = wrapped;
            changed[i] = static_cast<char>(changed.at(i) ^ 0x01);
            QVERIFY2(!MasterKeyProtector::unwrap(store, changed, key, error), qPrintable(QStringLiteral("byte %1").arg(i)));
            QVERIFY(key.isEmpty());
        }
        QVERIFY(!MasterKeyProtector::unwrap(store, wrapped.left(wrapped.size() - 1), key, error));
        QVERIFY(!MasterKeyProtector::unwrap(store, wrapped + '\0', key, error));
        QVERIFY(!MasterKeyProtector::unwrap(store, QByteArray(), key, error));
    }

    void damagedMasterKeyIsRefused()
    {
        MemoryStore store;
        store.masterKey = QByteArray(16, 'x');
        store.present = true;
        QByteArray wrapped;
        QString error;
        QVERIFY(!MasterKeyProtector::wrap(store, randomKey(), wrapped, error));
        QVERIFY2(error.contains(QLatin1String("damaged")), qPrintable(error));
        QCOMPARE(store.writes, 0);
        QCOMPARE(store.masterKey, QByteArray(16, 'x'));
    }

    void keyringErrorsAreReported()
    {
        MemoryStore locked;
        locked.failure = QStringLiteral("the keyring is locked");
        QByteArray wrapped, key;
        QString error;
        QVERIFY(!MasterKeyProtector::wrap(locked, randomKey(), wrapped, error));
        QCOMPARE(error, locked.failure);
        QCOMPARE(locked.writes, 0);
        QVERIFY(wrapped.isEmpty());

        MemoryStore readOnly;
        readOnly.refuseWrite = true;
        QVERIFY(!MasterKeyProtector::wrap(readOnly, randomKey(), wrapped, error));
        QCOMPARE(error, QStringLiteral("refused by the test"));
        QVERIFY(wrapped.isEmpty());

        // A file is not saved when the keyring does not work.
        KeyProtector::useMasterKeyStore(&locked);
        const QString path = file(QStringLiteral("keyring/locked.dat"));
        QVERIFY(!SecureConfig::saveEncrypted(path, kSecret, error));
        QVERIFY(!QFileInfo::exists(path));
        restoreKeyring();
    }

    void wrongSizeOfKeyIsRefused()
    {
        MemoryStore store;
        QByteArray wrapped;
        QString error;
        QVERIFY(!MasterKeyProtector::wrap(store, QByteArray(31, 'k'), wrapped, error));
        QCOMPARE(store.writes, 0);
    }

    void simultaneousCreationUsesTheKeptKey()
    {
        MemoryStore store;
        store.otherCopy = randomKey();
        const QByteArray key = randomKey();
        QByteArray wrapped, back;
        QString error;
        QVERIFY2(MasterKeyProtector::wrap(store, key, wrapped, error), qPrintable(error));
        QCOMPARE(store.masterKey, store.otherCopy);
        QVERIFY2(MasterKeyProtector::unwrap(store, wrapped, back, error), qPrintable(error));
        QCOMPARE(back, key);
    }

    void settingsFolderOfTheSystem()
    {
        const QString folder = AppPaths::configDirectory();
        QVERIFY(!folder.isEmpty());
        QVERIFY(folder.endsWith(QLatin1String("ServerGuard/Central")));
#ifdef Q_OS_WIN
        QCOMPARE(QDir::cleanPath(folder),
                 QDir::cleanPath(qEnvironmentVariable("APPDATA") + QStringLiteral("/ServerGuard/Central")));
#endif
        QCOMPARE(QFileInfo(SecureConfig::centralConfigPath()).path(), QDir::cleanPath(folder));
    }
};

QTEST_GUILESS_MAIN(SecureConfigTest)

#include "secureconfig_test.moc"
