// KeyProtector on Linux: the AES key of a file is wrapped with a master key
// kept in the keyring of the user (Secret Service: GNOME Keyring, KWallet),
// see masterkeyprotector.h and docs/CROSS_PLATFORM_PLAN.md. The keyring is
// reached through QtKeychain; without it nothing is written, the files are
// never stored with an unprotected key.

#include "keyprotector.h"

#include "masterkeyprotector.h"

#include <QEventLoop>
#include <QObject>
#include <QTimer>

#include <qt6keychain/keychain.h>

namespace
{

const QString kService = QStringLiteral("ServerGuard");
const QString kEntry = QStringLiteral("config-master-key-v1");

// The keyring may ask the user to unlock it: enough time for that.
constexpr int kTimeoutMs = 120 * 1000;

QString keyringError(QKeychain::Error code, const QString& details)
{
    switch (code)
    {
    case QKeychain::NoBackendAvailable:
    case QKeychain::NotImplemented:
        return QObject::tr("The keyring of the user is not available: no Secret Service (GNOME Keyring or "
                           "KWallet) is running in this session. This happens in SSH sessions and without a "
                           "desktop.");
    case QKeychain::AccessDeniedByUser:
        return QObject::tr("Access to the keyring of the user was refused.");
    case QKeychain::AccessDenied:
        return QObject::tr("The keyring of the user did not give access to the key. Unlock the keyring and "
                           "try again.");
    default:
        return QObject::tr("The keyring of the user returned an error: %1").arg(details);
    }
}

QString timedOut()
{
    return QObject::tr("The keyring of the user did not answer in time. Unlock the keyring and try again.");
}

// Runs a job of QtKeychain and waits for it. The job deletes itself when it
// finishes, also after a timeout, when nobody waits for it any more.
template <typename Job, typename OnFinished>
bool runJob(Job* job, OnFinished onFinished, QString& error)
{
    QEventLoop loop;
    bool finished = false;

    job->setAutoDelete(true);
    QObject::connect(job, &QKeychain::Job::finished, &loop,
                     [&](QKeychain::Job*)
                     {
                         finished = true;
                         onFinished(job);
                         loop.quit();
                     });
    QTimer::singleShot(kTimeoutMs, &loop, &QEventLoop::quit);

    job->start();
    loop.exec();

    if (!finished)
    {
        error = timedOut();
        return false;
    }
    return true;
}

class KeyringStore final : public MasterKeyProtector::Store
{
public:
    ReadResult read(QByteArray& masterKey, QString& error) override
    {
        auto* job = new QKeychain::ReadPasswordJob(kService);
        job->setKey(kEntry);

        ReadResult result = ReadResult::Failed;
        const bool done = runJob(
            job,
            [&](QKeychain::ReadPasswordJob* finishedJob)
            {
                if (finishedJob->error() == QKeychain::NoError)
                {
                    masterKey = finishedJob->binaryData();
                    result = ReadResult::Found;
                }
                else if (finishedJob->error() == QKeychain::EntryNotFound)
                {
                    result = ReadResult::Missing;
                }
                else
                {
                    error = keyringError(finishedJob->error(), finishedJob->errorString());
                }
            },
            error);
        return done ? result : ReadResult::Failed;
    }

    bool write(const QByteArray& masterKey, QString& error) override
    {
        auto* job = new QKeychain::WritePasswordJob(kService);
        job->setKey(kEntry);
        job->setBinaryData(masterKey);

        bool ok = false;
        const bool done = runJob(
            job,
            [&](QKeychain::WritePasswordJob* finishedJob)
            {
                ok = finishedJob->error() == QKeychain::NoError;
                if (!ok)
                    error = keyringError(finishedJob->error(), finishedJob->errorString());
            },
            error);
        return done && ok;
    }
};

KeyringStore& keyring()
{
    static KeyringStore store;
    return store;
}

} // namespace

namespace KeyProtector::Platform
{

Kind defaultKind()
{
    return Kind::SecretService;
}

bool wrap(Kind kind, const QByteArray& key, QByteArray& wrapped, QString& error)
{
    if (kind != Kind::SecretService)
    {
        error = QObject::tr("This way of protecting keys is available only on Windows.");
        return false;
    }
    return MasterKeyProtector::wrap(keyring(), key, wrapped, error);
}

bool unwrap(Kind kind, const QByteArray& wrapped, QByteArray& key, QString& error)
{
    if (kind != Kind::SecretService)
    {
        error = QObject::tr("The file was protected on Windows and cannot be opened on this system.");
        return false;
    }
    return MasterKeyProtector::unwrap(keyring(), wrapped, key, error);
}

} // namespace KeyProtector::Platform
