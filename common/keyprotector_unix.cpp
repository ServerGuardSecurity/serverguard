// KeyProtector on Linux. The keyring of the user (Secret Service) comes in the
// next stage, see docs/CROSS_PLATFORM_PLAN.md. Until then nothing is written:
// the files are never stored with an unprotected key.

#include "keyprotector.h"

#include <QObject>

namespace
{

QString notYet()
{
    return QObject::tr("Encrypted settings are not supported on this system yet: the program cannot keep "
                       "the key of the files in the keyring of the user.");
}

} // namespace

namespace KeyProtector::Platform
{

Kind defaultKind()
{
    return Kind::SecretService;
}

bool wrap(Kind kind, const QByteArray&, QByteArray&, QString& error)
{
    error = kind == Kind::Dpapi ? QObject::tr("This way of protecting keys is available only on Windows.") : notYet();
    return false;
}

bool unwrap(Kind kind, const QByteArray&, QByteArray&, QString& error)
{
    error = kind == Kind::Dpapi ? QObject::tr("The file was protected on Windows and cannot be opened on this system.")
                                : notYet();
    return false;
}

} // namespace KeyProtector::Platform
