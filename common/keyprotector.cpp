#include "keyprotector.h"

#include <QObject>

namespace
{

#ifdef SERVERGUARD_TEST_PROTECTOR
bool testProtector = false;
const QByteArray kTestPrefix("SG-TEST-KEY:");
#endif

QString unknownKind()
{
    return QObject::tr("The file is protected in a way this version of the program does not know. Update the program.");
}

} // namespace

namespace KeyProtector
{

Kind platformDefault()
{
#ifdef SERVERGUARD_TEST_PROTECTOR
    if (testProtector)
        return Kind::Test;
#endif
    return Platform::defaultKind();
}

bool isKnown(quint8 value)
{
    switch (static_cast<Kind>(value))
    {
    case Kind::Dpapi:
    case Kind::SecretService:
        return true;
    case Kind::Test:
#ifdef SERVERGUARD_TEST_PROTECTOR
        return true;
#else
        return false;
#endif
    }
    return false;
}

bool wrap(Kind kind, const QByteArray& key, QByteArray& wrapped, QString& error)
{
    wrapped.clear();
    if (kind == Kind::Test)
    {
#ifdef SERVERGUARD_TEST_PROTECTOR
        wrapped = kTestPrefix + key;
        return true;
#else
        error = unknownKind();
        return false;
#endif
    }
    if (!isKnown(static_cast<quint8>(kind)))
    {
        error = unknownKind();
        return false;
    }
    return Platform::wrap(kind, key, wrapped, error);
}

bool unwrap(Kind kind, const QByteArray& wrapped, QByteArray& key, QString& error)
{
    key.clear();
    if (kind == Kind::Test)
    {
#ifdef SERVERGUARD_TEST_PROTECTOR
        if (!wrapped.startsWith(kTestPrefix))
        {
            error = QStringLiteral("Not a test key.");
            return false;
        }
        key = wrapped.mid(kTestPrefix.size());
        return true;
#else
        error = unknownKind();
        return false;
#endif
    }
    if (!isKnown(static_cast<quint8>(kind)))
    {
        error = unknownKind();
        return false;
    }
    return Platform::unwrap(kind, wrapped, key, error);
}

void useTestProtector(bool enabled)
{
#ifdef SERVERGUARD_TEST_PROTECTOR
    testProtector = enabled;
#else
    Q_UNUSED(enabled);
#endif
}

} // namespace KeyProtector
