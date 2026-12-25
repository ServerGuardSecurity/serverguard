// KeyProtector on Windows: DPAPI for the current Windows user.

#include "keyprotector.h"

#include <QObject>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <wincrypt.h>

namespace
{

bool protect(const QByteArray& input, QByteArray& output, QString& error)
{
    DATA_BLOB in{};
    in.cbData = static_cast<DWORD>(input.size());
    in.pbData = reinterpret_cast<BYTE *>(const_cast<char *>(input.constData()));

    DATA_BLOB out{};

    if (!CryptProtectData(&in, L"ServerGuard Central configuration", nullptr, nullptr, nullptr,
                          CRYPTPROTECT_UI_FORBIDDEN, &out))
    {
        error = QObject::tr("DPAPI could not protect the key (error %1).")
                    .arg(static_cast<qulonglong>(GetLastError()));
        return false;
    }

    output = QByteArray(reinterpret_cast<const char *>(out.pbData), static_cast<int>(out.cbData));
    LocalFree(out.pbData);
    return true;
}

bool unprotect(const QByteArray& input, QByteArray& output, QString& error)
{
    DATA_BLOB in{};
    in.cbData = static_cast<DWORD>(input.size());
    in.pbData = reinterpret_cast<BYTE *>(const_cast<char *>(input.constData()));

    DATA_BLOB out{};

    if (!CryptUnprotectData(&in, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out))
    {
        error = QObject::tr("DPAPI could not unprotect the key (error %1). The file may belong to another Windows user.")
                    .arg(static_cast<qulonglong>(GetLastError()));
        return false;
    }

    output = QByteArray(reinterpret_cast<const char *>(out.pbData), static_cast<int>(out.cbData));
    SecureZeroMemory(out.pbData, out.cbData);
    LocalFree(out.pbData);
    return true;
}

} // namespace

namespace KeyProtector::Platform
{

Kind defaultKind()
{
    return Kind::Dpapi;
}

bool wrap(Kind kind, const QByteArray& key, QByteArray& wrapped, QString& error)
{
    if (kind != Kind::Dpapi)
    {
        error = QObject::tr("This way of protecting keys is not available on Windows.");
        return false;
    }
    return protect(key, wrapped, error);
}

bool unwrap(Kind kind, const QByteArray& wrapped, QByteArray& key, QString& error)
{
    if (kind != Kind::Dpapi)
    {
        error = QObject::tr("The file was protected on Linux and cannot be opened on Windows.");
        return false;
    }
    return unprotect(wrapped, key, error);
}

} // namespace KeyProtector::Platform
