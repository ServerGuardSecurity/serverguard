#ifndef KEYPROTECTOR_H
#define KEYPROTECTOR_H

#include <QByteArray>
#include <QString>
#include <QtGlobal>

// Protects the AES key of an encrypted file (see secureconfig.h) with what the
// system offers, so that only the same user on the same computer gets it back:
//
//   Dpapi          Windows DPAPI, current Windows user
//   SecretService  Linux: master key in the user's keyring (GNOME Keyring,
//                  KWallet); not implemented yet, see docs/CROSS_PLATFORM_PLAN.md
//
// The kind is written into the file and is covered by its GCM tag.
namespace KeyProtector
{

enum class Kind : quint8
{
    Dpapi = 1,
    SecretService = 2,
    // Only in test programs built with SERVERGUARD_TEST_PROTECTOR: the key is
    // kept in clear. Every other build refuses it.
    Test = 0xFE
};

// What new files are protected with on this system.
Kind platformDefault();

// Whether the byte read from a file names a kind this build knows.
bool isKnown(quint8 value);

bool wrap(Kind kind, const QByteArray& key, QByteArray& wrapped, QString& error);
bool unwrap(Kind kind, const QByteArray& wrapped, QByteArray& key, QString& error);

// For the test programs: new files are protected with Kind::Test. No effect
// without SERVERGUARD_TEST_PROTECTOR.
void useTestProtector(bool enabled);

} // namespace KeyProtector

// The part each system implements: keyprotector_windows.cpp, keyprotector_unix.cpp.
namespace KeyProtector::Platform
{
Kind defaultKind();
bool wrap(Kind kind, const QByteArray& key, QByteArray& wrapped, QString& error);
bool unwrap(Kind kind, const QByteArray& wrapped, QByteArray& key, QString& error);
} // namespace KeyProtector::Platform

#endif // KEYPROTECTOR_H
