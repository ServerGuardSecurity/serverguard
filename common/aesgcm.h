#ifndef AESGCM_H
#define AESGCM_H

#include <QByteArray>

// AES-256-GCM over OpenSSL, shared by the encrypted files (secureconfig.cpp)
// and the master key of the keyring (masterkeyprotector.cpp).
namespace AesGcm
{

constexpr int KEY_SIZE = 32;      // AES-256
constexpr int NONCE_SIZE = 12;    // рекомендуемый размер nonce для GCM
constexpr int TAG_SIZE = 16;      // полный тег GCM

bool randomBytes(QByteArray &buffer);
void wipe(QByteArray &secret);

// key: KEY_SIZE байт, nonce: NONCE_SIZE байт; tag получает TAG_SIZE байт.
bool encrypt(
    const QByteArray &key,
    const QByteArray &nonce,
    const QByteArray &aad,
    const QByteArray &plaintext,
    QByteArray &ciphertext,
    QByteArray &tag);

// false, если ключ или данные не подходят: тег не совпал.
bool decrypt(
    const QByteArray &key,
    const QByteArray &nonce,
    const QByteArray &aad,
    const QByteArray &ciphertext,
    QByteArray tag,
    QByteArray &plaintext);

} // namespace AesGcm

#endif // AESGCM_H
