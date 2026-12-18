#include "secureconfig.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QSaveFile>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#ifdef Q_OS_WIN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <wincrypt.h>
#endif

// Формат файла:
//   "SGCFG1"                 6 байт, метка формата
//   длина wrapped key        4 байта, big-endian
//   wrapped key              DPAPI-блоб с ключом AES
//   nonce                    12 байт
//   тег GCM                  16 байт
//   шифротекст               остаток файла
// Заголовок до nonce включительно передаётся в GCM как AAD,
// поэтому его подмена приводит к ошибке расшифровки.

namespace
{

const char MAGIC[] = "SGCFG1";
constexpr int MAGIC_SIZE = 6;
constexpr int KEY_SIZE = 32;      // AES-256
constexpr int NONCE_SIZE = 12;    // рекомендуемый размер nonce для GCM
constexpr int TAG_SIZE = 16;      // полный тег GCM
constexpr quint32 MAX_WRAPPED_KEY_SIZE = 4096;

QByteArray magicBytes()
{
    return QByteArray(MAGIC, MAGIC_SIZE);
}

QByteArray encodeUInt32(quint32 value)
{
    QByteArray bytes(4, '\0');
    bytes[0] = static_cast<char>((value >> 24) & 0xFF);
    bytes[1] = static_cast<char>((value >> 16) & 0xFF);
    bytes[2] = static_cast<char>((value >> 8) & 0xFF);
    bytes[3] = static_cast<char>(value & 0xFF);
    return bytes;
}

quint32 decodeUInt32(const QByteArray &bytes, int offset)
{
    const auto byteAt = [&bytes, offset](int index)
    {
        return static_cast<quint32>(
            static_cast<quint8>(bytes[offset + index]));
    };

    return (byteAt(0) << 24) | (byteAt(1) << 16)
           | (byteAt(2) << 8) | byteAt(3);
}

bool randomBytes(QByteArray &buffer)
{
    return RAND_bytes(
               reinterpret_cast<unsigned char *>(buffer.data()),
               buffer.size()) == 1;
}

void wipe(QByteArray &secret)
{
    OPENSSL_cleanse(secret.data(), secret.size());
}

#ifdef Q_OS_WIN

bool protectWithDpapi(
    const QByteArray &input,
    QByteArray &output,
    QString &errorMessage)
{
    DATA_BLOB in{};
    in.cbData = static_cast<DWORD>(input.size());
    in.pbData = reinterpret_cast<BYTE *>(
        const_cast<char *>(input.constData()));

    DATA_BLOB out{};

    if (!CryptProtectData(
            &in,
            L"ServerGuard Central configuration",
            nullptr,
            nullptr,
            nullptr,
            CRYPTPROTECT_UI_FORBIDDEN,
            &out))
    {
        errorMessage = QStringLiteral(
                           "DPAPI could not protect the key (error %1).")
                           .arg(static_cast<qulonglong>(GetLastError()));
        return false;
    }

    output = QByteArray(
        reinterpret_cast<const char *>(out.pbData),
        static_cast<int>(out.cbData));

    LocalFree(out.pbData);
    return true;
}

bool unprotectWithDpapi(
    const QByteArray &input,
    QByteArray &output,
    QString &errorMessage)
{
    DATA_BLOB in{};
    in.cbData = static_cast<DWORD>(input.size());
    in.pbData = reinterpret_cast<BYTE *>(
        const_cast<char *>(input.constData()));

    DATA_BLOB out{};

    if (!CryptUnprotectData(
            &in,
            nullptr,
            nullptr,
            nullptr,
            nullptr,
            CRYPTPROTECT_UI_FORBIDDEN,
            &out))
    {
        errorMessage = QStringLiteral(
                           "DPAPI could not unprotect the key (error %1). "
                           "The file may belong to another Windows user.")
                           .arg(static_cast<qulonglong>(GetLastError()));
        return false;
    }

    output = QByteArray(
        reinterpret_cast<const char *>(out.pbData),
        static_cast<int>(out.cbData));

    SecureZeroMemory(out.pbData, out.cbData);
    LocalFree(out.pbData);
    return true;
}

#else

bool protectWithDpapi(
    const QByteArray &,
    QByteArray &,
    QString &errorMessage)
{
    errorMessage = QStringLiteral("DPAPI is available only on Windows.");
    return false;
}

bool unprotectWithDpapi(
    const QByteArray &,
    QByteArray &,
    QString &errorMessage)
{
    errorMessage = QStringLiteral("DPAPI is available only on Windows.");
    return false;
}

#endif

bool aesGcmEncrypt(
    const QByteArray &key,
    const QByteArray &nonce,
    const QByteArray &aad,
    const QByteArray &plaintext,
    QByteArray &ciphertext,
    QByteArray &tag)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();

    if (!ctx)
        return false;

    ciphertext.resize(plaintext.size());
    tag.resize(TAG_SIZE);

    bool ok = false;
    int length = 0;
    unsigned char finalBlock[16];

    do
    {
        if (EVP_EncryptInit_ex(
                ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1)
            break;

        if (EVP_CIPHER_CTX_ctrl(
                ctx, EVP_CTRL_GCM_SET_IVLEN, NONCE_SIZE, nullptr) != 1)
            break;

        if (EVP_EncryptInit_ex(
                ctx,
                nullptr,
                nullptr,
                reinterpret_cast<const unsigned char *>(key.constData()),
                reinterpret_cast<const unsigned char *>(nonce.constData())) != 1)
            break;

        if (!aad.isEmpty()
            && EVP_EncryptUpdate(
                   ctx,
                   nullptr,
                   &length,
                   reinterpret_cast<const unsigned char *>(aad.constData()),
                   aad.size()) != 1)
            break;

        if (!plaintext.isEmpty()
            && EVP_EncryptUpdate(
                   ctx,
                   reinterpret_cast<unsigned char *>(ciphertext.data()),
                   &length,
                   reinterpret_cast<const unsigned char *>(plaintext.constData()),
                   plaintext.size()) != 1)
            break;

        if (EVP_EncryptFinal_ex(ctx, finalBlock, &length) != 1)
            break;

        if (EVP_CIPHER_CTX_ctrl(
                ctx, EVP_CTRL_GCM_GET_TAG, TAG_SIZE, tag.data()) != 1)
            break;

        ok = true;
    } while (false);

    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

// tag передаётся по значению, потому что OpenSSL требует изменяемый буфер.
bool aesGcmDecrypt(
    const QByteArray &key,
    const QByteArray &nonce,
    const QByteArray &aad,
    const QByteArray &ciphertext,
    QByteArray tag,
    QByteArray &plaintext)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();

    if (!ctx)
        return false;

    plaintext.resize(ciphertext.size());

    bool ok = false;
    int length = 0;
    unsigned char finalBlock[16];

    do
    {
        if (EVP_DecryptInit_ex(
                ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1)
            break;

        if (EVP_CIPHER_CTX_ctrl(
                ctx, EVP_CTRL_GCM_SET_IVLEN, NONCE_SIZE, nullptr) != 1)
            break;

        if (EVP_DecryptInit_ex(
                ctx,
                nullptr,
                nullptr,
                reinterpret_cast<const unsigned char *>(key.constData()),
                reinterpret_cast<const unsigned char *>(nonce.constData())) != 1)
            break;

        if (!aad.isEmpty()
            && EVP_DecryptUpdate(
                   ctx,
                   nullptr,
                   &length,
                   reinterpret_cast<const unsigned char *>(aad.constData()),
                   aad.size()) != 1)
            break;

        if (!ciphertext.isEmpty()
            && EVP_DecryptUpdate(
                   ctx,
                   reinterpret_cast<unsigned char *>(plaintext.data()),
                   &length,
                   reinterpret_cast<const unsigned char *>(ciphertext.constData()),
                   ciphertext.size()) != 1)
            break;

        if (EVP_CIPHER_CTX_ctrl(
                ctx, EVP_CTRL_GCM_SET_TAG, TAG_SIZE, tag.data()) != 1)
            break;

        // Ошибка здесь означает, что тег не совпал: данные изменены.
        if (EVP_DecryptFinal_ex(ctx, finalBlock, &length) != 1)
            break;

        ok = true;
    } while (false);

    EVP_CIPHER_CTX_free(ctx);

    if (!ok)
        plaintext.clear();

    return ok;
}

} // namespace


bool SecureConfig::saveEncrypted(
    const QString &path,
    const QByteArray &plaintext,
    QString &errorMessage)
{
    QByteArray key(KEY_SIZE, '\0');

    if (!randomBytes(key))
    {
        errorMessage = QStringLiteral("Could not generate an encryption key.");
        return false;
    }

    QByteArray wrappedKey;

    if (!protectWithDpapi(key, wrappedKey, errorMessage))
    {
        wipe(key);
        return false;
    }

    QByteArray nonce(NONCE_SIZE, '\0');

    if (!randomBytes(nonce))
    {
        wipe(key);
        errorMessage = QStringLiteral("Could not generate a nonce.");
        return false;
    }

    // Заголовок вместе с nonce идёт в AAD: он защищён тегом GCM.
    const QByteArray header =
        magicBytes()
        + encodeUInt32(static_cast<quint32>(wrappedKey.size()))
        + wrappedKey
        + nonce;

    QByteArray ciphertext;
    QByteArray tag;

    const bool encrypted = aesGcmEncrypt(
        key,
        nonce,
        header,
        plaintext,
        ciphertext,
        tag);

    wipe(key);

    if (!encrypted)
    {
        errorMessage = QStringLiteral("Encryption of the configuration failed.");
        return false;
    }

    const QByteArray fileData = header + tag + ciphertext;

    if (!QDir().mkpath(QFileInfo(path).absolutePath()))
    {
        errorMessage = QStringLiteral(
            "Could not create the configuration directory.");
        return false;
    }

    QSaveFile file(path);

    if (!file.open(QIODevice::WriteOnly))
    {
        errorMessage = QStringLiteral(
                           "Could not create the configuration file:\n") + file.errorString();
        return false;
    }

    if (file.write(fileData) != fileData.size())
    {
        errorMessage = QStringLiteral(
                           "Could not write the configuration file:\n") + file.errorString();
        file.cancelWriting();
        return false;
    }

    if (!file.commit())
    {
        errorMessage = QStringLiteral(
                           "Could not save the configuration file:\n") + file.errorString();
        return false;
    }

    return true;
}


bool SecureConfig::loadDecrypted(
    const QString &path,
    QByteArray &plaintext,
    QString &errorMessage)
{
    QFile file(path);

    if (!file.open(QIODevice::ReadOnly))
    {
        errorMessage = QStringLiteral(
            "The configuration file could not be opened.");
        return false;
    }

    const QByteArray fileData = file.readAll();
    file.close();

    if (!fileData.startsWith(magicBytes()))
    {
        // Старый формат: открытый JSON. Принимаем и сразу шифруем.
        QJsonParseError parseError;
        const QJsonDocument document =
            QJsonDocument::fromJson(fileData, &parseError);

        if (parseError.error != QJsonParseError::NoError
            || !document.isObject())
        {
            errorMessage = QStringLiteral(
                "The configuration file is neither encrypted nor valid JSON.");
            return false;
        }

        plaintext = fileData;

        // Ошибка миграции не мешает работе: файл всё равно читаем.
        QString migrationError;
        saveEncrypted(path, plaintext, migrationError);

        return true;
    }

    const qsizetype headerFixedSize = MAGIC_SIZE + 4;

    if (fileData.size() < headerFixedSize)
    {
        errorMessage = QStringLiteral("The encrypted configuration is truncated.");
        return false;
    }

    const quint32 wrappedKeySize = decodeUInt32(fileData, MAGIC_SIZE);

    if (wrappedKeySize == 0 || wrappedKeySize > MAX_WRAPPED_KEY_SIZE)
    {
        errorMessage = QStringLiteral("The encrypted configuration is corrupted.");
        return false;
    }

    const qsizetype keyEnd =
        headerFixedSize + static_cast<qsizetype>(wrappedKeySize);
    const qsizetype aadEnd = keyEnd + NONCE_SIZE;
    const qsizetype dataStart = aadEnd + TAG_SIZE;

    if (fileData.size() < dataStart)
    {
        errorMessage = QStringLiteral("The encrypted configuration is truncated.");
        return false;
    }

    const QByteArray wrappedKey =
        fileData.mid(headerFixedSize, static_cast<qsizetype>(wrappedKeySize));
    const QByteArray nonce =
        fileData.mid(keyEnd, NONCE_SIZE);
    const QByteArray tag =
        fileData.mid(aadEnd, TAG_SIZE);
    const QByteArray ciphertext =
        fileData.mid(dataStart);
    const QByteArray aad =
        fileData.left(aadEnd);

    QByteArray key;

    if (!unprotectWithDpapi(wrappedKey, key, errorMessage))
        return false;

    if (key.size() != KEY_SIZE)
    {
        wipe(key);
        errorMessage = QStringLiteral("The unwrapped key has an invalid size.");
        return false;
    }

    const bool decrypted = aesGcmDecrypt(
        key,
        nonce,
        aad,
        ciphertext,
        tag,
        plaintext);

    wipe(key);

    if (!decrypted)
    {
        errorMessage = QStringLiteral(
            "The configuration could not be decrypted. "
            "It was modified or belongs to another Windows user.");
        return false;
    }

    return true;
}