#include "secureconfig.h"

#include "apppaths.h"
#include "certificatepinning.h"
#include "keyprotector.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QObject>
#include <QSaveFile>
#include <QUrl>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

// Формат файла (версия 2):
//   "SGCFG2"                 6 байт, метка формата
//   способ защиты ключа      1 байт, KeyProtector::Kind
//   длина wrapped key        4 байта, big-endian
//   wrapped key              ключ AES, защищённый KeyProtector
//   nonce                    12 байт
//   тег GCM                  16 байт
//   шифротекст               остаток файла
// Заголовок до nonce включительно передаётся в GCM как AAD,
// поэтому подмена любой его части, включая способ защиты, приводит к ошибке
// расшифровки.
//
// Версия 1 ("SGCFG1", 1.8.0 и раньше) — то же без байта способа защиты, ключ всегда
// под DPAPI. Такие файлы читаются; при следующем сохранении пишется версия 2.

namespace
{

const QByteArray FORMAT_PREFIX("SGCFG");      // общее начало всех версий
const QByteArray MAGIC_V1("SGCFG1");
const QByteArray MAGIC_V2("SGCFG2");
constexpr int MAGIC_SIZE = 6;
constexpr int KEY_SIZE = 32;      // AES-256
constexpr int NONCE_SIZE = 12;    // рекомендуемый размер nonce для GCM
constexpr int TAG_SIZE = 16;      // полный тег GCM
constexpr quint32 MAX_WRAPPED_KEY_SIZE = 4096;
constexpr qint64 MAX_FILE_SIZE = 1024 * 1024;

QByteArray encodeUInt32(quint32 value)
{
    QByteArray bytes(4, '\0');
    bytes[0] = static_cast<char>((value >> 24) & 0xFF);
    bytes[1] = static_cast<char>((value >> 16) & 0xFF);
    bytes[2] = static_cast<char>((value >> 8) & 0xFF);
    bytes[3] = static_cast<char>(value & 0xFF);
    return bytes;
}

quint32 decodeUInt32(const QByteArray &bytes, qsizetype offset)
{
    const auto byteAt = [&bytes, offset](qsizetype index)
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

// Каталог и файлы с секретами доступны только владельцу. На Windows это уже
// так: %APPDATA% закрыт ACL профиля.
void restrictToOwner(QFileDevice &file)
{
#ifndef Q_OS_WIN
    file.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner);
#else
    Q_UNUSED(file);
#endif
}

bool makeDirectory(const QString &path)
{
    if (!QDir().mkpath(path))
        return false;
#ifndef Q_OS_WIN
    QFile::setPermissions(path, QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner);
#endif
    return true;
}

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

bool readSmallFile(const QString &path, QByteArray &data, QString &errorMessage)
{
    QFile file(path);

    if (!file.open(QIODevice::ReadOnly))
    {
        errorMessage = QObject::tr("The configuration file could not be opened.");
        return false;
    }

    if (file.size() > MAX_FILE_SIZE)
    {
        errorMessage = QObject::tr("The configuration file is too large.");
        return false;
    }

    data = file.readAll();
    return true;
}

} // namespace


QString SecureConfig::centralConfigPath()
{
    const QString directory = AppPaths::configDirectory();
    return directory.isEmpty() ? QString() : QDir(directory).filePath(QStringLiteral("central_config.dat"));
}


bool SecureConfig::isProtectedData(const QByteArray &data)
{
    return data.startsWith(FORMAT_PREFIX);
}


bool SecureConfig::parseCentral(
    const QByteArray &json,
    CentralConfig &config,
    QString &errorMessage)
{
    config = {};

    // Значения полей в сообщения не попадают: файл мог быть подменён.
    const QJsonDocument document =
        QJsonDocument::fromJson(json.startsWith("\xEF\xBB\xBF") ? json.mid(3) : json);

    if (!document.isObject())
    {
        errorMessage = QObject::tr("The configuration is not valid JSON.");
        return false;
    }

    const QJsonObject object = document.object();
    const int version = object.value(QStringLiteral("config_version")).toInt(-1);

    if (version != 1 && version != 2)
    {
        errorMessage = QObject::tr("The configuration version is not supported. Update the program.");
        return false;
    }

    QString address = object.value(QStringLiteral("api_base_url")).toString().trimmed();

    while (address.endsWith(QLatin1Char('/')))
        address.chop(1);

    const QUrl url(address, QUrl::StrictMode);

    if (!url.isValid() || url.scheme() != QLatin1String("https") || url.host().isEmpty()
        || !url.userInfo().isEmpty() || url.hasQuery() || url.hasFragment() || url.port(443) < 1)
    {
        errorMessage = QObject::tr("The address of Central must look like https://host:8000.");
        return false;
    }

    const QString certificate =
        ServerGuardNet::normalizeFingerprint(object.value(QStringLiteral("certificate_sha256")).toString());
    const QJsonValue nextValue = object.value(QStringLiteral("certificate_sha256_next"));
    const QString next = ServerGuardNet::normalizeFingerprint(nextValue.toString());

    if (!ServerGuardNet::isValidFingerprint(certificate)
        || (!nextValue.isUndefined() && !nextValue.isNull() && !ServerGuardNet::isValidFingerprint(next)))
    {
        errorMessage = QObject::tr("The certificate fingerprint in the configuration is invalid.");
        return false;
    }

    config.apiBaseUrl = address;
    config.certificate = certificate;
    config.nextCertificate = next;
    return true;
}


SecureConfig::LoadState SecureConfig::loadCentral(CentralConfig &config, QString &errorMessage)
{
    config = {};
    const QString path = centralConfigPath();

    if (path.isEmpty())
    {
        errorMessage = QObject::tr("The folder for the settings of the program could not be determined.");
        return LoadState::Invalid;
    }

    if (!QFileInfo::exists(path))
    {
        errorMessage = QObject::tr("central_config.dat was not found.");
        return LoadState::Missing;
    }

    QByteArray data;

    if (!readSmallFile(path, data, errorMessage))
        return LoadState::Invalid;

    const bool isProtected = isProtectedData(data);

    if (isProtected && !loadDecrypted(path, data, errorMessage))
        return LoadState::Invalid;

    if (!parseCentral(data, config, errorMessage))
        return LoadState::Invalid;

    return isProtected ? LoadState::Loaded : LoadState::Unprotected;
}


bool SecureConfig::saveCentral(const CentralConfig &config, QString &errorMessage)
{
    const QString path = centralConfigPath();

    if (path.isEmpty())
    {
        errorMessage = QObject::tr("The folder for the settings of the program could not be determined.");
        return false;
    }

    // Версия 1, пока нет второго отпечатка: файл поймёт и прежняя программа.
    QJsonObject object{
        {QStringLiteral("config_version"), config.nextCertificate.isEmpty() ? 1 : 2},
        {QStringLiteral("api_base_url"), config.apiBaseUrl},
        {QStringLiteral("certificate_sha256"), config.certificate}
    };

    if (!config.nextCertificate.isEmpty())
        object.insert(QStringLiteral("certificate_sha256_next"), config.nextCertificate);

    const QByteArray json = QJsonDocument(object).toJson(QJsonDocument::Compact);
    CentralConfig checked;

    return parseCentral(json, checked, errorMessage) && saveEncrypted(path, json, errorMessage);
}



bool SecureConfig::saveEncrypted(
    const QString &path,
    const QByteArray &plaintext,
    QString &errorMessage)
{
    QByteArray key(KEY_SIZE, '\0');

    if (!randomBytes(key))
    {
        errorMessage = QObject::tr("Could not generate an encryption key.");
        return false;
    }

    const KeyProtector::Kind kind = KeyProtector::platformDefault();
    QByteArray wrappedKey;

    if (!KeyProtector::wrap(kind, key, wrappedKey, errorMessage))
    {
        wipe(key);
        return false;
    }

    if (wrappedKey.isEmpty() || wrappedKey.size() > static_cast<qsizetype>(MAX_WRAPPED_KEY_SIZE))
    {
        wipe(key);
        errorMessage = QObject::tr("The protected key has an invalid size.");
        return false;
    }

    QByteArray nonce(NONCE_SIZE, '\0');

    if (!randomBytes(nonce))
    {
        wipe(key);
        errorMessage = QObject::tr("Could not generate a nonce.");
        return false;
    }

    // Заголовок вместе с nonce идёт в AAD: он защищён тегом GCM.
    const QByteArray header =
        MAGIC_V2
        + QByteArray(1, static_cast<char>(kind))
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
        errorMessage = QObject::tr("Encryption of the configuration failed.");
        return false;
    }

    const QByteArray fileData = header + tag + ciphertext;

    if (!makeDirectory(QFileInfo(path).absolutePath()))
    {
        errorMessage = QObject::tr("Could not create the configuration directory.");
        return false;
    }

    QSaveFile file(path);

    if (!file.open(QIODevice::WriteOnly))
    {
        errorMessage = QObject::tr("Could not create the configuration file:\n") + file.errorString();
        return false;
    }

    // До записи: временный файл не должен быть виден другим даже на миг.
    restrictToOwner(file);

    if (file.write(fileData) != fileData.size())
    {
        errorMessage = QObject::tr("Could not write the configuration file:\n") + file.errorString();
        file.cancelWriting();
        return false;
    }

    if (!file.commit())
    {
        errorMessage = QObject::tr("Could not save the configuration file:\n") + file.errorString();
        return false;
    }

    QFile saved(path);
    restrictToOwner(saved);
    return true;
}


bool SecureConfig::loadDecrypted(
    const QString &path,
    QByteArray &plaintext,
    QString &errorMessage)
{
    QByteArray fileData;

    if (!readSmallFile(path, fileData, errorMessage))
        return false;

    if (!isProtectedData(fileData))
    {
        errorMessage = QObject::tr("The file is not protected by this program.");
        return false;
    }

    const bool version1 = fileData.startsWith(MAGIC_V1);

    if (!version1 && !fileData.startsWith(MAGIC_V2))
    {
        errorMessage = QObject::tr("The file was saved by a newer version of the program. Update the program.");
        return false;
    }

    // Версия 1: ключ всегда под DPAPI, байта способа защиты нет.
    const qsizetype kindSize = version1 ? 0 : 1;
    const qsizetype headerFixedSize = MAGIC_SIZE + kindSize + 4;

    if (fileData.size() < headerFixedSize)
    {
        errorMessage = QObject::tr("The encrypted configuration is truncated.");
        return false;
    }

    const quint8 kindByte = version1 ? static_cast<quint8>(KeyProtector::Kind::Dpapi)
                                     : static_cast<quint8>(fileData[MAGIC_SIZE]);

    if (!KeyProtector::isKnown(kindByte))
    {
        errorMessage = QObject::tr("The file is protected in a way this version of the program does not know. Update the program.");
        return false;
    }

    const quint32 wrappedKeySize = decodeUInt32(fileData, MAGIC_SIZE + kindSize);

    if (wrappedKeySize == 0 || wrappedKeySize > MAX_WRAPPED_KEY_SIZE)
    {
        errorMessage = QObject::tr("The encrypted configuration is corrupted.");
        return false;
    }

    const qsizetype keyEnd =
        headerFixedSize + static_cast<qsizetype>(wrappedKeySize);
    const qsizetype aadEnd = keyEnd + NONCE_SIZE;
    const qsizetype dataStart = aadEnd + TAG_SIZE;

    if (fileData.size() < dataStart)
    {
        errorMessage = QObject::tr("The encrypted configuration is truncated.");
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

    if (!KeyProtector::unwrap(static_cast<KeyProtector::Kind>(kindByte), wrappedKey, key, errorMessage))
        return false;

    if (key.size() != KEY_SIZE)
    {
        wipe(key);
        errorMessage = QObject::tr("The unwrapped key has an invalid size.");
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
        errorMessage = QObject::tr("The configuration could not be decrypted. It was modified or belongs to another user.");
        return false;
    }

    return true;
}
