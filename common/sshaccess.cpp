#include "sshaccess.h"
#include "secureconfig.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QObject>
#include <QRegularExpression>

namespace
{

constexpr int PassphraseAttempts = 3;
constexpr qint64 MaxKeyFileSize = 64 * 1024;

// Copies of the key and the passphrase must not stay in freed memory.
void wipe(QByteArray& data)
{
    volatile char* bytes = data.data();
    for (qsizetype i = 0; i < data.size(); ++i)
        bytes[i] = 0;
    data.clear();
}

QString entryName(const QString& host, unsigned int port, const QString& user)
{
    return QStringLiteral("%1@[%2]:%3").arg(user.trimmed(), host.trimmed().toLower()).arg(port);
}

// Never the name of an entry above: those have "@[".
QString accountName(const QString& host)
{
    return QStringLiteral("account [%1]").arg(host.trimmed().toLower());
}

bool loadAll(const QString& path, QJsonObject& all, QString& error)
{
    all = {};
    if (path.isEmpty())
    {
        error = QObject::tr("The folder for the settings of the program is unknown.");
        return false;
    }
    if (!QFileInfo::exists(path))
        return true;

    QByteArray data;
    if (!SecureConfig::loadDecrypted(path, data, error))
    {
        error = QObject::tr("The saved SSH sign-in methods of the servers cannot be read:\n%1\n\n%2")
                    .arg(QDir::toNativeSeparators(path), error);
        return false;
    }
    all = QJsonDocument::fromJson(data).object();
    return true;
}

bool saveAll(const QString& path, const QJsonObject& all, QString& error)
{
    if (!QDir().mkpath(QFileInfo(path).absolutePath()))
    {
        error = QObject::tr("Could not create the folder %1.").arg(QDir::toNativeSeparators(QFileInfo(path).absolutePath()));
        return false;
    }
    return SecureConfig::saveEncrypted(path, QJsonDocument(all).toJson(QJsonDocument::Compact), error);
}

// The text of a private key in a format libssh understands.
bool readKeyFile(const QString& keyFile, QByteArray& text, QString& error)
{
    const QString shown = QDir::toNativeSeparators(keyFile);
    const QFileInfo info(keyFile);
    if (keyFile.isEmpty() || !info.isFile())
    {
        error = QObject::tr("The SSH key file was not found:\n%1").arg(shown);
        return false;
    }

    // Read here and not by libssh: it cannot open paths with Cyrillic letters.
    QFile file(keyFile);
    if (info.size() > MaxKeyFileSize || !file.open(QIODevice::ReadOnly))
    {
        error = info.size() > MaxKeyFileSize ? QObject::tr("This file is not a private SSH key:\n%1").arg(shown)
                                             : QObject::tr("The SSH key file cannot be read:\n%1\n\n%2").arg(shown, file.errorString());
        return false;
    }
    text = file.readAll();
    text.replace("\r\n", "\n");

    if (text.startsWith("PuTTY-User-Key-File"))
        error = QObject::tr("This is a PuTTY key (.ppk), the program needs the OpenSSH format:\n%1\n\nOpen it in "
                            "PuTTYgen, choose Conversions > Export OpenSSH key and select the saved file.")
                    .arg(shown);
    else if (text.startsWith("ssh-") || text.startsWith("ecdsa-") || text.startsWith("sk-")
             || text.contains("PUBLIC KEY"))
        error = QObject::tr("This is a public key, the private one is needed:\n%1\n\nIt is usually next to it, with the "
                            "same name without .pub.")
                    .arg(shown);
    else if (!text.contains("-----BEGIN ") || !text.contains("PRIVATE KEY-----"))
        error = QObject::tr("This file is not a private SSH key:\n%1").arg(shown);
    else
        return true;

    wipe(text);
    return false;
}

bool isEncrypted(const QByteArray& text)
{
    if (text.contains("ENCRYPTED"))  // PEM and PKCS#8
        return true;

    // OpenSSH: "openssh-key-v1\0", then the length and the name of the cipher.
    static const QByteArray begin("-----BEGIN OPENSSH PRIVATE KEY-----");
    const qsizetype start = text.indexOf(begin);
    const qsizetype end = text.indexOf("-----END");
    if (start < 0 || end < start)
        return false;
    QByteArray blob = QByteArray::fromBase64(text.mid(start + begin.size(), end - start - begin.size()));
    static const QByteArray plain("openssh-key-v1\0\0\0\0\4none", 23);
    const bool encrypted = !blob.startsWith(plain);
    wipe(blob);
    return encrypted;
}

}

namespace SshAccess
{

QString defaultPath()
{
    const QString config = SecureConfig::centralConfigPath();
    return config.isEmpty() ? QString() : QFileInfo(config).dir().filePath(QStringLiteral("ssh_access.dat"));
}

bool load(const QString& host, unsigned int port, const QString& user, Choice& choice, QString& error,
          const QString& path)
{
    choice = {};
    QJsonObject all;
    if (!loadAll(path, all, error))
        return false;

    const QJsonObject entry = all.value(entryName(host, port, user)).toObject();
    const QString method = entry.value(QStringLiteral("method")).toString();
    if (method == QLatin1String("key"))
        choice = {Method::KeyFile, entry.value(QStringLiteral("key_file")).toString()};
    else if (method == QLatin1String("password"))
        choice.method = Method::Password;
    return true;
}

bool save(const QString& host, unsigned int port, const QString& user, const Choice& choice, QString& error,
          const QString& path)
{
    QJsonObject all;
    if (!loadAll(path, all, error))
        return false;

    const QString name = entryName(host, port, user);
    const QJsonObject before = all;
    switch (choice.method)
    {
    case Method::Automatic:
        all.remove(name);
        break;
    case Method::KeyFile:
        all.insert(name, QJsonObject{{QStringLiteral("method"), QStringLiteral("key")},
                                     {QStringLiteral("key_file"), choice.keyFile}});
        break;
    case Method::Password:
        all.insert(name, QJsonObject{{QStringLiteral("method"), QStringLiteral("password")}});
        break;
    }
    return all == before || saveAll(path, all, error);
}

bool loadAccount(const QString& host, Account& account, QString& error, const QString& path)
{
    QJsonObject all;
    if (!loadAll(path, all, error))
        return false;
    const QJsonObject entry = all.value(accountName(host)).toObject();
    const QString user = entry.value(QStringLiteral("user")).toString();
    const int port = entry.value(QStringLiteral("port")).toInt();
    if (!user.isEmpty() && port > 0 && port <= 65535)
        account = {user, static_cast<unsigned int>(port)};
    return true;
}

bool saveAccount(const QString& host, const Account& account, QString& error, const QString& path)
{
    QJsonObject all;
    if (!loadAll(path, all, error))
        return false;
    const QJsonObject before = all;
    all.insert(accountName(host), QJsonObject{{QStringLiteral("user"), account.user.trimmed()},
                                              {QStringLiteral("port"), static_cast<int>(account.port)}});
    return all == before || saveAll(path, all, error);
}

bool checkKeyFile(const QString& keyFile, QString& error)
{
    QByteArray text;
    const bool usable = readKeyFile(keyFile, text, error);
    wipe(text);
    return usable;
}

bool loadKeyFile(const QString& keyFile, const AskPassphrase& askPassphrase, SshIdentity::Key& key, QString& error)
{
    key.reset();
    QByteArray text;
    if (!readKeyFile(keyFile, text, error))
        return false;

    const bool encrypted = isEncrypted(text);
    for (int attempt = 0; attempt < (encrypted ? PassphraseAttempts : 1); ++attempt)
    {
        QByteArray passphrase;
        if (encrypted)
        {
            QString typed;
            if (!askPassphrase || !askPassphrase(attempt > 0, typed))
            {
                wipe(text);
                error = QObject::tr("The SSH key is protected with a passphrase, and it was not entered.");
                return false;
            }
            passphrase = typed.toUtf8();
            typed.fill(QChar());
        }

        ssh_key imported = nullptr;
        const int result = ssh_pki_import_privkey_base64(
            text.constData(), encrypted ? passphrase.constData() : nullptr, nullptr, nullptr, &imported);
        wipe(passphrase);
        if (result == SSH_OK && imported)
        {
            wipe(text);
            key.reset(imported);
            return true;
        }
    }

    wipe(text);
    const QString shown = QDir::toNativeSeparators(keyFile);
    error = encrypted ? QObject::tr("The passphrase does not fit the SSH key, or the key is damaged:\n%1").arg(shown)
                      : QObject::tr("The SSH key is damaged or its type is not supported:\n%1").arg(shown);
    return false;
}

namespace
{
// Empty for a name that would need escaping. sudo skips files with a dot in the name.
QByteArray sudoRuleFile(const QString& user)
{
    static const QRegularExpression plain(QStringLiteral("\\A[A-Za-z_][A-Za-z0-9_-]{0,31}\\z"));
    return plain.match(user).hasMatch() ? "/etc/sudoers.d/serverguard-" + user.toLatin1() : QByteArray();
}
}

QByteArray allowSudoCommand(const QString& user)
{
    const QByteArray file = sudoRuleFile(user);
    if (file.isEmpty())
        return {};
    // The temporary name has a dot: sudo does not read it.
    return "set -e; umask 077; PATH=$PATH:/usr/sbin:/sbin; t=$(mktemp /etc/sudoers.d/.serverguard.XXXXXX); "
           "trap \"rm -f $t\" EXIT; echo \"" + user.toLatin1() + " ALL=(root) NOPASSWD: ALL\" > $t; "
           "chmod 0440 $t; visudo -cqf $t; mv -f $t " + file;
}

QByteArray forbidSudoCommand(const QString& user)
{
    const QByteArray file = sudoRuleFile(user);
    return file.isEmpty() ? QByteArray() : "rm -f " + file;
}

}
