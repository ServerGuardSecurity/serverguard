#include "sshidentity.h"
#include "secureconfig.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QObject>
#include <QRegularExpression>
#include <QSysInfo>

#include <cstring>

namespace
{

// Copies of the private key must not stay in freed memory.
void wipe(char* data, size_t size)
{
    volatile char* bytes = data;
    for (size_t i = 0; i < size; ++i)
        bytes[i] = 0;
}

void wipe(QByteArray& data)
{
    if (!data.isEmpty())
        wipe(data.data(), static_cast<size_t>(data.size()));
    data.clear();
}

QString libsshError(const char* what)
{
    return QObject::tr("%1 failed in libssh.").arg(QString::fromLatin1(what));
}

// "serverguard@COMPUTER": shows in authorized_keys where the key comes from.
QString comment()
{
    QString host = QSysInfo::machineHostName();
    host.remove(QRegularExpression(QStringLiteral("[^A-Za-z0-9._-]")));
    return QStringLiteral("serverguard@") + (host.isEmpty() ? QStringLiteral("desktop") : host.left(64));
}

// Only what this program itself writes: then the commands need no escaping.
const QRegularExpression& publicKeyPattern()
{
    static const QRegularExpression pattern(
        QStringLiteral("^(ssh-ed25519|ecdsa-sha2-nistp(256|384|521)|ssh-rsa) ([A-Za-z0-9+/]+={0,2}) [A-Za-z0-9._@-]{1,80}$"));
    return pattern;
}

}

namespace SshIdentity
{

QString defaultPath()
{
    const QString config = SecureConfig::centralConfigPath();
    return config.isEmpty() ? QString() : QFileInfo(config).dir().filePath(QStringLiteral("ssh_identity.dat"));
}

bool exists(const QString& path)
{
    return !path.isEmpty() && QFileInfo::exists(path);
}

bool create(QString& error, const QString& path)
{
    if (path.isEmpty())
    {
        error = QObject::tr("The folder for the settings of the program is unknown.");
        return false;
    }

    ssh_key generated = nullptr;
#if LIBSSH_VERSION_INT >= SSH_VERSION_INT(0, 12, 0)
    const int generatedResult = ssh_pki_generate_key(SSH_KEYTYPE_ED25519, nullptr, &generated);
#else
    // libssh 0.10 and 0.11 (Ubuntu 24.04, Debian 12): the size is ignored for Ed25519.
    const int generatedResult = ssh_pki_generate(SSH_KEYTYPE_ED25519, 0, &generated);
#endif
    if (generatedResult != SSH_OK || !generated)
    {
        error = libsshError("Key generation");
        return false;
    }
    const Key key(generated);

    char* exported = nullptr;
    if (ssh_pki_export_privkey_base64(key.get(), nullptr, nullptr, nullptr, &exported) != SSH_OK || !exported)
    {
        error = libsshError("Key export");
        return false;
    }
    QByteArray privateKey(exported);
    wipe(exported, std::strlen(exported));
    ssh_string_free_char(exported);

    if (!QDir().mkpath(QFileInfo(path).absolutePath()))
    {
        wipe(privateKey);
        error = QObject::tr("Could not create the folder %1.").arg(QDir::toNativeSeparators(QFileInfo(path).absolutePath()));
        return false;
    }
    const bool saved = SecureConfig::saveEncrypted(path, privateKey, error);
    wipe(privateKey);
    return saved;
}

bool load(Key& key, QString& error, const QString& path)
{
    key.reset();
    if (!exists(path))
    {
        error = QObject::tr("There is no SSH key on this computer yet.");
        return false;
    }

    QByteArray privateKey;
    if (!SecureConfig::loadDecrypted(path, privateKey, error))
    {
        wipe(privateKey);
        error = QObject::tr("The SSH key of this computer cannot be read:\n%1").arg(error);
        return false;
    }

    ssh_key imported = nullptr;
    const int result = ssh_pki_import_privkey_base64(privateKey.constData(), nullptr, nullptr, nullptr, &imported);
    wipe(privateKey);
    if (result != SSH_OK || !imported)
    {
        error = QObject::tr("The SSH key of this computer is damaged.");
        return false;
    }
    key.reset(imported);
    return true;
}

bool info(Info& result, QString& error, const QString& path)
{
    result = {};
    Key key;
    if (!load(key, error, path))
        return false;

    ssh_key publicKey = nullptr;
    if (ssh_pki_export_privkey_to_pubkey(key.get(), &publicKey) != SSH_OK || !publicKey)
    {
        error = libsshError("Public key export");
        return false;
    }
    const Key publicPart(publicKey);

    char* blob = nullptr;
    if (ssh_pki_export_pubkey_base64(publicPart.get(), &blob) != SSH_OK || !blob)
    {
        error = libsshError("Public key export");
        return false;
    }
    result.publicKey = QStringLiteral("%1 %2 %3")
                           .arg(QString::fromLatin1(ssh_key_type_to_char(ssh_key_type(publicPart.get()))),
                                QString::fromLatin1(blob), comment());
    ssh_string_free_char(blob);

    unsigned char* hash = nullptr;
    size_t size = 0;
    if (ssh_get_publickey_hash(publicPart.get(), SSH_PUBLICKEY_HASH_SHA256, &hash, &size) == SSH_OK)
    {
        if (char* text = ssh_get_fingerprint_hash(SSH_PUBLICKEY_HASH_SHA256, hash, size))
        {
            result.fingerprint = QString::fromLatin1(text);
            ssh_string_free_char(text);
        }
        ssh_clean_pubkey_hash(&hash);
    }
    return true;
}

bool remove(QString& error, const QString& path)
{
    if (!exists(path) || QFile::remove(path))
        return true;
    error = QObject::tr("Could not delete %1.").arg(QDir::toNativeSeparators(path));
    return false;
}

namespace
{
// A key is recognized by its base64 field: options and comment may differ.
QByteArray hasKey(const QByteArray& blob)
{
    return "awk -v k=" + blob + " '{for(i=1;i<=NF;i++)if($i==k)f=1}END{exit !f}' \"$f\"";
}
}

QByteArray authorizeCommand(const QString& publicKey)
{
    const QRegularExpressionMatch match = publicKeyPattern().match(publicKey);
    if (!match.hasMatch())
        return {};
    const QByteArray blob = match.captured(3).toLatin1();
    const QByteArray line = QByteArray(AuthorizedKeyOptions) + ' ' + publicKey.toLatin1();
    // A file without a final newline would join the new line to the last key.
    return "set -e; umask 077; d=\"$HOME/.ssh\"; f=\"$d/authorized_keys\"; "
           "mkdir -p \"$d\"; chmod 700 \"$d\"; touch \"$f\"; chmod 600 \"$f\"; "
           "if ! " + hasKey(blob) + "; then "
           "if [ -s \"$f\" ] && [ -n \"$(tail -c 1 \"$f\")\" ]; then echo >> \"$f\"; fi; "
           "printf '%s\\n' '" + line + "' >> \"$f\"; fi; "
           + hasKey(blob) + " && echo " + KeyAddedMarker;
}

QByteArray revokeCommand(const QString& publicKey)
{
    const QRegularExpressionMatch match = publicKeyPattern().match(publicKey);
    if (!match.hasMatch())
        return {};
    const QByteArray blob = match.captured(3).toLatin1();
    // cat > keeps owner, mode and SELinux label of the file.
    return "set -e; f=\"$HOME/.ssh/authorized_keys\"; "
           "if [ -f \"$f\" ]; then t=$(mktemp \"$HOME/.ssh/.serverguard.XXXXXX\"); "
           "awk -v k=" + blob + " '{for(i=1;i<=NF;i++)if($i==k)next}{print}' \"$f\" > \"$t\"; "
           "cat \"$t\" > \"$f\"; rm -f \"$t\"; fi; "
           "if [ ! -f \"$f\" ] || ! " + hasKey(blob) + "; then echo " + KeyRemovedMarker + "; fi";
}

}
