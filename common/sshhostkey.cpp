#include "sshhostkey.h"

#include "secureconfig.h"

#include <QApplication>
#include <QCheckBox>
#include <QCryptographicHash>
#include <QDir>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMessageBox>
#include <QObject>
#include <QPushButton>
#include <QStringList>

namespace
{

QString storePath()
{
    const QString config = SecureConfig::centralConfigPath();
    return config.isEmpty() ? QString() : QFileInfo(config).dir().filePath(QStringLiteral("ssh_hosts.dat"));
}

QString fingerprintOf(ssh_session session)
{
    ssh_key key = nullptr;
    if (ssh_get_server_publickey(session, &key) != SSH_OK)
        return {};

    unsigned char *hash = nullptr;
    size_t size = 0;
    QString result;
    if (ssh_get_publickey_hash(key, SSH_PUBLICKEY_HASH_SHA256, &hash, &size) == SSH_OK)
    {
        if (char *text = ssh_get_fingerprint_hash(SSH_PUBLICKEY_HASH_SHA256, hash, size))
        {
            result = QString::fromLatin1(text);
            ssh_string_free_char(text);
        }
        ssh_clean_pubkey_hash(&hash);
    }
    ssh_key_free(key);
    return result;
}

QString entryName(const QString& host, unsigned int port)
{
    return QStringLiteral("[%1]:%2").arg(host.trimmed().toLower()).arg(port);
}

bool loadKnown(const QString& path, QJsonObject& known, QString& error)
{
    known = {};
    if (!QFileInfo::exists(path))
        return true;

    QByteArray data;
    if (!SecureConfig::loadDecrypted(path, data, error))
    {
        error = QObject::tr("The list of known SSH servers is damaged or was changed:\n%1\n\n%2\n\nIf this is expected, "
                            "delete the file: the server keys will be requested again.")
                    .arg(QDir::toNativeSeparators(path), error);
        return false;
    }
    known = QJsonDocument::fromJson(data).object();
    return true;
}

// Output of a short command; empty when it could not be run.
QByteArray readCommand(ssh_session session, const char *command)
{
    ssh_channel channel = ssh_channel_new(session);
    if (!channel)
        return {};

    QByteArray output;
    if (ssh_channel_open_session(channel) == SSH_OK && ssh_channel_request_exec(channel, command) == SSH_OK)
    {
        char buffer[4096];
        int size = 0;
        while (output.size() < 64 * 1024
               && (size = ssh_channel_read_timeout(channel, buffer, sizeof(buffer), 0, 30000)) > 0)
            output.append(buffer, size);
    }
    ssh_channel_close(channel);
    ssh_channel_free(channel);
    return output;
}

// The key connectVerified() will be shown, from the lines "host type key" of
// ssh-keyscan. The order is that of SSH_OPTIONS_HOSTKEYS.
QString preferredFingerprint(const QByteArray& scan)
{
    for (const char *type : {"ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384",
                             "ecdsa-sha2-nistp521", "ssh-rsa"})
    {
        for (const QByteArray& line : scan.split('\n'))
        {
            const QList<QByteArray> fields = line.simplified().split(' ');
            if (fields.size() < 3 || fields.at(0).startsWith('#') || fields.at(1) != type)
                continue;
            const auto key = QByteArray::fromBase64Encoding(fields.at(2), QByteArray::AbortOnBase64DecodingErrors);
            if (key && !(*key).isEmpty())
                return QStringLiteral("SHA256:")
                       + QString::fromLatin1(QCryptographicHash::hash(*key, QCryptographicHash::Sha256)
                                                 .toBase64(QByteArray::OmitTrailingEquals));
        }
    }
    return {};
}

} // namespace

bool SshHostKey::rememberCurrentKey(ssh_session session, const QString& host, unsigned int port,
                                    bool& changed, QString& error)
{
    changed = false;

    // SSH_CONNECTION: client address, client port, server address, server port.
    const QString actual = preferredFingerprint(readCommand(
        session, "set -- $SSH_CONNECTION; ssh-keyscan -T 10 -t ed25519,ecdsa,rsa -p \"$4\" \"$3\" 2>/dev/null"));
    if (actual.isEmpty())
    {
        error = QObject::tr("The server did not report its current SSH key.");
        return false;
    }

    const QString path = storePath();
    QJsonObject known;
    if (path.isEmpty() || !loadKnown(path, known, error))
        return false;

    const QString name = entryName(host, port);
    if (known.value(name).toString() == actual)
        return true;

    changed = true;
    known.insert(name, actual);
    return SecureConfig::saveEncrypted(path, QJsonDocument(known).toJson(QJsonDocument::Compact), error);
}

bool SshHostKey::connectVerified(ssh_session session, const QString& host, unsigned int port, QString& error)
{
    const QString path = storePath();
    if (path.isEmpty())
    {
        error = QObject::tr("The folder for the settings of the program was not found: there is nowhere to keep the keys of SSH servers.");
        return false;
    }

    QJsonObject known;
    if (!loadKnown(path, known, error))
        return false;

    // Always offer the same key types in the same order: the files of the
    // OpenSSH client must not change which key the server shows.
    ssh_options_set(session, SSH_OPTIONS_KNOWNHOSTS, "NUL");
    ssh_options_set(session, SSH_OPTIONS_GLOBAL_KNOWNHOSTS, "NUL");
    ssh_options_set(session, SSH_OPTIONS_HOSTKEYS,
                    "ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,"
                    "rsa-sha2-512,rsa-sha2-256");

    if (ssh_connect(session) != SSH_OK)
    {
        error = QString::fromUtf8(ssh_get_error(session));
        return false;
    }

    const QString actual = fingerprintOf(session);
    if (actual.isEmpty())
    {
        error = QObject::tr("The SSH server did not present a key. The password was not sent.");
        ssh_disconnect(session);
        return false;
    }

    const QString name = entryName(host, port);
    const QString expected = known.value(name).toString();
    if (expected == actual)
        return true;

    if (!expected.isEmpty())
    {
        // A server reinstalled, or a lab address given to a new server - or a substituted one.
        // Only the person can tell, by the console of the server: the old key is replaced only
        // after they say they compared the new fingerprint there, and only for this server.
        QMessageBox box(QMessageBox::Critical, QObject::tr("The SSH key of the server has changed"),
                        QObject::tr("The key of the SSH server %1 has changed. The password was not sent.\n\nWas: %2\nNow: "
                                    "%3")
                            .arg(name, expected, actual),
                        QMessageBox::NoButton, QApplication::activeWindow());
        box.setInformativeText(
            QObject::tr("This happens after a server is reinstalled or when an address is given to another server, but a "
                        "substituted server looks the same. Compare the new fingerprint in the console of the server:\n"
                        "ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub\n\nReplace the key only if it matches. The keys "
                        "of the other servers stay."));
        box.setTextInteractionFlags(Qt::TextSelectableByMouse);
        auto *checked = new QCheckBox(QObject::tr("I compared the new fingerprint in the console of the server"), &box);
        box.setCheckBox(checked);
        QPushButton *replace = box.addButton(QObject::tr("Replace the key of this server"), QMessageBox::DestructiveRole);
        replace->setEnabled(false);
        QObject::connect(checked, &QCheckBox::toggled, replace, &QPushButton::setEnabled);
        box.setDefaultButton(box.addButton(QObject::tr("Cancel"), QMessageBox::RejectRole));
        box.exec();

        if (box.clickedButton() != replace || !checked->isChecked())
        {
            error = QObject::tr("The key of the SSH server %1 has changed. The password was not sent.\n\nWas: %2\nNow: "
                                "%3\n\nThe remembered key was not replaced.")
                        .arg(name, expected, actual);
            ssh_disconnect(session);
            return false;
        }
        known.insert(name, actual);
        if (!SecureConfig::saveEncrypted(path, QJsonDocument(known).toJson(QJsonDocument::Compact), error))
        {
            ssh_disconnect(session);
            return false;
        }
        return true;
    }

    QMessageBox box(QMessageBox::Warning, QObject::tr("New SSH server"),
                    QObject::tr("First connection to %1.\n\nFingerprint of the server key:\n%2")
                        .arg(name, actual),
                    QMessageBox::NoButton, QApplication::activeWindow());
    box.setInformativeText(QObject::tr("Compare it with the fingerprint in the server console or in the hosting panel:\nssh-keygen "
                                       "-lf /etc/ssh/ssh_host_ed25519_key.pub\n\nThe password will be sent only after you confirm."));
    box.setTextInteractionFlags(Qt::TextSelectableByMouse);
    QPushButton *trust = box.addButton(QObject::tr("The fingerprint is correct"), QMessageBox::AcceptRole);
    box.setDefaultButton(box.addButton(QObject::tr("Cancel"), QMessageBox::RejectRole));
    box.exec();

    if (box.clickedButton() != trust)
    {
        error = QObject::tr("Connection cancelled: the server key was not confirmed. The password was not sent.");
        ssh_disconnect(session);
        return false;
    }

    known.insert(name, actual);
    if (!SecureConfig::saveEncrypted(path, QJsonDocument(known).toJson(QJsonDocument::Compact), error))
    {
        ssh_disconnect(session);
        return false;
    }
    return true;
}
