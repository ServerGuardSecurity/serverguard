#include "sshhostkey.h"

#include "secureconfig.h"

#include <QApplication>
#include <QDir>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMessageBox>
#include <QPushButton>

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

} // namespace

bool SshHostKey::connectVerified(ssh_session session, const QString& host, unsigned int port, QString& error)
{
    const QString path = storePath();
    if (path.isEmpty())
    {
        error = QStringLiteral("Не найден каталог APPDATA: ключи SSH-серверов негде хранить.");
        return false;
    }

    QJsonObject known;
    if (QFileInfo::exists(path))
    {
        QByteArray data;
        if (!SecureConfig::loadDecrypted(path, data, error))
        {
            error = QStringLiteral("Список известных SSH-серверов повреждён или изменён:\n%1\n\n%2\n\n"
                                   "Если это ожидаемо, удалите файл: ключи серверов будут запрошены снова.")
                        .arg(QDir::toNativeSeparators(path), error);
            return false;
        }
        known = QJsonDocument::fromJson(data).object();
    }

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
        error = QStringLiteral("SSH-сервер не предъявил ключ. Пароль не отправлен.");
        ssh_disconnect(session);
        return false;
    }

    const QString name = QStringLiteral("[%1]:%2").arg(host.trimmed().toLower()).arg(port);
    const QString expected = known.value(name).toString();
    if (expected == actual)
        return true;

    if (!expected.isEmpty())
    {
        error = QStringLiteral("Ключ SSH-сервера %1 изменился. Пароль не отправлен.\n\n"
                               "Был:   %2\nСтал: %3\n\n"
                               "Так бывает после переустановки сервера, но так же выглядит подмена сервера. "
                               "Проверьте отпечаток в консоли сервера командой\n"
                               "ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub\n"
                               "и только при совпадении удалите файл\n%4")
                    .arg(name, expected, actual, QDir::toNativeSeparators(path));
        ssh_disconnect(session);
        return false;
    }

    QMessageBox box(QMessageBox::Warning, QStringLiteral("Новый SSH-сервер"),
                    QStringLiteral("Первое подключение к %1.\n\nОтпечаток ключа сервера:\n%2")
                        .arg(name, actual),
                    QMessageBox::NoButton, QApplication::activeWindow());
    box.setInformativeText(QStringLiteral(
        "Сравните его с отпечатком в консоли сервера или в панели хостинга:\n"
        "ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub\n\n"
        "Пароль будет отправлен только после подтверждения."));
    box.setTextInteractionFlags(Qt::TextSelectableByMouse);
    QPushButton *trust = box.addButton(QStringLiteral("Отпечаток верный"), QMessageBox::AcceptRole);
    box.setDefaultButton(box.addButton(QStringLiteral("Отмена"), QMessageBox::RejectRole));
    box.exec();

    if (box.clickedButton() != trust)
    {
        error = QStringLiteral("Подключение отменено: ключ сервера не подтверждён. Пароль не отправлен.");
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
