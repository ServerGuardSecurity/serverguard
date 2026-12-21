#include "sshclient.h"
#include "sshchannel.h"
#include "sshhostkey.h"
#include "sshidentity.h"

#include <QCoreApplication>
#include <QElapsedTimer>
#include <QInputDialog>
#include <QLineEdit>
#include <QMessageBox>
#include <QObject>
#include <QPointer>
#include <QThread>
#include <QWidget>

namespace
{

constexpr int PasswordAttempts = 3;

void wipe(QByteArray& data)
{
    data.fill('\0');
    data.clear();
}

}

SshPrompts SshPrompts::dialogs(QWidget* parent)
{
    const QPointer<QWidget> owner(parent);
    SshPrompts prompts;
    prompts.password = [owner](const QString& question, QString& password)
    {
        bool accepted = false;
        password = QInputDialog::getText(owner, QObject::tr("SSH authentication"), question, QLineEdit::Password,
                                         QString(), &accepted);
        return accepted && !password.isEmpty();
    };
    prompts.installKey = [owner](const QString& target)
    {
        return QMessageBox::question(
                   owner, QObject::tr("SSH key"),
                   QObject::tr("Signed in to %1 with a password.\n\nAdd the SSH key of this computer on the server? "
                               "Next time the program signs in with the key and does not ask for the password.\n\n"
                               "The private key stays on this computer, encrypted for your Windows account. On the "
                               "server it can only run commands: forwarding of ports and agents is switched off. "
                               "You can remove it in Settings > SSH key.")
                       .arg(target),
                   QMessageBox::Yes | QMessageBox::No, QMessageBox::Yes)
               == QMessageBox::Yes;
    };
    prompts.warning = [owner](const QString& message)
    { QMessageBox::warning(owner, QObject::tr("SSH key"), message); };
    return prompts;
}

SshClient::SshClient() : session_(ssh_new()) {}

SshClient::~SshClient()
{
    forgetPassword();
    if (!session_)
        return;
    if (connected_)
        ssh_disconnect(session_);
    ssh_free(session_);
}

QString SshClient::target() const
{
    return port_ == 22 ? QStringLiteral("%1@%2").arg(user_, host_) : QStringLiteral("%1@%2:%3").arg(user_, host_).arg(port_);
}

QString SshClient::lastError() const
{
    return session_ ? QString::fromUtf8(ssh_get_error(session_)) : QObject::tr("SSH session unavailable.");
}

void SshClient::forgetPassword()
{
    password_.fill(QChar());
    password_.clear();
}

bool SshClient::open(const QString& host, unsigned int port, const QString& user, const SshPrompts& prompts,
                     QString& error)
{
    if (!session_)
    {
        error = QObject::tr("Could not initialize SSH.");
        return false;
    }
    host_ = host;
    port_ = port;
    user_ = user;
    prompts_ = prompts;

    const QByteArray hostBytes = host.toUtf8();
    const QByteArray userBytes = user.toUtf8();
    ssh_options_set(session_, SSH_OPTIONS_HOST, hostBytes.constData());
    ssh_options_set(session_, SSH_OPTIONS_USER, userBytes.constData());
    ssh_options_set(session_, SSH_OPTIONS_PORT, &port);

    // Before any key or password is offered.
    if (!SshHostKey::connectVerified(session_, host, port, error))
        return false;
    connected_ = true;

    if (signInWithKey())
        return true;
    if (!signInWithPassword(error))
        return false;
    offerKey();
    return true;
}

bool SshClient::signInWithKey()
{
    if (!SshIdentity::exists())
        return false;
    SshIdentity::Key key;
    QString error;
    if (!SshIdentity::load(key, error))
    {
        if (prompts_.warning)
            prompts_.warning(error + QObject::tr("\n\nThe program signs in with a password instead."));
        return false;
    }
    signedInWithKey_ = ssh_userauth_publickey(session_, nullptr, key.get()) == SSH_AUTH_SUCCESS;
    return signedInWithKey_;
}

bool SshClient::signInWithPassword(QString& error)
{
    // Known after an attempt with the key; 0 when the server has not said yet.
    const int methods = ssh_userauth_list(session_, nullptr);
    if (methods != 0 && !(methods & SSH_AUTH_METHOD_PASSWORD))
    {
        error = QObject::tr("%1 does not accept passwords, and the SSH key of this computer is not on the server.\n\n"
                            "Add the key shown in Settings > SSH key to ~/.ssh/authorized_keys of %2 on the server.")
                    .arg(target(), user_);
        return false;
    }
    if (!prompts_.password)
    {
        error = QObject::tr("The server needs a password.");
        return false;
    }

    QString question = QObject::tr("SSH password for %1:").arg(target());
    for (int attempt = 0; attempt < PasswordAttempts; ++attempt)
    {
        QString password;
        if (!prompts_.password(question, password))
        {
            error = QObject::tr("Cancelled.");
            return false;
        }
        QByteArray bytes = password.toUtf8();
        const int result = ssh_userauth_password(session_, nullptr, bytes.constData());
        wipe(bytes);
        if (result == SSH_AUTH_SUCCESS)
        {
            password_ = password;  // for sudo, until the connection ends
            password.fill(QChar());
            return true;
        }
        password.fill(QChar());
        if (result != SSH_AUTH_DENIED)
            break;
        question = QObject::tr("Wrong password. SSH password for %1:").arg(target());
    }
    error = lastError();
    if (error.isEmpty())
        error = QObject::tr("The server did not accept the password.");
    return false;
}

void SshClient::offerKey()
{
    if (!prompts_.installKey || !prompts_.installKey(target()))
        return;
    QString error;
    if (!authorizeIdentity(error) && prompts_.warning)
        prompts_.warning(QObject::tr("The SSH key was not added on %1:\n%2").arg(target(), error));
}

bool SshClient::authorizeIdentity(QString& error)
{
    if (!SshIdentity::exists() && !SshIdentity::create(error))
        return false;
    SshIdentity::Info identity;
    if (!SshIdentity::info(identity, error))
        return false;

    QString output;
    int exitCode = -1;
    if (!exec(SshIdentity::authorizeCommand(identity.publicKey), output, 30000, &exitCode, error))
        return false;
    if (exitCode != 0 || !output.contains(QLatin1String(SshIdentity::KeyAddedMarker)))
    {
        error = QObject::tr("authorized_keys could not be changed (code %1):\n%2").arg(exitCode).arg(output.trimmed());
        return false;
    }
    return true;
}

bool SshClient::revokeIdentity(QString& error)
{
    SshIdentity::Info identity;
    if (!SshIdentity::info(identity, error))
        return false;

    QString output;
    int exitCode = -1;
    if (!exec(SshIdentity::revokeCommand(identity.publicKey), output, 30000, &exitCode, error))
        return false;
    if (exitCode != 0 || !output.contains(QLatin1String(SshIdentity::KeyRemovedMarker)))
    {
        error = QObject::tr("authorized_keys could not be changed (code %1):\n%2").arg(exitCode).arg(output.trimmed());
        return false;
    }
    return true;
}

bool SshClient::sudoPassword(QByteArray& password, QString& error)
{
    if (password_.isEmpty())
    {
        if (!prompts_.password
            || !prompts_.password(QObject::tr("sudo password of %1 on %2:").arg(user_, host_), password_))
        {
            password_.clear();
            error = QObject::tr("sudo needs the password of %1.").arg(user_);
            return false;
        }
    }
    password = password_.toUtf8();
    return true;
}

bool SshClient::exec(const QByteArray& command, QString& output, int timeoutMs, int* exitCode, QString& error,
                     const QByteArray& input, const std::function<void(const QString&)>& live)
{
    const auto take = [&](const char* data, int size)
    {
        const QString text = QString::fromUtf8(data, size);
        output += text;
        if (live)
            live(text);
    };

    ssh_channel channel = ssh_channel_new(session_);
    if (!channel || ssh_channel_open_session(channel) != SSH_OK)
    {
        error = QObject::tr("Could not open SSH command channel.");
        if (channel)
            ssh_channel_free(channel);
        return false;
    }

    if (ssh_channel_request_exec(channel, command.constData()) != SSH_OK)
    {
        error = lastError();
        ssh_channel_close(channel);
        ssh_channel_free(channel);
        return false;
    }

    if (!input.isEmpty())
        ssh_channel_write(channel, input.constData(), static_cast<uint32_t>(input.size()));
    // Without the end of input sudo would wait for another password.
    ssh_channel_send_eof(channel);

    char buffer[4096];
    QElapsedTimer timer;
    timer.start();
    bool timedOut = false;

    while (!ssh_channel_is_eof(channel))
    {
        if (timer.elapsed() > timeoutMs)
        {
            timedOut = true;
            break;
        }

        const int out = ssh_channel_read_nonblocking(channel, buffer, sizeof(buffer), 0);
        if (out > 0)
            take(buffer, out);

        const int err = ssh_channel_read_nonblocking(channel, buffer, sizeof(buffer), 1);
        if (err > 0)
            take(buffer, err);

        if (out == SSH_ERROR || err == SSH_ERROR)
            break;
        if (out <= 0 && err <= 0)
            QThread::msleep(25);
        QCoreApplication::processEvents();
    }

    if (exitCode)
        *exitCode = timedOut ? -1 : SshChannel::exitStatus(channel);

    ssh_channel_close(channel);
    ssh_channel_free(channel);

    if (timedOut)
    {
        error = QObject::tr("Command timeout");
        return false;
    }
    return true;
}
