#include "installagent.h"

#include <libssh/libssh.h>
#include <libssh/sftp.h>

#include <fcntl.h>

#include <QCoreApplication>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QThread>

namespace InstallAgent
{

namespace
{

class SshConnection
{
public:
    SshConnection()
        : session_(ssh_new())
    {
    }

    ~SshConnection()
    {
        if (!session_)
            return;

        if (connected_)
            ssh_disconnect(session_);

        ssh_free(session_);
    }

    SshConnection(const SshConnection&) = delete;
    SshConnection& operator=(const SshConnection&) = delete;

    bool open(
        const QString& host,
        unsigned int port,
        const QString& user,
        const QString& password,
        QString& error)
    {
        if (!session_)
        {
            error = "Could not initialize SSH.";
            return false;
        }

        const QByteArray hostBytes = host.toUtf8();
        const QByteArray userBytes = user.toUtf8();

        ssh_options_set(session_, SSH_OPTIONS_HOST, hostBytes.constData());
        ssh_options_set(session_, SSH_OPTIONS_USER, userBytes.constData());
        ssh_options_set(session_, SSH_OPTIONS_PORT, &port);

        if (ssh_connect(session_) != SSH_OK)
        {
            error = lastError();
            return false;
        }

        connected_ = true;

        const QByteArray passwordBytes = password.toUtf8();

        if (ssh_userauth_password(
                session_, nullptr, passwordBytes.constData()) != SSH_AUTH_SUCCESS)
        {
            error = lastError();
            return false;
        }

        return true;
    }

    ssh_session get() const
    {
        return session_;
    }

    QString lastError() const
    {
        return session_ ? QString::fromUtf8(ssh_get_error(session_))
                        : QStringLiteral("SSH session unavailable.");
    }

    bool exec(
        const QByteArray& command,
        QString& output,
        int timeoutMs,
        int* exitCode,
        QString& error)
    {
        ssh_channel channel = ssh_channel_new(session_);

        if (!channel || ssh_channel_open_session(channel) != SSH_OK)
        {
            error = "Could not open SSH command channel.";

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

            const int out = ssh_channel_read_nonblocking(
                channel, buffer, sizeof(buffer), 0);

            if (out > 0)
                output += QString::fromUtf8(buffer, out);

            const int err = ssh_channel_read_nonblocking(
                channel, buffer, sizeof(buffer), 1);

            if (err > 0)
                output += QString::fromUtf8(buffer, err);

            if (out == SSH_ERROR || err == SSH_ERROR)
                break;

            if (out <= 0 && err <= 0)
                QThread::msleep(25);

            QCoreApplication::processEvents();
        }

        if (exitCode)
            *exitCode = timedOut ? -1 : ssh_channel_get_exit_status(channel);

        ssh_channel_close(channel);
        ssh_channel_free(channel);

        if (timedOut)
        {
            error = "Command timeout";
            return false;
        }

        return true;
    }

private:
    ssh_session session_ = nullptr;
    bool connected_ = false;
};


struct SftpHandle
{
    sftp_session session;

    explicit SftpHandle(ssh_session ssh)
        : session(sftp_new(ssh))
    {
    }

    ~SftpHandle()
    {
        if (session)
            sftp_free(session);
    }

    SftpHandle(const SftpHandle&) = delete;
    SftpHandle& operator=(const SftpHandle&) = delete;

    bool init()
    {
        return session && sftp_init(session) == SSH_OK;
    }
};


bool sftpFileExists(sftp_session sftp, const QString& path)
{
    const QByteArray bytes = path.toUtf8();

    if (sftp_attributes attributes = sftp_stat(sftp, bytes.constData()))
    {
        sftp_attributes_free(attributes);
        return true;
    }

    return false;
}


bool sftpEnsureDir(
    sftp_session sftp,
    const QString& path,
    int mode,
    QString& error)
{
    const QByteArray bytes = path.toUtf8();

    if (sftp_attributes attributes = sftp_stat(sftp, bytes.constData()))
    {
        const bool isDir = attributes->type == SSH_FILEXFER_TYPE_DIRECTORY;

        sftp_attributes_free(attributes);

        if (!isDir)
        {
            error = "Remote path is not a directory: " + path;
            return false;
        }

        return true;
    }

    if (sftp_mkdir(sftp, bytes.constData(), static_cast<mode_t>(mode)) != SSH_OK)
    {
        error = "Could not create remote directory: " + path;
        return false;
    }

    return true;
}


bool sftpWrite(
    sftp_session sftp,
    const QString& remotePath,
    const QByteArray& data,
    int mode,
    QString& error)
{
    const QByteArray path = remotePath.toUtf8();

    sftp_file file = sftp_open(
        sftp,
        path.constData(),
        O_WRONLY | O_CREAT | O_TRUNC,
        static_cast<mode_t>(mode));

    if (!file)
    {
        error = "Could not open remote file: " + remotePath;
        return false;
    }

    qint64 offset = 0;

    while (offset < data.size())
    {
        const ssize_t written = sftp_write(
            file,
            data.constData() + offset,
            static_cast<size_t>(data.size() - offset));

        if (written <= 0)
        {
            sftp_close(file);
            error = "Could not upload remote file: " + remotePath;
            return false;
        }

        offset += written;
    }

    sftp_close(file);
    return true;
}


bool sftpContentEquals(
    sftp_session sftp,
    const QString& remotePath,
    const QByteArray& expected)
{
    const QByteArray path = remotePath.toUtf8();

    sftp_file file = sftp_open(sftp, path.constData(), O_RDONLY, 0);

    if (!file)
        return false;

    QByteArray actual;
    char buffer[4096];
    int bytes = 0;

    while ((bytes = static_cast<int>(
                sftp_read(file, buffer, sizeof(buffer)))) > 0)
    {
        actual.append(buffer, bytes);
    }

    sftp_close(file);

    return actual == expected;
}


struct RemoteFile
{
    QString path;
    QByteArray data;
    int mode;
};


struct RemoteStep
{
    QString name;
    QByteArray command;
    bool informational;   // a non-zero exit code is not fatal
};


QString findLocalAgent()
{
    const QStringList candidates = {
        "D:/Server/installer/serverguard_agent.py",
        "D:/Server/serverguard_agent.py",
        QCoreApplication::applicationDirPath() + "/serverguard_agent.py",
        QDir::current().filePath("serverguard_agent.py"),
        QCoreApplication::applicationDirPath() + "/../../serverguard_agent.py"
    };

    for (const QString& candidate : candidates)
    {
        if (QFileInfo(candidate).isFile())
            return candidate;
    }

    return {};
}

const char *kRemoteAgentPath  = "/usr/local/lib/serverguard_agent.py";
const char *kRemoteConfigDir  = "/etc/serverguard-agent";
const char *kRemoteConfigPath = "/etc/serverguard-agent/config.json";
const char *kRemoteUnitPath   = "/etc/systemd/system/serverguard-agent.service";

} // namespace


bool install(
    const QString& host,
    unsigned int port,
    const QString& user,
    const QString& password,
    const QString& enrollmentToken,
    const QString& apiBaseUrl,
    QString& output,
    QString& errorMessage,
    std::function<void(const QString&)> progressCallback)
{
    auto report = [&](const QString& message)
    {
        if (progressCallback)
            progressCallback(message);
    };

    const QString localAgentPath = findLocalAgent();

    if (localAgentPath.isEmpty())
    {
        errorMessage =
            "serverguard_agent.py was not found in the configured locations.";

        return false;
    }

    report("[2/5] Reading agent source...");

    QFile source(localAgentPath);

    if (!source.open(QIODevice::ReadOnly))
    {
        errorMessage = "Could not read agent source: " + localAgentPath;
        return false;
    }

    const QByteArray agentSource = source.readAll();
    source.close();

    report("[3/5] Preparing configuration and systemd unit...");

    // On a reinstall the agent has already exchanged its one-time enrollment
    // token for an agent token and removed the enrollment token from its
    // config. If no new enrollment token is supplied, keep the existing
    // remote config instead of overwriting it with an empty/stale one.
    const bool writeConfig = !enrollmentToken.isEmpty();

    const QJsonObject config{
        {"central_api_url", apiBaseUrl},
        {"enrollment_token", enrollmentToken},
        {"interval_seconds", 5},
        {"tls_verify", false}
    };

    QList<RemoteFile> files = {
        {
            kRemoteAgentPath,
            agentSource,
            0755
        },
        {
            kRemoteUnitPath,
            "[Unit]\n"
            "Description=ServerGuard telemetry agent\n"
            "After=network-online.target\n"
            "Wants=network-online.target\n\n"
            "[Service]\n"
            "Type=simple\n"
            "ExecStart=/usr/bin/python3 /usr/local/lib/serverguard_agent.py\n"
            "Restart=always\n"
            "RestartSec=5\n"
            "User=root\n"
            "NoNewPrivileges=true\n\n"
            "[Install]\n"
            "WantedBy=multi-user.target\n",
            0644
        }
    };

    if (writeConfig)
    {
        files.append({
            kRemoteConfigPath,
            QJsonDocument(config).toJson(QJsonDocument::Compact) + '\n',
            0600
        });
    }

    SshConnection ssh;

    if (!ssh.open(host, port, user, password, errorMessage))
        return false;

    report("[4/5] Uploading agent and configuration via SFTP...");

    SftpHandle sftp(ssh.get());

    if (!sftp.init())
    {
        errorMessage = "Could not initialize SFTP.";
        return false;
    }

    if (!sftpEnsureDir(
            sftp.session, kRemoteConfigDir, 0750, errorMessage))
    {
        return false;
    }

    if (!writeConfig
        && !sftpFileExists(sftp.session, kRemoteConfigPath))
    {
        errorMessage =
            "No enrollment token was provided and the server has no existing "
            "agent config. Create a new enrollment token and try again.";

        return false;
    }

    for (const RemoteFile& file : files)
    {
        if (!sftpWrite(
                sftp.session, file.path, file.data, file.mode, errorMessage))
        {
            return false;
        }
    }

    report("Verifying uploaded files...");

    for (const RemoteFile& file : files)
    {
        if (!sftpContentEquals(sftp.session, file.path, file.data))
        {
            errorMessage = "Verify failed: content mismatch for " + file.path;
            return false;
        }
    }

    report("[5/5] Installing and restarting systemd service...");

    // "restart" (not "start"): "start" is a no-op for an already running
    // service, so a reinstall would keep running the old agent code.
    const QList<RemoteStep> steps = {
        {"daemon-reload",
         "systemctl daemon-reload 2>&1",
         false},

        {"enable",
         "systemctl --no-pager enable serverguard-agent.service 2>&1",
         false},

        {"restart",
         "systemctl --no-pager restart serverguard-agent.service 2>&1",
         false},

        {"status",
         "systemctl --no-pager status serverguard-agent.service 2>&1",
         true},

        // Give the agent a few seconds to enroll and send the first
        // telemetry, then show what it logged.
        {"agent log",
         "sleep 6; journalctl -u serverguard-agent -n 15 --no-pager 2>&1",
         true}
    };

    QString log =
        QString("Source: %1\nRemote: %2\n")
            .arg(localAgentPath, QString::fromLatin1(kRemoteAgentPath));

    if (!writeConfig)
        log += "Config: existing remote config kept (no new enrollment token).\n";

    for (const RemoteStep& step : steps)
    {
        QString stepOutput;
        int exitCode = 0;

        if (!ssh.exec(step.command, stepOutput, 60000, &exitCode, errorMessage))
        {
            errorMessage =
                QString("systemctl %1 failed: %2")
                    .arg(step.name, errorMessage);

            return false;
        }

        log += "\n--- " + step.name + " ---\n" + stepOutput;

        if (exitCode != 0 && !step.informational)
        {
            errorMessage =
                QString("systemctl %1 failed (exit code %2):\n%3")
                    .arg(step.name)
                    .arg(exitCode)
                    .arg(stepOutput);

            return false;
        }
    }

    output = log;
    return true;
}

} // namespace InstallAgent