#include "installagent.h"

#include "common/installerpath.h"
#include "common/sshhostkey.h"

#include <libssh/libssh.h>
#include <libssh/sftp.h>

#include <fcntl.h>

#include <QCoreApplication>
#include <QDir>
#include <QDirIterator>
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

        if (!SshHostKey::connectVerified(session_, host, port, error))
            return false;

        connected_ = true;

        QByteArray passwordBytes = password.toUtf8();
        const int authenticated =
            ssh_userauth_password(session_, nullptr, passwordBytes.constData());
        passwordBytes.fill('\0');

        if (authenticated != SSH_AUTH_SUCCESS)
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
        QString& error,
        const QByteArray& input = QByteArray())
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

        if (!input.isEmpty())
            ssh_channel_write(
                channel, input.constData(), static_cast<uint32_t>(input.size()));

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
    // This code will run as root on the server, so it is taken only from the
    // installer directory of the program.
    const QString path = findInstallerRoot() + "/serverguard_agent.py";
    return QFileInfo(path).isFile() ? path : QString();
}

const char *kRemoteAgentPath  = "/usr/local/lib/serverguard_agent.py";
const char *kRemoteConfigPath = "/etc/serverguard-agent/config.json";

// The files are uploaded to a temporary directory of the SSH user and put in
// place by this script as root, so the SSH user does not have to be root.
// Everything must end up owned by root: the service runs this code as root.
const char *kInstallScript = R"sh(set -e
umask 022
stage=$(dirname "$0")
# Refuses an agent older than the installed one, keeps the former one for going back.
python3 -B "$stage/agent_updater/serverguard_agent_updater.py" install --from "$stage"
install -d -m 0750 /etc/serverguard-agent
chown -R root:root /etc/serverguard-agent
if [ -f "$stage/config.json" ]; then
    install -o root -g root -m 0600 "$stage/config.json" /etc/serverguard-agent/config.json
fi
install -o root -g root -m 0644 "$stage/serverguard-agent.service" /etc/systemd/system/serverguard-agent.service
)sh";


// Collects the agent package (core and modules) that must lie next to
// serverguard_agent.py. New module files are picked up automatically.
// Directories are listed parents first. Paths are relative to the upload
// directory.
bool collectDirectory(
    const QString& localDirectory,
    const QString& remoteRoot,
    QStringList& remoteDirs,
    QList<RemoteFile>& files,
    QString& error);

bool collectAgentPackage(
    const QString& localAgentPath,
    QStringList& remoteDirs,
    QList<RemoteFile>& files,
    QString& error)
{
    // The agent, the program that installs and updates it, and the check of signatures.
    for (const QString& name : {QStringLiteral("sg_agent"), QStringLiteral("agent_updater"), QStringLiteral("sg_trust")})
        if (!collectDirectory(QFileInfo(localAgentPath).absoluteDir().filePath(name), name, remoteDirs, files, error))
            return false;
    return true;
}

bool collectDirectory(
    const QString& localDirectory,
    const QString& remoteRoot,
    QStringList& remoteDirs,
    QList<RemoteFile>& files,
    QString& error)
{
    const QDir package(localDirectory);

    if (!package.exists())
    {
        error = "Agent package was not found: " + package.path();
        return false;
    }

    remoteDirs.append(remoteRoot);

    QDirIterator iterator(
        package.path(),
        {"*.py", "*.json", "*.service", "*.path"},
        QDir::Files,
        QDirIterator::Subdirectories);

    while (iterator.hasNext())
    {
        const QString localPath = iterator.next();
        const QString relativePath = package.relativeFilePath(localPath);

        QFile file(localPath);

        if (!file.open(QIODevice::ReadOnly))
        {
            error = "Could not read agent source: " + localPath;
            return false;
        }

        files.append({remoteRoot + '/' + relativePath, file.readAll(), 0644});

        QString remoteDir = remoteRoot;
        const QStringList parts = relativePath.split('/');

        for (qsizetype i = 0; i + 1 < parts.size(); ++i)
        {
            remoteDir += '/' + parts.at(i);

            if (!remoteDirs.contains(remoteDir))
                remoteDirs.append(remoteDir);
        }
    }

    return true;
}

} // namespace


bool install(
    const QString& host,
    unsigned int port,
    const QString& user,
    const QString& password,
    const QString& enrollmentToken,
    const QString& apiBaseUrl,
    const QStringList& certificateFingerprints,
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
            "serverguard_agent.py was not found in " + QDir::toNativeSeparators(findInstallerRoot());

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

    if (certificateFingerprints.isEmpty())
    {
        errorMessage = "The certificate of Central is unknown: the agent could not verify it.";
        return false;
    }

    // The agent runs as root, so it talks only to the Central whose
    // certificate this program trusts.
    QJsonObject config{
        {"central_api_url", apiBaseUrl},
        {"enrollment_token", enrollmentToken},
        {"interval_seconds", 5},
        {"certificate_sha256", certificateFingerprints.first().toLower()}
    };

    if (certificateFingerprints.size() > 1)
        config.insert("certificate_sha256_next", certificateFingerprints.at(1).toLower());

    QList<RemoteFile> files = {
        {
            "serverguard_agent.py",
            agentSource,
            0755
        },
        {
            "serverguard-agent.service",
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
        },
        {
            "install.sh",
            kInstallScript,
            0600
        }
    };

    QStringList packageDirs;

    if (!collectAgentPackage(localAgentPath, packageDirs, files, errorMessage))
        return false;

    if (writeConfig)
    {
        files.append({
            "config.json",
            QJsonDocument(config).toJson(QJsonDocument::Compact) + '\n',
            0600
        });
    }

    SshConnection ssh;

    if (!ssh.open(host, port, user, password, errorMessage))
        return false;

    QString idOutput;

    if (!ssh.exec("id -u", idOutput, 15000, nullptr, errorMessage))
        return false;

    const bool isRoot = idOutput.trimmed() == "0";

    // Commands must not contain single quotes.
    auto execAsRoot = [&](const QByteArray& command, QString& commandOutput,
                          int timeoutMs, int* exitCode)
    {
        if (isRoot)
            return ssh.exec(command, commandOutput, timeoutMs, exitCode, errorMessage);

        // sudo reads the password from its input, so it is not visible in the
        // process list. It is ignored when sudo does not need a password.
        return ssh.exec("sudo -S sh -c '" + command + "'", commandOutput, timeoutMs,
                        exitCode, errorMessage, password.toUtf8() + '\n');
    };

    QString checkOutput;
    int checkCode = 0;

    if (!execAsRoot("true", checkOutput, 30000, &checkCode))
        return false;

    if (checkCode != 0)
    {
        errorMessage =
            QString("Пользователь %1 не может выполнять команды через sudo, а "
                    "для установки агента нужны права root.\n"
                    "Добавьте его в группу sudo (usermod -aG sudo %1) или "
                    "укажите другого пользователя.\n\n%2")
                .arg(user, checkOutput.trimmed());

        return false;
    }

    if (!writeConfig)
    {
        QString ignored;
        int exitCode = 0;

        if (!execAsRoot(QByteArray("test -f ") + kRemoteConfigPath, ignored, 30000, &exitCode))
            return false;

        if (exitCode != 0)
        {
            errorMessage =
                "No enrollment token was provided and the server has no existing "
                "agent config. Create a new enrollment token and try again.";

            return false;
        }
    }

    report("[4/5] Uploading agent and configuration via SFTP...");

    QString stage;
    int stageCode = 0;

    // Readable only by the SSH user: the upload contains the enrollment token.
    if (!ssh.exec("mktemp -d /tmp/serverguard-agent.XXXXXXXX", stage, 15000,
                  &stageCode, errorMessage))
    {
        return false;
    }

    stage = stage.trimmed();

    if (stageCode != 0 || !stage.startsWith("/tmp/serverguard-agent.")
        || stage.contains('\n'))
    {
        errorMessage = "Could not create a temporary directory: " + stage;
        return false;
    }

    auto upload = [&]()
    {
        SftpHandle sftp(ssh.get());

        if (!sftp.init())
        {
            errorMessage = "Could not initialize SFTP.";
            return false;
        }

        for (const QString& directory : std::as_const(packageDirs))
        {
            if (!sftpEnsureDir(sftp.session, stage + '/' + directory, 0755, errorMessage))
                return false;
        }

        for (const RemoteFile& file : std::as_const(files))
        {
            const QString path = stage + '/' + file.path;

            if (!sftpWrite(sftp.session, path, file.data, file.mode, errorMessage))
                return false;

            if (!sftpContentEquals(sftp.session, path, file.data))
            {
                errorMessage = "Verify failed: content mismatch for " + path;
                return false;
            }
        }

        return true;
    };

    QString installOutput;
    int installCode = 0;

    const bool placed =
        upload()
        && execAsRoot("sh " + stage.toUtf8() + "/install.sh 2>&1",
                      installOutput, 60000, &installCode);

    {
        QString ignoredOutput;
        QString ignoredError;
        ssh.exec("rm -rf " + stage.toUtf8(), ignoredOutput, 15000, nullptr, ignoredError);
    }

    if (!placed)
        return false;

    if (installCode != 0)
    {
        errorMessage = QString("Could not install the agent files (exit code %1):\n%2")
                           .arg(installCode)
                           .arg(installOutput.trimmed());

        return false;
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

        if (!execAsRoot(step.command, stepOutput, 60000, &exitCode))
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