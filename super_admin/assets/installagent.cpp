#include "installagent.h"

#include "common/installerpath.h"
#include "common/sshchannel.h"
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
#include <QObject>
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
            error = QObject::tr("Could not initialize SSH.");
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
                        : QObject::tr("SSH session unavailable.");
    }

    bool exec(
        const QByteArray& command,
        QString& output,
        int timeoutMs,
        int* exitCode,
        QString& error,
        const QByteArray& input = QByteArray(),
        const std::function<void(const QString&)>& live = nullptr)
    {
        const auto take = [&](const char *data, int size)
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
                take(buffer, out);

            const int err = ssh_channel_read_nonblocking(
                channel, buffer, sizeof(buffer), 1);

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
            error = QObject::tr("Remote path is not a directory: ") + path;
            return false;
        }

        return true;
    }

    if (sftp_mkdir(sftp, bytes.constData(), static_cast<mode_t>(mode)) != SSH_OK)
    {
        error = QObject::tr("Could not create remote directory: ") + path;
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
        error = QObject::tr("Could not open remote file: ") + remotePath;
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
            error = QObject::tr("Could not upload remote file: ") + remotePath;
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
install -d -m 0755 /usr/local/lib/sg_agent
cp -R "$stage/sg_agent/." /usr/local/lib/sg_agent/
chown -R root:root /usr/local/lib/sg_agent
chmod -R u=rwX,go=rX /usr/local/lib/sg_agent
install -o root -g root -m 0755 "$stage/serverguard_agent.py" /usr/local/lib/serverguard_agent.py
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
bool collectAgentPackage(
    const QString& localAgentPath,
    QStringList& remoteDirs,
    QList<RemoteFile>& files,
    QString& error)
{
    const QDir package(
        QFileInfo(localAgentPath).absoluteDir().filePath("sg_agent"));

    if (!package.exists("__init__.py"))
    {
        error = QObject::tr("Agent package was not found: ") + package.path();
        return false;
    }

    const QString remoteRoot = QStringLiteral("sg_agent");

    remoteDirs.append(remoteRoot);

    QDirIterator iterator(
        package.path(),
        {"*.py"},
        QDir::Files,
        QDirIterator::Subdirectories);

    while (iterator.hasNext())
    {
        const QString localPath = iterator.next();
        const QString relativePath = package.relativeFilePath(localPath);

        QFile file(localPath);

        if (!file.open(QIODevice::ReadOnly))
        {
            error = QObject::tr("Could not read agent source: ") + localPath;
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

// Runs commands as root, whoever has signed in. They must not contain single quotes.
class RootShell
{
public:
    RootShell(SshConnection& ssh, const QString& user, const QString& password)
        : ssh_(ssh), user_(user), password_(password)
    {
    }

    bool init(QString& error)
    {
        QString id;

        if (!ssh_.exec("id -u", id, 15000, nullptr, error))
            return false;

        isRoot_ = id.trimmed() == "0";

        QString output;
        int exitCode = 0;

        if (!exec("true", output, 30000, &exitCode, error))
            return false;

        if (exitCode != 0)
        {
            error =
                QObject::tr("The user %1 cannot run commands through sudo, and the installation needs root rights.\nAdd "
                            "the user to the sudo group (usermod -aG sudo %1) or use another user.\n\n%2")
                    .arg(user_, output.trimmed());

            return false;
        }

        return true;
    }

    bool exec(const QByteArray& command, QString& output, int timeoutMs, int* exitCode, QString& error,
              const std::function<void(const QString&)>& live = nullptr)
    {
        if (isRoot_)
            return ssh_.exec(command, output, timeoutMs, exitCode, error, QByteArray(), live);

        // sudo reads the password from its input, so it is not visible in the
        // process list. It is ignored when sudo does not need a password.
        return ssh_.exec("sudo -S sh -c '" + command + "'", output, timeoutMs,
                         exitCode, error, password_.toUtf8() + '\n', live);
    }

private:
    SshConnection& ssh_;
    QString user_;
    QString password_;
    bool isRoot_ = false;
};


// A directory readable only by the SSH user, removed at the end.
class Stage
{
public:
    explicit Stage(SshConnection& ssh) : ssh_(ssh) {}

    ~Stage()
    {
        QString output;
        QString error;

        if (!path.isEmpty())
            ssh_.exec("rm -rf " + path.toUtf8(), output, 15000, nullptr, error);
    }

    Stage(const Stage&) = delete;
    Stage& operator=(const Stage&) = delete;

    bool create(QString& error)
    {
        QString output;
        int exitCode = 0;

        if (!ssh_.exec("mktemp -d /tmp/serverguard-install.XXXXXXXX", output, 15000, &exitCode, error))
            return false;

        output = output.trimmed();

        if (exitCode != 0 || !output.startsWith("/tmp/serverguard-install.") || output.contains('\n'))
        {
            error = QObject::tr("Could not create a temporary directory: ") + output;
            return false;
        }

        path = output;
        return true;
    }

    // Directories are listed parents first. Every file is read back and compared.
    bool upload(const QStringList& directories, const QList<RemoteFile>& files, QString& error)
    {
        SftpHandle sftp(ssh_.get());

        if (!sftp.init())
        {
            error = QObject::tr("Could not initialize SFTP.");
            return false;
        }

        for (const QString& directory : directories)
            if (!sftpEnsureDir(sftp.session, path + '/' + directory, 0755, error))
                return false;

        for (const RemoteFile& file : files)
        {
            const QString target = path + '/' + file.path;

            if (!sftpWrite(sftp.session, target, file.data, file.mode, error))
                return false;

            if (!sftpContentEquals(sftp.session, target, file.data))
            {
                error = QObject::tr("Verify failed: content mismatch for ") + target;
                return false;
            }

            QCoreApplication::processEvents();
        }

        return true;
    }

    QString path;

private:
    SshConnection& ssh_;
};


// The same steps as by hand, see "Обновление до 1.6.0" in README.md. Everything before
// the migration leaves the running Central alone.
const char *kUpdateCentralScript = R"sh(set -e
umask 022
stage=$(dirname "$0")
base=/opt/serverguard/installer
live=$base/fastapi
source=$base/fastapi_src
previous=$base/fastapi.previous
python=$live/.venv/bin/python
if [ ! -x "$python" ] || [ ! -f "$live/auth_api.py" ]; then
    echo @0@
    exit 1
fi

echo @1@
rm -rf "$source.new"
cp -R "$stage/fastapi" "$source.new"
chown -R root:root "$source.new"
chmod -R u=rwX,go=rX "$source.new"
rm -rf "$source"
mv "$source.new" "$source"
cd "$source"

echo @2@
"$python" -B -c "import setup_https; print(*setup_https.PYTHON_PACKAGES, sep=chr(10))" > "$stage/packages"
"$python" -m pip install -q --disable-pip-version-check -r "$stage/packages"

echo @3@
"$python" -B migrate.py --check

echo @4@
rm -rf "$previous"
mkdir -m 0700 "$previous"
tar -C "$live" --exclude=./.venv -cf - . | tar -C "$previous" -xf -
"$python" -B migrate.py > "$stage/migration" 2>&1 || { cat "$stage/migration"; exit 1; }
cat "$stage/migration"

echo @5@
if python3 -B setup_https.py; then
    echo @6@
    exit 0
fi
if grep -q "already up to date" "$stage/migration"; then
    echo @7@
    cp -R "$previous/." "$live/"
    systemctl restart serverguard-auth-api
else
    echo @8@
    echo @9@ "$previous"
fi
exit 1
)sh";

// The script with its messages (@0@, @1@...) in the language of the program.
QByteArray updateCentralScript()
{
    const QStringList messages = {
        QObject::tr("ServerGuard Central is not installed on this server."),
        QObject::tr("[1/5] Files"),
        QObject::tr("[2/5] Python libraries"),
        QObject::tr("[3/5] Trial run on the real database, nothing is saved"),
        QObject::tr("[4/5] Database copy and migration"),
        QObject::tr("[5/5] New version of Central"),
        QObject::tr("Central is updated."),
        QObject::tr("The new version did not work. Restoring the previous one."),
        QObject::tr("The new version did not work, and the database has already been changed, so the previous one was not restored."),
        QObject::tr("The database copy is shown above (Backup), the previous program:")};

    QByteArray script(kUpdateCentralScript);
    for (qsizetype i = 0; i < messages.size(); ++i)
    {
        // Runs as root: a translation must stay plain text for the shell.
        const QString quoted = '\'' + QString(messages.at(i)).replace('\'', QStringLiteral("'\\''")) + '\'';
        script.replace('@' + QByteArray::number(i) + '@', quoted.toUtf8());
    }
    return script;
}

} // namespace


bool updateCentral(
    const QString& host,
    unsigned int port,
    const QString& user,
    const QString& password,
    QString& errorMessage,
    std::function<void(const QString&)> live)
{
    const QDir root(findInstallerRoot() + "/fastapi");

    if (!root.exists("auth_api.py"))
    {
        errorMessage = QObject::tr("auth_api.py was not found in ") + QDir::toNativeSeparators(root.path());
        return false;
    }

    QStringList directories{"fastapi"};
    QList<RemoteFile> files{{"update.sh", updateCentralScript(), 0600}};
    QDirIterator iterator(root.path(), QDir::Files, QDirIterator::Subdirectories);

    while (iterator.hasNext())
    {
        const QString path = iterator.next(), relative = root.relativeFilePath(path);
        const QStringList parts = relative.split('/');

        if (parts.contains("__pycache__") || parts.contains(".venv"))
            continue;

        QString directory = "fastapi";

        for (qsizetype i = 0; i + 1 < parts.size(); ++i)
        {
            directory += '/' + parts.at(i);

            if (!directories.contains(directory))
                directories.append(directory);
        }

        QFile file(path);

        if (!file.open(QIODevice::ReadOnly))
        {
            errorMessage = QObject::tr("Could not read ") + path;
            return false;
        }

        files.append({"fastapi/" + relative, file.readAll(), 0644});
    }

    SshConnection ssh;

    if (!ssh.open(host, port, user, password, errorMessage))
        return false;

    RootShell root_(ssh, user, password);
    Stage stage(ssh);

    if (!root_.init(errorMessage) || !stage.create(errorMessage) || !stage.upload(directories, files, errorMessage))
        return false;

    QString output;
    int exitCode = 0;

    if (!root_.exec("sh " + stage.path.toUtf8() + "/update.sh 2>&1", output, 60 * 60 * 1000, &exitCode, errorMessage, live))
        return false;

    if (exitCode != 0)
    {
        errorMessage = QObject::tr("Central was not updated (code %1). The reason is shown above.").arg(exitCode);
        return false;
    }

    return true;
}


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
            QObject::tr("serverguard_agent.py was not found in ") + QDir::toNativeSeparators(findInstallerRoot());

        return false;
    }

    report("[2/5] Reading agent source...");

    QFile source(localAgentPath);

    if (!source.open(QIODevice::ReadOnly))
    {
        errorMessage = QObject::tr("Could not read agent source: ") + localAgentPath;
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
        errorMessage = QObject::tr("The certificate of Central is unknown: the agent could not verify it.");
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

    RootShell root(ssh, user, password);

    if (!root.init(errorMessage))
        return false;

    if (!writeConfig)
    {
        QString ignored;
        int exitCode = 0;

        if (!root.exec(QByteArray("test -f ") + kRemoteConfigPath, ignored, 30000, &exitCode, errorMessage))
            return false;

        if (exitCode != 0)
        {
            errorMessage =
                QObject::tr("No enrollment token was provided and the server has no existing agent config. Create a new "
                            "enrollment token and try again.");

            return false;
        }
    }

    report("[4/5] Uploading agent and configuration via SFTP...");

    // Readable only by the SSH user: the upload contains the enrollment token.
    Stage stage(ssh);

    QString installOutput;
    int installCode = 0;

    const bool placed =
        stage.create(errorMessage)
        && stage.upload(packageDirs, files, errorMessage)
        && root.exec("sh " + stage.path.toUtf8() + "/install.sh 2>&1",
                     installOutput, 60000, &installCode, errorMessage);

    if (!placed)
        return false;

    if (installCode != 0)
    {
        errorMessage = QObject::tr("Could not install the agent files (exit code %1):\n%2")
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
        {QObject::tr("agent log"),
         "sleep 6; journalctl -u serverguard-agent -n 15 --no-pager 2>&1",
         true}
    };

    QString log =
        QObject::tr("Source: %1\nRemote: %2\n")
            .arg(localAgentPath, QString::fromLatin1(kRemoteAgentPath));

    if (!writeConfig)
        log += QObject::tr("Config: existing remote config kept (no new enrollment token).\n");

    for (const RemoteStep& step : steps)
    {
        QString stepOutput;
        int exitCode = 0;

        if (!root.exec(step.command, stepOutput, 60000, &exitCode, errorMessage))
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