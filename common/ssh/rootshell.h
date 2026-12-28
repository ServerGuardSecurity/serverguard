#ifndef ROOTSHELL_H
#define ROOTSHELL_H

// Moved unchanged from super_admin/assets/installagent.cpp (stage 7): the
// agent installer and the SSH certificate setup both run commands as root.

#include "common/sshaccess.h"
#include "common/sshclient.h"

#include <QByteArray>
#include <QObject>
#include <QString>

#include <functional>

// Runs commands as root, whoever has signed in. They must not contain single quotes.
class RootShell
{
public:
    explicit RootShell(SshClient& ssh) : ssh_(ssh) {}

    ~RootShell()
    {
        password_.fill('\0');
    }

    RootShell(const RootShell&) = delete;
    RootShell& operator=(const RootShell&) = delete;

    bool init(QString& error)
    {
        QString id;

        if (!ssh_.exec("id -u", id, 15000, nullptr, error))
            return false;

        if (id.trimmed() == "0")
        {
            mode_ = Mode::Root;
            return true;
        }

        // Signed in with the key: the password is asked only if sudo needs one.
        QString output;
        int exitCode = 0;

        if (!ssh_.exec("sudo -n true", output, 30000, &exitCode, error))
            return false;

        if (exitCode == 0)
        {
            mode_ = Mode::SudoWithoutPassword;
            return true;
        }

        mode_ = Mode::SudoWithPassword;

        if (!ssh_.sudoPassword(password_, error))
            return false;

        output.clear();

        if (!exec("true", output, 30000, &exitCode, error))
            return false;

        if (exitCode != 0)
        {
            error =
                QObject::tr("The user %1 cannot run commands through sudo, and the installation needs root rights.\nAdd "
                            "the user to the sudo group (usermod -aG sudo %1) or use another user.\n\n%2")
                    .arg(ssh_.user(), output.trimmed());

            return false;
        }

        return true;
    }

    bool usesPassword() const { return mode_ == Mode::SudoWithPassword; }

    // From now on the user of this connection runs sudo without a password.
    bool allowWithoutPassword(QString& error)
    {
        const QByteArray command = SshAccess::allowSudoCommand(ssh_.user());

        if (command.isEmpty())
        {
            error = QObject::tr("The user name %1 has unusual characters.").arg(ssh_.user());
            return false;
        }

        QString output;
        int exitCode = 0;

        if (!exec(command + " 2>&1", output, 30000, &exitCode, error))
            return false;

        if (exitCode != 0)
        {
            error = output.trimmed();
            return false;
        }

        // -k: without what sudo remembers from the password just given.
        output.clear();

        if (!ssh_.exec("sudo -k -n true", output, 30000, &exitCode, error))
            return false;

        if (exitCode != 0)
        {
            // Another rule of the server is stronger: leave nothing behind.
            QString ignored;
            exec(SshAccess::forbidSudoCommand(ssh_.user()), ignored, 30000, nullptr, error);
            error = QObject::tr("The sudo rules of the server still ask for a password.");
            return false;
        }

        mode_ = Mode::SudoWithoutPassword;
        return true;
    }

    bool exec(const QByteArray& command, QString& output, int timeoutMs, int* exitCode, QString& error,
              const std::function<void(const QString&)>& live = nullptr)
    {
        switch (mode_)
        {
        case Mode::Root:
            return ssh_.exec(command, output, timeoutMs, exitCode, error, QByteArray(), live);
        case Mode::SudoWithoutPassword:
            return ssh_.exec("sudo -n sh -c '" + command + "'", output, timeoutMs, exitCode, error, QByteArray(), live);
        case Mode::SudoWithPassword:
            break;
        }

        // sudo reads the password from its input, so it is not visible in the
        // process list.
        return ssh_.exec("sudo -S -p '' sh -c '" + command + "'", output, timeoutMs,
                         exitCode, error, password_ + '\n', live);
    }

private:
    enum class Mode
    {
        Root,
        SudoWithoutPassword,
        SudoWithPassword
    };

    SshClient& ssh_;
    QByteArray password_;
    Mode mode_ = Mode::SudoWithPassword;
};

#endif // ROOTSHELL_H
