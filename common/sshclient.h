#ifndef SSHCLIENT_H
#define SSHCLIENT_H

#include <libssh/libssh.h>

#include <QByteArray>
#include <QString>

#include <functional>

class QWidget;

// What SshClient may ask the person at the computer.
struct SshPrompts
{
    // A password; false when the person cancelled.
    std::function<bool(const QString& question, QString& password)> password;

    // After a sign-in with a password: may the key of this computer be added on
    // the server, so that the password is not needed next time?
    std::function<bool(const QString& target)> installKey;

    // A problem that does not stop the operation, e.g. the key was not added.
    std::function<void(const QString& message)> warning;

    // Dialogs over parent.
    static SshPrompts dialogs(QWidget* parent);
};

// An SSH connection to Central or a managed server.
//
// Order of open(): the server key is checked first (SshHostKey), then the key
// of this computer is tried (SshIdentity), and only if the server does not
// accept it the password is asked for. Nothing secret is sent to a server
// whose key is not confirmed. A password stays in memory only while the
// connection is open (sudo may need it) and is overwritten afterwards.
class SshClient
{
public:
    SshClient();
    ~SshClient();

    SshClient(const SshClient&) = delete;
    SshClient& operator=(const SshClient&) = delete;

    bool open(const QString& host, unsigned int port, const QString& user, const SshPrompts& prompts, QString& error);

    // Runs a command. input is sent to its standard input, live gets the output at once.
    bool exec(const QByteArray& command, QString& output, int timeoutMs, int* exitCode, QString& error,
              const QByteArray& input = QByteArray(), const std::function<void(const QString&)>& live = nullptr);

    // Password for sudo: the one of the sign-in, or asked now. False: none.
    bool sudoPassword(QByteArray& password, QString& error);

    // Adds or removes the key of this computer in authorized_keys of the signed-in user.
    bool authorizeIdentity(QString& error);
    bool revokeIdentity(QString& error);

    bool signedInWithKey() const { return signedInWithKey_; }
    const QString& user() const { return user_; }
    QString target() const;
    ssh_session get() const { return session_; }
    QString lastError() const;

private:
    bool signInWithKey();
    bool signInWithPassword(QString& error);
    void offerKey();
    void forgetPassword();

    ssh_session session_ = nullptr;
    bool connected_ = false;
    bool signedInWithKey_ = false;
    QString host_;
    unsigned int port_ = 22;
    QString user_;
    QString password_;
    SshPrompts prompts_;
};

#endif // SSHCLIENT_H
