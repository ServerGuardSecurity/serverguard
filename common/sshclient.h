#ifndef SSHCLIENT_H
#define SSHCLIENT_H

#include "sshaccess.h"
#include "common/ssh/sshcertificate.h"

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

    // The key file did not work (problem says why): another one to try, false to
    // give up. Not set by dialogs(): the caller has to remember the new choice.
    std::function<bool(const QString& problem, QString& keyFile)> otherKeyFile;

    // Signed in with a key, but sudo wanted the password: may the server let this
    // user run sudo without one from now on? Not set by dialogs(), so Central is
    // never asked about.
    std::function<bool(const QString& user, const QString& target)> sudoWithoutPassword;

    // Dialogs over parent.
    static SshPrompts dialogs(QWidget* parent);

    // The window for choosing a private key; empty when cancelled.
    static QString chooseKeyFile(QWidget* parent, const QString& current);
};

// An SSH connection to Central or a managed server.
//
// Order of open(): the server key is checked first (SshHostKey), then the key
// of this computer is tried (SshIdentity), and only if the server does not
// accept it the password is asked for. Nothing secret is sent to a server
// whose key is not confirmed. A password stays in memory only while the
// connection is open (sudo may need it) and is overwritten afterwards.
//
// With another SshAccess::Choice only the chosen method is used: a key file is
// never replaced with a password and the other way round.
class SshClient
{
public:
    SshClient();
    ~SshClient();

    SshClient(const SshClient&) = delete;
    SshClient& operator=(const SshClient&) = delete;

    bool open(const QString& host, unsigned int port, const QString& user, const SshPrompts& prompts, QString& error,
              const SshAccess::Choice& access = {});

    // Stage 7. Before open(): a certificate of Central for a key made for this
    // connection ("ecdsa-sha2-nistp256-cert-v01@openssh.com AAAA..."), tried first; and a
    // socket that already leads to the server (the channel through a bastion,
    // see SshJump) instead of a TCP connection of its own.
    void setCertificate(const QByteArray& certificate, SshCertificate::Key key)
    {
        certificate_ = certificate;
        certificateKey_ = std::move(key);
    }
    void setSocket(socket_t socket) { socket_ = socket; }
    bool signedInWithCertificate() const { return signedInWithCertificate_; }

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
    bool signInWithCertificate();
    bool signInWithKey();
    bool signInWithKeyFile(QString keyFile, QString& error);
    bool tryKeyFile(const QString& keyFile, QString& error, bool& cancelled);
    bool signInWithPassword(QString& error);
    void offerKey();
    void forgetPassword();

    ssh_session session_ = nullptr;
    bool connected_ = false;
    bool signedInWithKey_ = false;
    bool signedInWithCertificate_ = false;
    QByteArray certificate_;
    SshCertificate::Key certificateKey_;  // made for this connection only (SshCertificate::generate)
    socket_t socket_ = SSH_INVALID_SOCKET;
    QString host_;
    unsigned int port_ = 22;
    QString user_;
    QString password_;
    SshPrompts prompts_;
};

#endif // SSHCLIENT_H
