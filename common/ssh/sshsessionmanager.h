#ifndef SSHSESSIONMANAGER_H
#define SSHSESSIONMANAGER_H

#include "common/apiclient.h"

#include <QDateTime>
#include <QJsonObject>
#include <QObject>
#include <QPointer>
#include <QString>

#include <libssh/libssh.h>

#include <functional>
#include <memory>

class QTabWidget;
class QWidget;

// SSH terminals of the Desktop (stage 6).
//
// 1. Central is asked whether the session may start (POST /api/v1/ssh/sessions):
//    ssh.connect on the server, ssh.connect.privileged for root. It answers with
//    the address and the end of the access; nothing secret goes either way.
// 2. The program connects to the server itself, the way it always does
//    (SshClient: key of the host checked first, then the key of this computer
//    or the chosen method). No SSH traffic passes Central or the relay.
// 3. Every minute Central is asked again (heartbeat). A session whose access
//    ended, that an administrator terminated or whose time is over is closed,
//    and the end is reported with the bytes sent and received.
class SshSessionManager : public QObject
{
public:
    SshSessionManager(ApiClient* api, QWidget* window);
    ~SshSessionManager() override;

    struct Target
    {
        QString serverId;  // public id
        QString name;
        QString defaultUser;
    };

    // Asks for the login, asks Central, connects and opens a tab of the terminal window.
    void open(const Target& target);
    // Stage 7: makes sshd of the server trust certificates of Central for these
    // login users (needs root there, through sudo). Asks before it changes anything.
    void prepareServer(const Target& target);
    // Stage 9: runs an operation Central allowed (POST /servers/{id}/operations
    // answered with this run): connects like a terminal, with a certificate whose
    // force-command is the command of the run if Central has a CA, runs it and
    // reports the result. done gets the exit code and the output.
    void runOperation(const QJsonObject& run, const std::function<void(int exitCode, const QString& output)>& done);
    int openSessions() const;
    QWidget* terminalWindow() const;

    // Why a session ended, in words.
    static QString endText(const QString& reason);
    static constexpr int WarnBeforeEndSeconds = 300;

    // Two connections through a bastion, or one direct: what a tab or a setup needs.
    struct Connection;
    // The keys made for one session (one per hop), only in memory.
    struct SessionKeys;
    static QString fingerprintOf(ssh_session session);

private:
    class Tab;
    using Ready = std::function<void(const QJsonObject& session, const QJsonObject& certificates,
                                     const std::shared_ptr<SessionKeys>& keys)>;
    void requestSession(const Target& target, const QString& login, const Ready& ready);
    void start(const QJsonObject& session, const QJsonObject& certificates, const std::shared_ptr<SessionKeys>& keys);
    bool connect(const QJsonObject& session, const QJsonObject& certificates, SessionKeys* keys, Connection& connection,
                 QString& error);
    void ensureWindow();

    ApiClient* api_;
    QPointer<QWidget> parentWindow_;
    QPointer<QWidget> window_;
    QTabWidget* tabs_ = nullptr;
};

#endif // SSHSESSIONMANAGER_H
