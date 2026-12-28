#ifndef SSHJUMP_H
#define SSHJUMP_H

#include <libssh/libssh.h>

#include <QString>

#include <atomic>
#include <memory>
#include <thread>

// SSH through a bastion (stage 7), the way "ssh -J" does it but without
// handing the bastion to libssh's own ProxyJump: that would check the key of
// the bastion against known_hosts instead of SshHostKey.
//
//  1. The bastion is an ordinary SshClient: its key is checked, then the
//     program signs in (certificate of Central, key, password, as chosen).
//  2. A "direct-tcpip" channel to the target is opened on it.
//  3. One end of a socket pair goes to a second SshClient (setSocket), which
//     checks the key of the target and signs in there; a thread carries the
//     bytes between the other end and the channel.
//
// The bastion session belongs to that thread from then on. Nothing is ever
// decrypted on the bastion: it sees only the encrypted second connection.
class SshJump
{
public:
    SshJump();
    ~SshJump();

    SshJump(const SshJump&) = delete;
    SshJump& operator=(const SshJump&) = delete;

    // The session of the bastion must be signed in already. Then targetSocket()
    // is the socket for the target's SshClient (setSocket).
    bool open(ssh_session bastion, const QString& targetHost, unsigned int targetPort, QString& error);
    // Keeps the owner of the bastion's session (its SshClient) until the jump is closed.
    void keep(std::shared_ptr<void> owner) { owner_ = std::move(owner); }
    socket_t targetSocket() const { return socketForTarget_; }
    void close();
    bool running() const { return running_; }

    // Two connected stream sockets (socketpair, or a loopback pair on Windows).
    static bool socketPair(socket_t sockets[2], QString& error);
    static void closeSocket(socket_t socket);

private:
    void pump();

    std::shared_ptr<void> owner_;
    ssh_session session_ = nullptr;
    ssh_channel channel_ = nullptr;
    socket_t socketForPump_ = SSH_INVALID_SOCKET;
    socket_t socketForTarget_ = SSH_INVALID_SOCKET;
    std::thread thread_;
    std::atomic<bool> running_{false};
};

#endif // SSHJUMP_H
