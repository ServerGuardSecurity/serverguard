#include "sshjump.h"

#include <QObject>

#include <chrono>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace
{

bool wouldBlock()
{
#ifdef _WIN32
    return WSAGetLastError() == WSAEWOULDBLOCK;
#else
    return errno == EAGAIN || errno == EWOULDBLOCK;
#endif
}

void makeNonBlocking(socket_t socket)
{
#ifdef _WIN32
    u_long on = 1;
    ioctlsocket(socket, FIONBIO, &on);
#else
    fcntl(socket, F_SETFL, fcntl(socket, F_GETFL, 0) | O_NONBLOCK);
#endif
}

// Waits until the socket or the session has something, at most a few milliseconds.
void waitForData(socket_t first, socket_t second)
{
#ifdef _WIN32
    fd_set readable;
    FD_ZERO(&readable);
    FD_SET(first, &readable);
    if (second != SSH_INVALID_SOCKET)
        FD_SET(second, &readable);
    timeval timeout{0, 5000};
    select(0, &readable, nullptr, nullptr, &timeout);
#else
    pollfd items[2] = {{first, POLLIN, 0}, {second, POLLIN, 0}};
    poll(items, second == SSH_INVALID_SOCKET ? 1 : 2, 5);
#endif
}

}

SshJump::SshJump() = default;

SshJump::~SshJump()
{
    close();
}

void SshJump::closeSocket(socket_t socket)
{
    if (socket == SSH_INVALID_SOCKET)
        return;
#ifdef _WIN32
    closesocket(socket);
#else
    ::close(socket);
#endif
}

bool SshJump::socketPair(socket_t sockets[2], QString& error)
{
#ifdef _WIN32
    // No socketpair() on Windows: a pair over the loopback, accepted only from ourselves.
    SOCKET listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int length = sizeof(address);
    if (listener == INVALID_SOCKET || bind(listener, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0
        || getsockname(listener, reinterpret_cast<sockaddr*>(&address), &length) != 0 || listen(listener, 1) != 0)
    {
        closesocket(listener);
        error = QObject::tr("No local socket for the connection through the bastion.");
        return false;
    }
    SOCKET client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (client == INVALID_SOCKET || connect(client, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0)
    {
        closesocket(client);
        closesocket(listener);
        error = QObject::tr("No local socket for the connection through the bastion.");
        return false;
    }
    SOCKET accepted = accept(listener, nullptr, nullptr);
    closesocket(listener);
    if (accepted == INVALID_SOCKET)
    {
        closesocket(client);
        error = QObject::tr("No local socket for the connection through the bastion.");
        return false;
    }
    sockets[0] = accepted;
    sockets[1] = client;
    return true;
#else
    int pair[2];
    if (::socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0)
    {
        error = QObject::tr("No local socket for the connection through the bastion.");
        return false;
    }
    sockets[0] = pair[0];
    sockets[1] = pair[1];
    return true;
#endif
}

bool SshJump::open(ssh_session bastion, const QString& targetHost, unsigned int targetPort, QString& error)
{
    session_ = bastion;
    channel_ = ssh_channel_new(session_);
    const QByteArray host = targetHost.toUtf8();
    if (!channel_
        || ssh_channel_open_forward(channel_, host.constData(), static_cast<int>(targetPort), "127.0.0.1", 0) != SSH_OK)
    {
        error = QObject::tr("The bastion did not open a connection to %1:%2 (%3). Its SSH server must allow "
                            "forwarding for this user (a certificate of ServerGuard allows it; a key in "
                            "authorized_keys with no-port-forwarding does not).")
                    .arg(targetHost)
                    .arg(targetPort)
                    .arg(QString::fromUtf8(ssh_get_error(session_)));
        if (channel_)
            ssh_channel_free(channel_);
        channel_ = nullptr;
        return false;
    }
    socket_t sockets[2];
    if (!socketPair(sockets, error))
    {
        close();
        return false;
    }
    socketForPump_ = sockets[0];
    socketForTarget_ = sockets[1];
    makeNonBlocking(socketForPump_);
    running_ = true;
    thread_ = std::thread([this]() { pump(); });
    return true;
}

void SshJump::pump()
{
    char buffer[32768];
    const socket_t sessionSocket = ssh_get_fd(session_);
    while (running_)
    {
        bool moved = false;
        const int fromServer = ssh_channel_read_nonblocking(channel_, buffer, sizeof(buffer), 0);
        if (fromServer == SSH_ERROR)
            break;
        for (int sent = 0; sent < fromServer;)
        {
            const auto written = ::send(socketForPump_, buffer + sent, static_cast<size_t>(fromServer - sent), 0);
            if (written < 0)
            {
                if (wouldBlock())
                {
                    waitForData(socketForPump_, SSH_INVALID_SOCKET);
                    continue;
                }
                running_ = false;
                break;
            }
            sent += static_cast<int>(written);
        }
        moved = moved || fromServer > 0;
        const auto fromTarget = ::recv(socketForPump_, buffer, sizeof(buffer), 0);
        if (fromTarget == 0)
            break;  // the target's client closed its end
        if (fromTarget < 0 && !wouldBlock())
            break;
        if (fromTarget > 0)
        {
            if (ssh_channel_write(channel_, buffer, static_cast<uint32_t>(fromTarget)) == SSH_ERROR)
                break;
            moved = true;
        }
        if (ssh_channel_is_eof(channel_) || ssh_channel_is_closed(channel_))
            break;
        if (!moved)
            waitForData(socketForPump_, sessionSocket);
    }
    running_ = false;
    closeSocket(socketForPump_);  // the target's client sees the end of its connection
    socketForPump_ = SSH_INVALID_SOCKET;
}

void SshJump::close()
{
    running_ = false;
    if (thread_.joinable())
        thread_.join();
    closeSocket(socketForPump_);
    socketForPump_ = SSH_INVALID_SOCKET;
    if (channel_)
    {
        ssh_channel_close(channel_);
        ssh_channel_free(channel_);
        channel_ = nullptr;
    }
    // socketForTarget_ belongs to the target's SshClient (libssh closes it with its session).
    socketForTarget_ = SSH_INVALID_SOCKET;
    session_ = nullptr;
    owner_.reset();
}
