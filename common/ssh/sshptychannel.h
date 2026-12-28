#ifndef SSHPTYCHANNEL_H
#define SSHPTYCHANNEL_H

#include <libssh/libssh.h>

#include <QByteArray>
#include <QObject>
#include <QString>

#include <functional>

class QSocketNotifier;
class QTimer;

// An interactive shell with a terminal (PTY) on an open SSH session: what the
// server writes comes out of received, write() sends what the person types,
// resize() follows the size of the terminal window. All of it runs in the
// thread of the windows: libssh is used without blocking, woken by the socket
// and a short timer.
//
// The session itself (sign-in, key of the host) is SshClient's work; this
// class does not own it.
class SshPtyChannel : public QObject
{
public:
    explicit SshPtyChannel(QObject* parent = nullptr);
    ~SshPtyChannel() override;

    SshPtyChannel(const SshPtyChannel&) = delete;
    SshPtyChannel& operator=(const SshPtyChannel&) = delete;

    // Opens the channel, asks for a PTY (xterm-256color) and starts the shell.
    bool start(ssh_session session, int columns, int rows, QString& error);
    void write(const QByteArray& bytes);
    void resize(int columns, int rows);
    void close();
    bool isOpen() const { return channel_ != nullptr; }

    qint64 bytesIn() const { return bytesIn_; }
    qint64 bytesOut() const { return bytesOut_; }

    std::function<void(const QByteArray&)> received;
    // The shell ended (exit, the connection broke): exit code or -1, and why in words.
    std::function<void(int exitCode, const QString& reason)> closed;

    static constexpr const char* TerminalType = "xterm-256color";

private:
    void poll();
    void finish(const QString& reason);

    ssh_session session_ = nullptr;
    ssh_channel channel_ = nullptr;
    QSocketNotifier* notifier_ = nullptr;
    QTimer* timer_ = nullptr;
    QByteArray pending_;  // what could not be written yet (the window of the channel was full)
    qint64 bytesIn_ = 0;
    qint64 bytesOut_ = 0;
};

#endif // SSHPTYCHANNEL_H
