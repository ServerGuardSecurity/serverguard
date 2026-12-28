#include "sshptychannel.h"

#include <QObject>
#include <QSocketNotifier>
#include <QTimer>

SshPtyChannel::SshPtyChannel(QObject* parent) : QObject(parent)
{
    timer_ = new QTimer(this);
    timer_->setInterval(20);
    connect(timer_, &QTimer::timeout, this, [this]() { poll(); });
}

SshPtyChannel::~SshPtyChannel()
{
    if (channel_)
    {
        ssh_channel_close(channel_);
        ssh_channel_free(channel_);
        channel_ = nullptr;
    }
}

bool SshPtyChannel::start(ssh_session session, int columns, int rows, QString& error)
{
    session_ = session;
    channel_ = ssh_channel_new(session_);
    if (!channel_ || ssh_channel_open_session(channel_) != SSH_OK)
    {
        error = QObject::tr("The server did not open a session: %1").arg(QString::fromUtf8(ssh_get_error(session_)));
        if (channel_)
            ssh_channel_free(channel_);
        channel_ = nullptr;
        return false;
    }
    if (ssh_channel_request_pty_size(channel_, TerminalType, columns, rows) != SSH_OK
        || ssh_channel_request_shell(channel_) != SSH_OK)
    {
        error = QObject::tr("The server did not give a terminal: %1").arg(QString::fromUtf8(ssh_get_error(session_)));
        ssh_channel_close(channel_);
        ssh_channel_free(channel_);
        channel_ = nullptr;
        return false;
    }
    const socket_t fd = ssh_get_fd(session_);
    if (fd != SSH_INVALID_SOCKET)
    {
        notifier_ = new QSocketNotifier(static_cast<qintptr>(fd), QSocketNotifier::Read, this);
        connect(notifier_, &QSocketNotifier::activated, this, [this]() { poll(); });
    }
    timer_->start();
    return true;
}

void SshPtyChannel::poll()
{
    if (!channel_)
        return;
    char buffer[16384];
    for (int round = 0; round < 64; ++round)
    {
        int count = ssh_channel_read_nonblocking(channel_, buffer, sizeof(buffer), 0);
        if (count == 0)
            count = ssh_channel_read_nonblocking(channel_, buffer, sizeof(buffer), 1);  // standard error
        if (count == SSH_ERROR)
        {
            finish(QObject::tr("The connection broke: %1").arg(QString::fromUtf8(ssh_get_error(session_))));
            return;
        }
        if (count <= 0)
            break;
        bytesIn_ += count;
        if (received)
            received(QByteArray(buffer, count));
    }
    if (!pending_.isEmpty())
        write(QByteArray());
    if (channel_ && (ssh_channel_is_eof(channel_) || ssh_channel_is_closed(channel_)))
        finish(QString());
}

void SshPtyChannel::write(const QByteArray& bytes)
{
    if (!channel_)
        return;
    pending_ += bytes;
    while (!pending_.isEmpty())
    {
        const uint32_t room = ssh_channel_window_size(channel_);
        if (room == 0)
            return;  // the next poll() goes on
        const int size = static_cast<int>(qMin<qsizetype>(pending_.size(), room));
        const int written = ssh_channel_write(channel_, pending_.constData(), static_cast<uint32_t>(size));
        if (written == SSH_ERROR)
        {
            finish(QObject::tr("The connection broke: %1").arg(QString::fromUtf8(ssh_get_error(session_))));
            return;
        }
        bytesOut_ += written;
        pending_.remove(0, written);
    }
}

void SshPtyChannel::resize(int columns, int rows)
{
    if (channel_)
        ssh_channel_change_pty_size(channel_, columns, rows);
}

void SshPtyChannel::close()
{
    if (channel_)
        finish(QObject::tr("Closed."));
}

void SshPtyChannel::finish(const QString& reason)
{
    if (!channel_)
        return;
    timer_->stop();
    if (notifier_)
        notifier_->setEnabled(false);
    // The exit status is not waited for: ssh_channel_get_exit_status() may block.
    const int exitCode = ssh_channel_is_eof(channel_) ? 0 : -1;
    ssh_channel_send_eof(channel_);
    ssh_channel_close(channel_);
    ssh_channel_free(channel_);
    channel_ = nullptr;
    if (closed)
        closed(exitCode, reason);
}
