#ifndef SSHCHANNEL_H
#define SSHCHANNEL_H

#include <libssh/libssh.h>

namespace SshChannel
{

// Exit code of the command that ran on the channel, or -1 when there is none:
// the connection broke, or the command was killed by a signal.
// Waits until the server has reported it.
int exitStatus(ssh_channel channel);

}

#endif // SSHCHANNEL_H
