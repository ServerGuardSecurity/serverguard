#include "sshchannel.h"

#include <cstdint>

namespace SshChannel
{

int exitStatus(ssh_channel channel)
{
#if LIBSSH_VERSION_INT < SSH_VERSION_INT(0, 11, 0)
    // libssh 0.10 (Ubuntu 24.04, Debian 12): -1 when the command ended by a
    // signal or the status did not come, as below.
    return ssh_channel_get_exit_status(channel);
#else
    uint32_t code = 0;
    char* signal = nullptr;
    int coreDumped = 0;
    const int result = ssh_channel_get_exit_state(channel, &code, &signal, &coreDumped);
    const bool killed = signal != nullptr;
    ssh_string_free_char(signal);
    return result == SSH_OK && !killed ? static_cast<int>(code) : -1;
#endif
}

}
