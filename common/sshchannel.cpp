#include "sshchannel.h"

#include <cstdint>

namespace SshChannel
{

int exitStatus(ssh_channel channel)
{
    uint32_t code = 0;
    char* signal = nullptr;
    int coreDumped = 0;
    const int result = ssh_channel_get_exit_state(channel, &code, &signal, &coreDumped);
    const bool killed = signal != nullptr;
    ssh_string_free_char(signal);
    return result == SSH_OK && !killed ? static_cast<int>(code) : -1;
}

}
