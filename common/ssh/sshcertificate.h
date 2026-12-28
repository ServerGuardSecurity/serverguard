#ifndef SSHCERTIFICATE_H
#define SSHCERTIFICATE_H

#include <libssh/libssh.h>

#include <QByteArray>

#include <memory>

namespace SshCertificate
{
struct KeyDeleter
{
    void operator()(ssh_key key) const { ssh_key_free(key); }
};
using Key = std::unique_ptr<std::remove_pointer_t<ssh_key>, KeyDeleter>;

// A new ECDSA P-256 key, only in memory, for one hop of one session: Central
// signs its public part ("ecdsa-sha2-nistp256 AAAA..."), the program signs in
// with it and forgets it. libssh 0.11 cannot attach a certificate to an
// Ed25519 key (ssh_key_cmp of a certificate and a plain Ed25519 key fails),
// so the key of this computer (SshIdentity) is not used for certificates.
bool generate(Key& key, QByteArray& publicLine);

// Attaches an OpenSSH user certificate ("ssh-ed25519-cert-v01@openssh.com AAAA...",
// signed by Central) to the private key it was made for, so that
// ssh_userauth_publickey() presents the certificate. False: not a certificate
// libssh can read, or not one of this key.
bool attach(ssh_key privateKey, const QByteArray& certificateLine);
}

#endif // SSHCERTIFICATE_H
