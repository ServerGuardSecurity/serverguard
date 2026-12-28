#include "sshcertificate.h"

#include <QList>

bool SshCertificate::attach(ssh_key privateKey, const QByteArray& certificateLine)
{
    const QList<QByteArray> parts = certificateLine.trimmed().split(' ');
    if (parts.size() < 2)
        return false;
    ssh_key certificate = nullptr;
    const enum ssh_keytypes_e type = ssh_key_type_from_name(parts.at(0).constData());
    if (type == SSH_KEYTYPE_UNKNOWN || ssh_pki_import_cert_base64(parts.at(1).constData(), type, &certificate) != SSH_OK)
        return false;
    const bool attached = ssh_pki_copy_cert_to_privkey(certificate, privateKey) == SSH_OK;
    ssh_key_free(certificate);
    return attached;
}

bool SshCertificate::generate(Key& key, QByteArray& publicLine)
{
    ssh_key made = nullptr;
    if (ssh_pki_generate(SSH_KEYTYPE_ECDSA_P256, 256, &made) != SSH_OK)
        return false;
    key.reset(made);
    char* base64 = nullptr;
    if (ssh_pki_export_pubkey_base64(made, &base64) != SSH_OK)
        return false;
    publicLine = QByteArray(ssh_key_type_to_char(ssh_key_type(made))) + ' ' + QByteArray(base64)
                 + " serverguard-session";
    ssh_string_free_char(base64);
    return true;
}
