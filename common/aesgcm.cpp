#include "aesgcm.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

namespace AesGcm
{

bool randomBytes(QByteArray &buffer)
{
    return RAND_bytes(
               reinterpret_cast<unsigned char *>(buffer.data()),
               buffer.size()) == 1;
}

void wipe(QByteArray &secret)
{
    OPENSSL_cleanse(secret.data(), secret.size());
}

bool encrypt(
    const QByteArray &key,
    const QByteArray &nonce,
    const QByteArray &aad,
    const QByteArray &plaintext,
    QByteArray &ciphertext,
    QByteArray &tag)
{
    if (key.size() != KEY_SIZE || nonce.size() != NONCE_SIZE)
        return false;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();

    if (!ctx)
        return false;

    ciphertext.resize(plaintext.size());
    tag.resize(TAG_SIZE);

    bool ok = false;
    int length = 0;
    unsigned char finalBlock[16];

    do
    {
        if (EVP_EncryptInit_ex(
                ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1)
            break;

        if (EVP_CIPHER_CTX_ctrl(
                ctx, EVP_CTRL_GCM_SET_IVLEN, NONCE_SIZE, nullptr) != 1)
            break;

        if (EVP_EncryptInit_ex(
                ctx,
                nullptr,
                nullptr,
                reinterpret_cast<const unsigned char *>(key.constData()),
                reinterpret_cast<const unsigned char *>(nonce.constData())) != 1)
            break;

        if (!aad.isEmpty()
            && EVP_EncryptUpdate(
                   ctx,
                   nullptr,
                   &length,
                   reinterpret_cast<const unsigned char *>(aad.constData()),
                   aad.size()) != 1)
            break;

        if (!plaintext.isEmpty()
            && EVP_EncryptUpdate(
                   ctx,
                   reinterpret_cast<unsigned char *>(ciphertext.data()),
                   &length,
                   reinterpret_cast<const unsigned char *>(plaintext.constData()),
                   plaintext.size()) != 1)
            break;

        if (EVP_EncryptFinal_ex(ctx, finalBlock, &length) != 1)
            break;

        if (EVP_CIPHER_CTX_ctrl(
                ctx, EVP_CTRL_GCM_GET_TAG, TAG_SIZE, tag.data()) != 1)
            break;

        ok = true;
    } while (false);

    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

// tag передаётся по значению, потому что OpenSSL требует изменяемый буфер.
bool decrypt(
    const QByteArray &key,
    const QByteArray &nonce,
    const QByteArray &aad,
    const QByteArray &ciphertext,
    QByteArray tag,
    QByteArray &plaintext)
{
    if (key.size() != KEY_SIZE || nonce.size() != NONCE_SIZE || tag.size() != TAG_SIZE)
    {
        plaintext.clear();
        return false;
    }

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();

    if (!ctx)
        return false;

    plaintext.resize(ciphertext.size());

    bool ok = false;
    int length = 0;
    unsigned char finalBlock[16];

    do
    {
        if (EVP_DecryptInit_ex(
                ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1)
            break;

        if (EVP_CIPHER_CTX_ctrl(
                ctx, EVP_CTRL_GCM_SET_IVLEN, NONCE_SIZE, nullptr) != 1)
            break;

        if (EVP_DecryptInit_ex(
                ctx,
                nullptr,
                nullptr,
                reinterpret_cast<const unsigned char *>(key.constData()),
                reinterpret_cast<const unsigned char *>(nonce.constData())) != 1)
            break;

        if (!aad.isEmpty()
            && EVP_DecryptUpdate(
                   ctx,
                   nullptr,
                   &length,
                   reinterpret_cast<const unsigned char *>(aad.constData()),
                   aad.size()) != 1)
            break;

        if (!ciphertext.isEmpty()
            && EVP_DecryptUpdate(
                   ctx,
                   reinterpret_cast<unsigned char *>(plaintext.data()),
                   &length,
                   reinterpret_cast<const unsigned char *>(ciphertext.constData()),
                   ciphertext.size()) != 1)
            break;

        if (EVP_CIPHER_CTX_ctrl(
                ctx, EVP_CTRL_GCM_SET_TAG, TAG_SIZE, tag.data()) != 1)
            break;

        // Ошибка здесь означает, что тег не совпал: данные изменены.
        if (EVP_DecryptFinal_ex(ctx, finalBlock, &length) != 1)
            break;

        ok = true;
    } while (false);

    EVP_CIPHER_CTX_free(ctx);

    if (!ok)
        plaintext.clear();

    return ok;
}

} // namespace AesGcm
