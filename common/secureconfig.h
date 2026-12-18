#ifndef SECURECONFIG_H
#define SECURECONFIG_H

#include <QByteArray>
#include <QString>

// Шифрование central_config.dat: AES-256-GCM, ключ защищён Windows DPAPI.
namespace SecureConfig
{
// Шифрует данные и сохраняет файл атомарно.
bool saveEncrypted(
    const QString &path,
    const QByteArray &plaintext,
    QString &errorMessage);

// Читает и расшифровывает файл. Старый открытый JSON принимается один раз
// и сразу перезаписывается в зашифрованном виде.
bool loadDecrypted(
    const QString &path,
    QByteArray &plaintext,
    QString &errorMessage);
}

#endif // SECURECONFIG_H