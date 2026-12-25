#ifndef SECURECONFIG_H
#define SECURECONFIG_H

#include <QByteArray>
#include <QString>

// Адрес Central и отпечатки его сертификата. Паролей и токенов здесь нет:
// копия файла сама по себе не даёт доступа.
struct CentralConfig
{
    QString apiBaseUrl;
    QString certificate;      // SHA-256 действующего сертификата
    QString nextCertificate;  // объявленный для плановой замены, обычно пусто

    // В том виде, который принимает certificatepinning.h.
    QString trusted() const
    {
        return nextCertificate.isEmpty() ? certificate : certificate + QLatin1Char(',') + nextCertificate;
    }
};

// Шифрование файлов настроек: AES-256-GCM, ключ каждого файла защищён
// средствами системы (KeyProtector: DPAPI на Windows) и доступен только
// текущему пользователю на этом компьютере.
namespace SecureConfig
{
enum class LoadState
{
    Loaded,
    Missing,
    Unprotected,  // открытый JSON: прочитан, но доверять ему должен пользователь
    Invalid
};

// <AppPaths::configDirectory()>/central_config.dat
QString centralConfigPath();

// Файл в формате этой программы (любой версии), а не открытый текст.
bool isProtectedData(const QByteArray &data);

// Читает и проверяет все поля. При Unprotected настройки заполнены, но
// использовать их можно только после явного согласия пользователя.
LoadState loadCentral(CentralConfig &config, QString &errorMessage);

bool saveCentral(const CentralConfig &config, QString &errorMessage);

// Проверяет содержимое central_config.dat, полученное от Central.
bool parseCentral(const QByteArray &json, CentralConfig &config, QString &errorMessage);

// Шифрует данные и сохраняет файл атомарно.
bool saveEncrypted(
    const QString &path,
    const QByteArray &plaintext,
    QString &errorMessage);

// Читает и расшифровывает файл. Незашифрованный или изменённый файл не
// принимается.
bool loadDecrypted(
    const QString &path,
    QByteArray &plaintext,
    QString &errorMessage);
}

#endif // SECURECONFIG_H
