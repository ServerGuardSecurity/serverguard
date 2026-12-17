
#ifndef CERTIFICATEPINNING_H
#define CERTIFICATEPINNING_H

#include <QCryptographicHash>
#include <QDebug>
#include <QList>
#include <QNetworkReply>
#include <QObject>
#include <QSslCertificate>
#include <QSslConfiguration>
#include <QSslError>
#include <QString>

namespace ServerGuardNet
{

inline QString normalizeFingerprint(QString fingerprint)
{
    fingerprint.remove(':');
    fingerprint.remove(' ');
    fingerprint.remove('\n');
    fingerprint.remove('\r');

    return fingerprint.trimmed().toUpper();
}

inline QString certificateFingerprint(
    const QSslCertificate &certificate
    )
{
    if (certificate.isNull())
        return {};

    return QString::fromLatin1(
               certificate.digest(
                              QCryptographicHash::Sha256
                              ).toHex()
               ).toUpper();
}

inline bool isValidFingerprint(const QString &fingerprint)
{
    const QString normalized =
        normalizeFingerprint(fingerprint);

    if (normalized.size() != 64)
        return false;

    for (const QChar ch : normalized) {
        if (!((ch >= '0' && ch <= '9') ||
              (ch >= 'A' && ch <= 'F'))) {
            return false;
        }
    }

    return true;
}

// Проверка сертификата, полученного конкретным QNetworkReply.
// Это также позволяет проверить ответ, если Qt повторно использовал
// уже установленное TLS-соединение и сигнал encrypted не поступил.
inline bool isReplyCertificatePinned(
    QNetworkReply *reply,
    const QString &expectedFingerprint
    )
{
    if (!reply)
        return false;

    const QString expected =
        normalizeFingerprint(expectedFingerprint);

    if (!isValidFingerprint(expected))
        return false;

    const QSslConfiguration configuration =
        reply->sslConfiguration();

    const QSslCertificate certificate =
        configuration.peerCertificate();

    if (certificate.isNull())
        return false;

    const QString actual =
        certificateFingerprint(certificate);

    return !actual.isEmpty() && actual == expected;
}

inline void configureCertificatePinning(
    QNetworkReply *reply,
    const QString &expectedFingerprint,
    QObject *context
    )
{
    if (!reply)
        return;

    const QString expected =
        normalizeFingerprint(expectedFingerprint);

    if (!isValidFingerprint(expected)) {
        qWarning() << "[ServerGuard] Invalid expected certificate PIN";
        reply->abort();
        return;
    }

    reply->setProperty(
        "serverguardExpectedFingerprint",
        expected
        );

    reply->setProperty(
        "serverguardPinVerified",
        false
        );

    // Проверка сертификата после установления TLS-соединения.
    QObject::connect(
        reply,
        &QNetworkReply::encrypted,
        context,
        [reply, expected]()
        {
            const QString actual =
                certificateFingerprint(
                    reply->sslConfiguration().peerCertificate()
                    );

            if (actual.isEmpty() || actual != expected) {
                qWarning() << "[ServerGuard] Certificate PIN mismatch";
                qWarning() << "[ServerGuard] Expected:" << expected;
                qWarning() << "[ServerGuard] Actual:" << actual;

                reply->setProperty(
                    "serverguardPinVerified",
                    false
                    );

                reply->abort();
                return;
            }

            reply->setProperty(
                "serverguardPinVerified",
                true
                );

            qDebug() << "[ServerGuard] Certificate PIN verified";
        }
        );

    // Самоподписанный сертификат разрешается только при точном
    // совпадении его SHA-256 отпечатка с ожидаемым PIN.
    QObject::connect(
        reply,
        &QNetworkReply::sslErrors,
        context,
        [reply, expected](
            const QList<QSslError> &errors
            )
        {
            const QString actual =
                certificateFingerprint(
                    reply->sslConfiguration().peerCertificate()
                    );

            if (actual.isEmpty() || actual != expected) {
                for (const QSslError &error : errors) {
                    qWarning() << "[ServerGuard] SSL error:"
                               << error.errorString();
                }

                qWarning() << "[ServerGuard] SSL certificate PIN mismatch";
                qWarning() << "[ServerGuard] Expected:" << expected;
                qWarning() << "[ServerGuard] Actual:" << actual;

                reply->abort();
                return;
            }

            qDebug() << "[ServerGuard] SSL errors accepted: certificate PIN matches";

            reply->ignoreSslErrors();
        }
        );
}

} // namespace ServerGuardNet

#endif // CERTIFICATEPINNING_H
