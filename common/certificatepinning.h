#ifndef CERTIFICATEPINNING_H
#define CERTIFICATEPINNING_H

#include "connectionstate.h"

#include <QCryptographicHash>
#include <QDateTime>
#include <QDebug>
#include <QList>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QObject>
#include <QSslCertificate>
#include <QSslConfiguration>
#include <QSslError>
#include <QString>
#include <QStringList>
#include <QVariant>

// The only place that decides whether a certificate belongs to Central.
//
// "trusted" is one SHA-256 fingerprint or two separated by a comma: the current
// certificate and the one Central has announced for a planned replacement.
namespace ServerGuardNet
{

inline QString normalizeFingerprint(QString fingerprint)
{
    for (const char ch : {':', ' ', '\n', '\r', '\t'})
        fingerprint.remove(QLatin1Char(ch));
    return fingerprint.toUpper();
}

inline bool isValidFingerprint(const QString &fingerprint)
{
    const QString normalized = normalizeFingerprint(fingerprint);
    if (normalized.size() != 64)
        return false;
    for (const QChar ch : normalized)
    {
        if (!((ch >= QLatin1Char('0') && ch <= QLatin1Char('9'))
              || (ch >= QLatin1Char('A') && ch <= QLatin1Char('F'))))
            return false;
    }
    return true;
}

inline QString certificateFingerprint(const QSslCertificate &certificate)
{
    if (certificate.isNull())
        return {};
    return QString::fromLatin1(certificate.digest(QCryptographicHash::Sha256).toHex()).toUpper();
}

// Empty when any part is damaged: a broken setting must not weaken the check.
inline QStringList trustedFingerprints(const QString &trusted)
{
    QStringList result;
    for (const QString &part : trusted.split(QLatin1Char(',')))
    {
        if (!isValidFingerprint(part))
            return {};
        result.append(normalizeFingerprint(part));
    }
    return result;
}

inline bool isTrustedCertificate(const QSslCertificate &certificate, const QString &trusted)
{
    const QString actual = certificateFingerprint(certificate);
    return !actual.isEmpty() && trustedFingerprints(trusted).contains(actual);
}

// Must also be called for the finished reply: Qt may reuse a connection, and
// then the signal "encrypted" does not come.
inline bool isReplyCertificatePinned(QNetworkReply *reply, const QString &trusted)
{
    return reply && !reply->property("serverguardRefused").isValid()
           && isTrustedCertificate(reply->sslConfiguration().peerCertificate(), trusted);
}

inline void refuse(QNetworkReply *reply, ConnectionState state, const QString &reason)
{
    qWarning().noquote() << "[ServerGuard] Connection refused:" << reason;
    reply->setProperty("serverguardRefused", static_cast<int>(state));
    reply->setProperty("serverguardReason", reason);
    reply->abort();
}

// Breaks the connection before any data (passwords, tokens) is sent unless the
// certificate is the trusted one and is valid today.
inline void configureCertificatePinning(QNetworkReply *reply, const QString &trusted)
{
    if (!reply)
        return;

    // Central's certificate is self-signed, so these errors are expected. The
    // fingerprint replaces the missing authority. Everything else, such as an
    // expired certificate, still breaks the connection.
    QObject::connect(reply, &QNetworkReply::sslErrors, reply, [reply, trusted](const QList<QSslError> &errors)
                     {
                         if (!isTrustedCertificate(reply->sslConfiguration().peerCertificate(), trusted))
                         {
                             refuse(reply, ConnectionState::CertificateInvalid,
                                    QObject::tr("the certificate fingerprint does not match the trusted one"));
                             return;
                         }
                         for (const QSslError &error : errors)
                         {
                             switch (error.error())
                             {
                             case QSslError::SelfSignedCertificate:
                             case QSslError::SelfSignedCertificateInChain:
                             case QSslError::UnableToGetIssuerCertificate:
                             case QSslError::UnableToGetLocalIssuerCertificate:
                             case QSslError::UnableToVerifyFirstCertificate:
                             case QSslError::CertificateUntrusted:
                             case QSslError::HostNameMismatch:
                                 continue;
                             default:
                                 refuse(reply, ConnectionState::CertificateInvalid, error.errorString());
                                 return;
                             }
                         }
                         reply->ignoreSslErrors(errors);
                     });

    // A certificate that Windows trusts causes no sslErrors: check it as well.
    QObject::connect(reply, &QNetworkReply::encrypted, reply, [reply, trusted]()
                     {
                         const QSslCertificate certificate = reply->sslConfiguration().peerCertificate();
                         const QDateTime now = QDateTime::currentDateTimeUtc();
                         if (!isTrustedCertificate(certificate, trusted))
                             refuse(reply, ConnectionState::CertificateInvalid,
                                    QObject::tr("the certificate fingerprint does not match the trusted one"));
                         else if (now < certificate.effectiveDate() || now > certificate.expiryDate())
                             refuse(reply, ConnectionState::CertificateInvalid,
                                    QObject::tr("the certificate has expired or is not valid yet"));
                     });
}

// Why there is no usable answer. Unknown means that HTTP worked.
inline ConnectionState failureOf(QNetworkReply *reply, const QString &trusted)
{
    const QVariant refused = reply->property("serverguardRefused");
    if (refused.isValid())
        return static_cast<ConnectionState>(refused.toInt());

    if (reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt() == 0)
    {
        switch (reply->error())
        {
        case QNetworkReply::SslHandshakeFailedError:
            return ConnectionState::TlsError;
        case QNetworkReply::OperationCanceledError:  // this is how Qt reports its transfer timeout
        case QNetworkReply::TimeoutError:
            return ConnectionState::Timeout;
        default:
            return ConnectionState::Offline;
        }
    }
    return isReplyCertificatePinned(reply, trusted) ? ConnectionState::Unknown
                                                    : ConnectionState::CertificateInvalid;
}

} // namespace ServerGuardNet

#endif // CERTIFICATEPINNING_H
