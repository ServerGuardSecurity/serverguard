#ifndef CONNECTIONSTATE_H
#define CONNECTIONSTATE_H

#include <QColor>
#include <QObject>
#include <QString>
#include <QStringList>

// What is known about the connection to Central. Online is set only after a
// protected endpoint has answered over a verified TLS connection.
enum class ConnectionState
{
    Unknown,
    Connecting,
    Online,
    Offline,
    AuthFailed,
    TlsError,
    CertificateInvalid,
    ApiError,
    Timeout,
    ConfigError
};

namespace ConnectionStates
{

inline QString code(ConnectionState state)
{
    switch (state)
    {
    case ConnectionState::Connecting: return QStringLiteral("CONNECTING");
    case ConnectionState::Online: return QStringLiteral("ONLINE");
    case ConnectionState::Offline: return QStringLiteral("OFFLINE");
    case ConnectionState::AuthFailed: return QStringLiteral("AUTH_FAILED");
    case ConnectionState::TlsError: return QStringLiteral("TLS_ERROR");
    case ConnectionState::CertificateInvalid: return QStringLiteral("CERTIFICATE_INVALID");
    case ConnectionState::ApiError: return QStringLiteral("API_ERROR");
    case ConnectionState::Timeout: return QStringLiteral("TIMEOUT");
    case ConnectionState::ConfigError: return QStringLiteral("CONFIG_ERROR");
    case ConnectionState::Unknown: break;
    }
    return QStringLiteral("UNKNOWN");
}

inline QString text(ConnectionState state)
{
    switch (state)
    {
    case ConnectionState::Connecting: return QObject::tr("Connecting to Central…");
    case ConnectionState::Online: return QObject::tr("The connection to Central is verified.");
    case ConnectionState::Offline: return QObject::tr("Central cannot be reached over the network.");
    case ConnectionState::AuthFailed: return QObject::tr(
                                        "You are not signed in or the session has ended. Sign in again.");
    case ConnectionState::TlsError: return QObject::tr("Could not establish a secure connection to Central.");
    case ConnectionState::CertificateInvalid:
        return QObject::tr("The certificate of Central did not pass the check. Connection refused.");
    case ConnectionState::ApiError: return QObject::tr("Central returned an error.");
    case ConnectionState::Timeout: return QObject::tr("Central did not answer in time.");
    case ConnectionState::ConfigError: return QObject::tr("The settings for connecting to Central are wrong.");
    case ConnectionState::Unknown: break;
    }
    return QObject::tr("The state is unknown.");
}

// The request did not get as far as an answer of the API.
inline bool isTransportFailure(ConnectionState state)
{
    return state == ConnectionState::Offline || state == ConnectionState::Timeout
           || state == ConnectionState::TlsError || state == ConnectionState::CertificateInvalid;
}

// The steps of a connection, each with what is really known about it:
// passed, failed, or not checked because an earlier step failed.
inline QString steps(ConnectionState state)
{
    enum Result { No, Yes, NotChecked };
    Result network = NotChecked, security = NotChecked, api = NotChecked, user = NotChecked;

    switch (state)
    {
    case ConnectionState::Online: network = security = api = user = Yes; break;
    case ConnectionState::AuthFailed: network = security = api = Yes; user = No; break;
    case ConnectionState::ApiError: network = security = Yes; api = No; break;
    case ConnectionState::TlsError:
    case ConnectionState::CertificateInvalid: network = Yes; security = No; break;
    case ConnectionState::Offline:
    case ConnectionState::Timeout: network = No; break;
    default: break;
    }

    const auto step = [](const QString& name, Result result)
    {
        static const QString marks[] = {QStringLiteral("✗"), QStringLiteral("✓"), QStringLiteral("?")};
        return marks[result] + QLatin1Char(' ') + name;
    };
    return QStringList{step(QObject::tr("Central is reachable"), network),
                       step(QObject::tr("certificate verified"), security),
                       step(QObject::tr("API responds"), api),
                       step(QObject::tr("signed in"), user)}
        .join(QStringLiteral("   "));
}

inline QColor color(ConnectionState state)
{
    switch (state)
    {
    case ConnectionState::Online: return QColor("#237A4A");
    case ConnectionState::Unknown:
    case ConnectionState::Connecting: return QColor("#9A6A22");
    default: return QColor("#B64236");
    }
}

} // namespace ConnectionStates

#endif // CONNECTIONSTATE_H
