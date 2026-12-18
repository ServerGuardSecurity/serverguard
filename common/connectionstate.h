#ifndef CONNECTIONSTATE_H
#define CONNECTIONSTATE_H

#include <QColor>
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
    case ConnectionState::Connecting: return QStringLiteral("Подключение к Central…");
    case ConnectionState::Online: return QStringLiteral("Соединение с Central проверено.");
    case ConnectionState::Offline: return QStringLiteral("Central недоступен по сети.");
    case ConnectionState::AuthFailed: return QStringLiteral("Вход не выполнен или сессия завершена. Войдите снова.");
    case ConnectionState::TlsError: return QStringLiteral("Не удалось установить защищённое соединение с Central.");
    case ConnectionState::CertificateInvalid:
        return QStringLiteral("Сертификат Central не прошёл проверку. Соединение отклонено.");
    case ConnectionState::ApiError: return QStringLiteral("Central ответил ошибкой.");
    case ConnectionState::Timeout: return QStringLiteral("Central не ответил вовремя.");
    case ConnectionState::ConfigError: return QStringLiteral("Настройки подключения к Central неверны.");
    case ConnectionState::Unknown: break;
    }
    return QStringLiteral("Состояние неизвестно.");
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
    return QStringList{step(QStringLiteral("Central доступен"), network),
                       step(QStringLiteral("сертификат проверен"), security),
                       step(QStringLiteral("API отвечает"), api),
                       step(QStringLiteral("вход выполнен"), user)}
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
