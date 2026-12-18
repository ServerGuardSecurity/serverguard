#include "eventsview.h"

#include <QAbstractItemView>
#include <QBrush>
#include <QByteArray>
#include <QColor>
#include <QComboBox>
#include <QCryptographicHash>
#include <QDateTime>
#include <QFile>
#include <QFileDialog>
#include <QFrame>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QHash>
#include <QSet>
#include <QStringList>
#include <QDebug>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QJsonValue>
#include <QLabel>
#include <QLineEdit>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRegularExpression>
#include <QSplitter>
#include <QTimer>
#include <QTreeWidget>
#include <QTreeWidgetItem>
#include <QUrl>
#include <QUrlQuery>
#include <QVBoxLayout>
#include <QSslCertificate>
#include <QSslConfiguration>
#include <QSslError>

#include <algorithm>
#include <initializer_list>

namespace
{

constexpr int kRequestTimeoutMs = 15000;
constexpr int kAutoRefreshIntervalMs = 60000;

const QColor kTextColor(QStringLiteral("#252421"));
const QColor kSecondaryTextColor(QStringLiteral("#77736C"));
const QColor kBorderColor(QStringLiteral("#E5E1D8"));
const QColor kSuccessColor(QStringLiteral("#287A50"));
const QColor kSuccessBackground(QStringLiteral("#EAF4ED"));
const QColor kFailureColor(QStringLiteral("#B64236"));
const QColor kFailureBackground(QStringLiteral("#F9ECE9"));
const QColor kWarningColor(QStringLiteral("#9A6A22"));
const QColor kWarningBackground(QStringLiteral("#F8F1E3"));

QString normalizedFingerprint(QString fingerprint)
{
    fingerprint.remove(':');
    fingerprint.remove(' ');
    fingerprint.remove('\n');
    fingerprint.remove('\r');
    fingerprint.remove('\t');
    return fingerprint.toUpper();
}

QString certificateFingerprint(const QSslCertificate& certificate)
{
    return QString::fromLatin1(
               certificate.digest(QCryptographicHash::Sha256).toHex())
        .toUpper();
}

bool replyCertificateMatches(
    QNetworkReply* reply,
    const QString& expectedFingerprint)
{
    if (!reply || expectedFingerprint.isEmpty())
        return false;

    const QSslConfiguration ssl = reply->sslConfiguration();
    const QList<QSslCertificate> chain = ssl.peerCertificateChain();

    QSslCertificate leaf;
    if (!chain.isEmpty())
        leaf = chain.first();
    else
        leaf = ssl.peerCertificate();

    return !leaf.isNull() &&
           certificateFingerprint(leaf) == expectedFingerprint;
}

void configureCertificatePinning(
    QNetworkReply* reply,
    const QString& expectedFingerprint,
    QObject* context)
{
    if (!reply)
        return;

    QObject::connect(
        reply,
        &QNetworkReply::encrypted,
        context,
        [reply, expectedFingerprint]()
        {
            if (!replyCertificateMatches(reply, expectedFingerprint))
            {
                qCritical()
                << "[EventsView] Server certificate fingerprint mismatch.";
                reply->abort();
            }
        });

    QObject::connect(
        reply,
        &QNetworkReply::sslErrors,
        context,
        [reply, expectedFingerprint](const QList<QSslError>& errors)
        {
            if (replyCertificateMatches(reply, expectedFingerprint))
                reply->ignoreSslErrors(errors);
            else
                reply->abort();
        });
}

QString firstString(
    const QJsonObject& object,
    std::initializer_list<const char*> keys)
{
    for (const char* key : keys)
    {
        const QJsonValue value = object.value(QString::fromLatin1(key));

        if (value.isString())
        {
            const QString text = value.toString().trimmed();
            if (!text.isEmpty())
                return text;
        }
        else if (value.isDouble())
        {
            return QString::number(value.toDouble(), 'g', 12);
        }
        else if (value.isBool())
        {
            return value.toBool()
            ? QStringLiteral("true")
            : QStringLiteral("false");
        }
    }

    return {};
}

QString jsonValueToText(const QJsonValue& value)
{
    if (value.isUndefined() || value.isNull())
        return QStringLiteral("Не указано");

    if (value.isString())
        return value.toString();

    if (value.isBool())
        return value.toBool()
                   ? QStringLiteral("Да")
                   : QStringLiteral("Нет");

    if (value.isDouble())
        return QString::number(value.toDouble(), 'g', 12);

    if (value.isArray())
    {
        QStringList values;
        for (const QJsonValue& item : value.toArray())
            values.append(jsonValueToText(item));
        return values.join(QStringLiteral(", "));
    }

    if (value.isObject())
        return QStringLiteral("Дополнительные данные");

    return QStringLiteral("Не указано");
}

QString detailKeyTitle(const QString& key)
{
    static const QHash<QString, QString> titles = {
        {QStringLiteral("method"), QStringLiteral("Метод запроса")},
        {QStringLiteral("path"), QStringLiteral("Путь запроса")},
        {QStringLiteral("status"), QStringLiteral("HTTP-код ответа")},
        {QStringLiteral("duration_ms"), QStringLiteral("Время обработки")},
        {QStringLiteral("reason"), QStringLiteral("Причина")},
        {QStringLiteral("description"), QStringLiteral("Описание")},
        {QStringLiteral("message"), QStringLiteral("Сообщение")},
        {QStringLiteral("username"), QStringLiteral("Пользователь")},
        {QStringLiteral("username_attempted"), QStringLiteral("Введённый логин")},
        {QStringLiteral("attempted_username"), QStringLiteral("Введённый логин")},
        {QStringLiteral("email"), QStringLiteral("Электронная почта")},
        {QStringLiteral("login"), QStringLiteral("Логин")},
        {QStringLiteral("role"), QStringLiteral("Роль")},
        {QStringLiteral("ip"), QStringLiteral("IP-адрес")},
        {QStringLiteral("ip_address"), QStringLiteral("IP-адрес")},
        {QStringLiteral("user_agent"), QStringLiteral("Браузер / клиент")},
        {QStringLiteral("attempt"), QStringLiteral("Попытка")},
        {QStringLiteral("attempts"), QStringLiteral("Количество попыток")},
        {QStringLiteral("locked"), QStringLiteral("Учётная запись заблокирована")},
        {QStringLiteral("expires_at"), QStringLiteral("Срок действия до")},
        {QStringLiteral("created_at"), QStringLiteral("Дата создания")},
        {QStringLiteral("server"), QStringLiteral("Сервер")},
        {QStringLiteral("hostname"), QStringLiteral("Имя узла")},
        {QStringLiteral("port"), QStringLiteral("Порт")},
        {QStringLiteral("operation"), QStringLiteral("Операция")},
        {QStringLiteral("resource"), QStringLiteral("Ресурс")},
        {QStringLiteral("success"), QStringLiteral("Успешно")},
        {QStringLiteral("event_type"), QStringLiteral("Тип события")},
        {QStringLiteral("category"), QStringLiteral("Категория")},
        {QStringLiteral("level"), QStringLiteral("Уровень")},
        {QStringLiteral("result"), QStringLiteral("Результат")},
        {QStringLiteral("status_code"), QStringLiteral("HTTP-код ответа")},
        {QStringLiteral("organization"), QStringLiteral("Организация")},
        {QStringLiteral("organization_id"), QStringLiteral("Идентификатор организации")},
        {QStringLiteral("user_id"), QStringLiteral("Идентификатор пользователя")},
        {QStringLiteral("source_ip"), QStringLiteral("IP-адрес источника")},
        {QStringLiteral("usernames"), QStringLiteral("Имена пользователей")},
        {QStringLiteral("methods"), QStringLiteral("Способы входа")},
        {QStringLiteral("first_at"), QStringLiteral("Первая попытка")},
        {QStringLiteral("last_at"), QStringLiteral("Последняя попытка")},
        {QStringLiteral("occurred_at"), QStringLiteral("Время входа")},
        {QStringLiteral("key"), QStringLiteral("Ключ")},
        {QStringLiteral("key_type"), QStringLiteral("Тип ключа")},
        {QStringLiteral("fingerprint"), QStringLiteral("Отпечаток ключа")},
        {QStringLiteral("file"), QStringLiteral("Файл")},
        {QStringLiteral("line"), QStringLiteral("Строка")},
        {QStringLiteral("home"), QStringLiteral("Домашняя папка")},
        {QStringLiteral("shell"), QStringLiteral("Оболочка")},
        {QStringLiteral("changes"), QStringLiteral("Изменения")},
        {QStringLiteral("old"), QStringLiteral("Было")},
        {QStringLiteral("modules"), QStringLiteral("Модули")},
        {QStringLiteral("restart"), QStringLiteral("Перезапуск агента")},
        {QStringLiteral("interval_seconds"), QStringLiteral("Интервал телеметрии, с")},
        {QStringLiteral("security_scan_interval"), QStringLiteral("Интервал проверок безопасности, с")},
        {QStringLiteral("new"), QStringLiteral("Стало")},
        {QStringLiteral("public_id"), QStringLiteral("Публичный идентификатор")}
    };

    const auto it = titles.constFind(key.toLower());
    if (it != titles.cend())
        return it.value();

    QString readable = key;
    readable.replace('_', ' ');
    readable = readable.trimmed();

    if (readable.isEmpty())
        return QStringLiteral("Поле");

    readable[0] = readable.at(0).toUpper();
    return readable;
}

QString detailValueText(const QString& key, const QJsonValue& value)
{
    if (value.isNull() || value.isUndefined())
        return QStringLiteral("Не указано");

    if (value.isBool())
    {
        const bool enabled = value.toBool();
        if (key == QStringLiteral("success"))
            return enabled ? QStringLiteral("Успешно")
                           : QStringLiteral("Не удалось");
        if (key == QStringLiteral("locked"))
            return enabled ? QStringLiteral("Да") : QStringLiteral("Нет");
        return enabled ? QStringLiteral("Да") : QStringLiteral("Нет");
    }

    if (value.isDouble())
    {
        const double number = value.toDouble();
        if (key == QStringLiteral("duration_ms"))
            return QStringLiteral("%1 мс").arg(QString::number(number, 'g', 8));
        return QString::number(number, 'g', 12);
    }

    if (value.isString())
    {
        QString text = value.toString();
        if (key == QStringLiteral("success"))
        {
            const QString normalized = text.trimmed().toLower();
            if (normalized == QStringLiteral("true") ||
                normalized == QStringLiteral("success") ||
                normalized == QStringLiteral("ok"))
                return QStringLiteral("Успешно");
            if (normalized == QStringLiteral("false") ||
                normalized == QStringLiteral("failed") ||
                normalized == QStringLiteral("error"))
                return QStringLiteral("Не удалось");
        }
        return text.isEmpty() ? QStringLiteral("Не указано") : text;
    }

    return QStringLiteral("Дополнительные данные");
}

void appendReadableObject(
    QStringList& lines,
    const QJsonObject& object,
    int depth = 0)
{
    const QString indent(depth * 2, QLatin1Char(' '));

    for (auto it = object.constBegin(); it != object.constEnd(); ++it)
    {
        const QString key = it.key();
        const QJsonValue value = it.value();

        if (value.isObject())
        {
            lines.append(indent + detailKeyTitle(key) + QStringLiteral(":"));
            appendReadableObject(lines, value.toObject(), depth + 1);
        }
        else if (value.isArray())
        {
            const QJsonArray array = value.toArray();
            if (array.isEmpty())
            {
                lines.append(indent + detailKeyTitle(key) +
                             QStringLiteral(": Нет данных"));
            }
            else
            {
                lines.append(indent + detailKeyTitle(key) + QStringLiteral(":"));
                for (int i = 0; i < array.size(); ++i)
                {
                    const QJsonValue child = array.at(i);
                    if (child.isObject())
                    {
                        lines.append(indent + QStringLiteral("  Запись %1:").arg(i + 1));
                        appendReadableObject(lines, child.toObject(), depth + 2);
                    }
                    else
                    {
                        lines.append(indent + QStringLiteral("  • ") +
                                     jsonValueToText(child));
                    }
                }
            }
        }
        else
        {
            lines.append(
                indent + detailKeyTitle(key) + QStringLiteral(": ") +
                detailValueText(key, value));
        }
    }
}

QString categoryTitle(const QString& category)
{
    const QString value = category.trimmed().toLower();

    if (value == QStringLiteral("access"))
        return QStringLiteral("Доступ");
    if (value == QStringLiteral("auth") || value == QStringLiteral("authentication"))
        return QStringLiteral("Аутентификация");
    if (value == QStringLiteral("system"))
        return QStringLiteral("Система");
    if (value == QStringLiteral("errors") || value == QStringLiteral("error"))
        return QStringLiteral("Ошибки");
    if (value == QStringLiteral("security"))
        return QStringLiteral("Безопасность");
    if (value == QStringLiteral("admin") || value == QStringLiteral("administration"))
        return QStringLiteral("Администрирование");
    if (value == QStringLiteral("infrastructure"))
        return QStringLiteral("Инфраструктура");
    if (value == QStringLiteral("users") || value == QStringLiteral("user"))
        return QStringLiteral("Пользователи");

    if (category.trimmed().isEmpty())
        return QStringLiteral("Без категории");

    QString result = category;
    result.replace('_', ' ');
    result[0] = result.at(0).toUpper();
    return result;
}

QString actionTitle(const QString& action)
{
    const QString value = action.trimmed().toLower();

    if (value == QStringLiteral("login_success"))
        return QStringLiteral("Успешный вход");
    if (value == QStringLiteral("login_failed"))
        return QStringLiteral("Неудачная попытка входа");
    if (value == QStringLiteral("http_request"))
        return QStringLiteral("HTTP-запрос");
    if (value == QStringLiteral("unhandled_exception"))
        return QStringLiteral("Необработанная ошибка");
    if (value == QStringLiteral("server_started"))
        return QStringLiteral("Запуск сервера");
    if (value == QStringLiteral("server_stopped"))
        return QStringLiteral("Остановка сервера");
    if (value == QStringLiteral("invitation_created"))
        return QStringLiteral("Создание приглашения");
    if (value == QStringLiteral("invitation_accepted"))
        return QStringLiteral("Принятие приглашения");
    if (value == QStringLiteral("password_changed"))
        return QStringLiteral("Изменение пароля");
    if (value == QStringLiteral("password_change_required"))
        return QStringLiteral("Требуется смена пароля");
    if (value == QStringLiteral("ssh_login_success"))
        return QStringLiteral("Вход по SSH");
    if (value == QStringLiteral("ssh_login_failed"))
        return QStringLiteral("Неудачный вход по SSH");
    if (value == QStringLiteral("ssh_key_added"))
        return QStringLiteral("Добавлен SSH-ключ");
    if (value == QStringLiteral("ssh_key_removed"))
        return QStringLiteral("Удалён SSH-ключ");
    if (value == QStringLiteral("agent_settings_changed"))
        return QStringLiteral("Изменены настройки агента");
    if (value == QStringLiteral("server_lost"))
        return QStringLiteral("Сервер недоступен");
    if (value == QStringLiteral("controller_lost"))
        return QStringLiteral("Контроллер недоступен");
    if (value == QStringLiteral("server_back"))
        return QStringLiteral("Связь с сервером восстановлена");
    if (value == QStringLiteral("controller_replaced"))
        return QStringLiteral("Включён резервный контроллер");
    if (value == QStringLiteral("controller_restored"))
        return QStringLiteral("Контроллер снова работает");
    if (value == QStringLiteral("connection_warning"))
        return QStringLiteral("Контроллер не видит сервер");
    if (value == QStringLiteral("connection_restored"))
        return QStringLiteral("Контроллер снова видит сервер");
    if (value == QStringLiteral("map_settings_changed"))
        return QStringLiteral("Изменены настройки карты");
    if (value == QStringLiteral("notification_policy_changed"))
        return QStringLiteral("Изменены правила уведомлений");
    if (value == QStringLiteral("account_locked"))
        return QStringLiteral("Учётная запись заблокирована");
    if (value == QStringLiteral("administrator_created"))
        return QStringLiteral("Создан администратор");
    if (value == QStringLiteral("administrator_registered"))
        return QStringLiteral("Администратор завершил регистрацию");
    if (value == QStringLiteral("invitation_recreated"))
        return QStringLiteral("Создана новая ссылка приглашения");
    if (value == QStringLiteral("administrator_deleted"))
        return QStringLiteral("Удалён администратор");
    if (value == QStringLiteral("administrator_access_changed"))
        return QStringLiteral("Изменены права администратора");
    if (value == QStringLiteral("central_started"))
        return QStringLiteral("Запуск Central");
    if (value == QStringLiteral("disk_high"))
        return QStringLiteral("Заканчивается место на диске");
    if (value == QStringLiteral("disk_critical"))
        return QStringLiteral("Диск почти заполнен");
    if (value == QStringLiteral("disk_ok"))
        return QStringLiteral("На диске снова достаточно места");
    if (value == QStringLiteral("memory_high"))
        return QStringLiteral("Память почти заполнена");
    if (value == QStringLiteral("memory_ok"))
        return QStringLiteral("Память снова свободна");
    if (value == QStringLiteral("agent_module_failed"))
        return QStringLiteral("Сбой модуля агента");
    if (value == QStringLiteral("agent_module_ok"))
        return QStringLiteral("Модули агента снова работают");
    if (value == QStringLiteral("user_created"))
        return QStringLiteral("Создан пользователь Linux");
    if (value == QStringLiteral("user_deleted"))
        return QStringLiteral("Удалён пользователь Linux");
    if (value == QStringLiteral("user_modified"))
        return QStringLiteral("Изменён пользователь Linux");

    if (action.trimmed().isEmpty())
        return QStringLiteral("Событие");

    QString result = action;
    result.replace('_', ' ');
    result[0] = result.at(0).toUpper();
    return result;
}

QString levelTitle(const QString& level)
{
    const QString value = level.trimmed().toUpper();

    if (value == QStringLiteral("ERROR") || value == QStringLiteral("FATAL"))
        return QStringLiteral("Ошибка");
    if (value == QStringLiteral("CRITICAL"))
        return QStringLiteral("Критический");
    if (value == QStringLiteral("WARNING") || value == QStringLiteral("WARN"))
        return QStringLiteral("Предупреждение");
    if (value == QStringLiteral("DEBUG"))
        return QStringLiteral("Отладка");
    if (value == QStringLiteral("INFO") || value.isEmpty())
        return QStringLiteral("Информация");

    return level;
}

QString timestampText(const QJsonObject& event)
{
    const QJsonValue timestamp = event.value(QStringLiteral("timestamp"));
    if (timestamp.isDouble())
    {
        const qint64 raw = static_cast<qint64>(timestamp.toDouble());
        const QDateTime dateTime = raw > 100000000000LL
                                       ? QDateTime::fromMSecsSinceEpoch(raw)
                                       : QDateTime::fromSecsSinceEpoch(raw);
        if (dateTime.isValid())
            return dateTime.toLocalTime().toString(QStringLiteral("dd.MM.yyyy HH:mm:ss"));
    }

    QString raw = firstString(
        event,
        {"created_at", "timestamp", "time", "event_time", "occurred_at"});

    if (raw.isEmpty())
        return QStringLiteral("—");

    QDateTime dateTime = QDateTime::fromString(raw, Qt::ISODateWithMs);
    if (!dateTime.isValid())
        dateTime = QDateTime::fromString(raw, Qt::ISODate);
    if (dateTime.isValid())
        return dateTime.toLocalTime().toString(QStringLiteral("dd.MM.yyyy HH:mm:ss"));

    return raw;
}

QString usernameText(const QJsonObject& event)
{
    QString username = firstString(
        event,
        {"username", "user", "actor", "email", "login", "username_attempted"});

    if (username.isEmpty())
    {
        const QJsonObject user = event.value(QStringLiteral("user")).toObject();
        username = firstString(user, {"username", "login", "email", "display_name"});
    }

    if (username.isEmpty())
    {
        const QJsonObject details = event.value(QStringLiteral("details")).toObject();
        username = firstString(
            details,
            {"username", "username_attempted", "attempted_username", "login", "email"});
    }

    return username.isEmpty() ? QStringLiteral("—") : username;
}

QString ipText(const QJsonObject& event)
{
    QString ip = firstString(event, {"ip", "ip_address", "client_ip", "remote_addr"});
    if (ip.isEmpty())
    {
        const QJsonObject details = event.value(QStringLiteral("details")).toObject();
        ip = firstString(details, {"ip", "ip_address", "client_ip", "remote_addr"});
    }
    return ip.isEmpty() ? QStringLiteral("—") : ip;
}

enum class EventOutcome
{
    Unknown,
    Success,
    Failure
};

EventOutcome eventOutcome(const QJsonObject& event)
{
    const QJsonValue success = event.value(QStringLiteral("success"));
    if (success.isBool())
        return success.toBool() ? EventOutcome::Success : EventOutcome::Failure;

    const QJsonValue result = event.value(QStringLiteral("result"));
    if (result.isBool())
        return result.toBool() ? EventOutcome::Success : EventOutcome::Failure;

    const QString action = firstString(event, {"action", "event_type", "type"}).toLower();
    if (action.contains(QStringLiteral("success")) ||
        action.contains(QStringLiteral("succeeded")))
        return EventOutcome::Success;
    if (action.contains(QStringLiteral("failed")) ||
        action.contains(QStringLiteral("failure")) ||
        action.contains(QStringLiteral("denied")) ||
        action.contains(QStringLiteral("exception")))
        return EventOutcome::Failure;

    const QJsonObject details = event.value(QStringLiteral("details")).toObject();
    const QJsonValue detailSuccess = details.value(QStringLiteral("success"));
    if (detailSuccess.isBool())
        return detailSuccess.toBool() ? EventOutcome::Success : EventOutcome::Failure;

    const QJsonValue status = details.contains(QStringLiteral("status"))
                                  ? details.value(QStringLiteral("status"))
                                  : event.value(QStringLiteral("status"));
    if (status.isDouble())
        return status.toInt() < 400 ? EventOutcome::Success : EventOutcome::Failure;

    const QString resultText = firstString(event, {"result", "status", "outcome"}).toLower();
    if (resultText.contains(QStringLiteral("success")) ||
        resultText == QStringLiteral("ok") ||
        resultText == QStringLiteral("успешно"))
        return EventOutcome::Success;
    if (resultText.contains(QStringLiteral("failed")) ||
        resultText.contains(QStringLiteral("error")) ||
        resultText.contains(QStringLiteral("denied")) ||
        resultText.contains(QStringLiteral("неудач")))
        return EventOutcome::Failure;

    return EventOutcome::Unknown;
}

QString outcomeTitle(EventOutcome outcome)
{
    switch (outcome)
    {
    case EventOutcome::Success:
        return QStringLiteral("Успешно");
    case EventOutcome::Failure:
        return QStringLiteral("Неудачно");
    case EventOutcome::Unknown:
    default:
        return QStringLiteral("Зафиксировано");
    }
}

QString descriptionText(const QJsonObject& event)
{
    QString description = firstString(
        event,
        {"description", "message", "summary", "title"});

    const QJsonObject details = event.value(QStringLiteral("details")).toObject();
    if (description.isEmpty())
        description = firstString(details, {"description", "message", "reason"});

    const QString method = firstString(details, {"method", "http_method"});
    const QString path = firstString(details, {"path", "url", "endpoint"});
    const QString status = firstString(details, {"status", "status_code", "http_status"});
    const QString duration = firstString(details, {"duration_ms"});

    if (!method.isEmpty() || !path.isEmpty())
    {
        QString httpSummary = method.toUpper();
        if (!path.isEmpty())
        {
            if (!httpSummary.isEmpty())
                httpSummary += QLatin1Char(' ');
            httpSummary += path;
        }
        if (!status.isEmpty())
            httpSummary += QStringLiteral(" → %1").arg(status);
        if (!duration.isEmpty())
            httpSummary += QStringLiteral(" (%1 мс)").arg(duration);
        return httpSummary;
    }

    if (description.isEmpty())
        description = actionTitle(firstString(event, {"action", "event_type", "type"}));

    return description;
}

QString filterTextForEvent(const QJsonObject& event)
{
    QStringList values;
    values << timestampText(event)
           << levelTitle(firstString(event, {"level", "severity"}))
           << categoryTitle(firstString(event, {"category", "type"}))
           << actionTitle(firstString(event, {"action", "event_type", "type"}))
           << usernameText(event)
           << ipText(event)
           << descriptionText(event)
           << QString::fromUtf8(
                  QJsonDocument(event.value(QStringLiteral("details")).toObject())
                      .toJson(QJsonDocument::Compact));
    return values.join(QLatin1Char(' ')).toLower();
}

QString readableEventDetails(const QJsonObject& event)
{
    QStringList lines;

    const EventOutcome outcome = eventOutcome(event);
    const QString action = actionTitle(
        firstString(event, {"action", "event_type", "type"}));
    const QString category = categoryTitle(
        firstString(event, {"category"}));
    const QString level = levelTitle(
        firstString(event, {"level", "severity"}));

    lines << action.toUpper();
    lines << QString();
    lines << QStringLiteral("СВЕДЕНИЯ О СОБЫТИИ");
    lines << QStringLiteral("Результат: %1").arg(outcomeTitle(outcome));
    lines << QStringLiteral("Уровень: %1").arg(level);
    lines << QStringLiteral("Категория: %1").arg(category);
    lines << QStringLiteral("Действие: %1").arg(action);
    lines << QStringLiteral("Описание: %1").arg(descriptionText(event));
    lines << QString();
    lines << QStringLiteral("ВРЕМЯ И ИСТОЧНИК");
    lines << QStringLiteral("Время: %1").arg(timestampText(event));
    lines << QStringLiteral("Пользователь: %1").arg(usernameText(event));
    lines << QStringLiteral("IP-адрес: %1").arg(ipText(event));

    const QString publicId = firstString(event, {"public_id", "id", "event_id"});
    if (!publicId.isEmpty())
        lines << QStringLiteral("Идентификатор: %1").arg(publicId);

    const QJsonObject details = event.value(QStringLiteral("details")).toObject();
    if (!details.isEmpty())
    {
        lines << QString();
        lines << QStringLiteral("ДОПОЛНИТЕЛЬНАЯ ИНФОРМАЦИЯ");
        appendReadableObject(lines, details);
    }

    const QJsonObject actor = event.value(QStringLiteral("user")).toObject();
    if (!actor.isEmpty())
    {
        lines << QString();
        lines << QStringLiteral("УЧЁТНАЯ ЗАПИСЬ");
        appendReadableObject(lines, actor);
    }

    return lines.join(QLatin1Char('\n'));
}

QString csvCell(QString value)
{
    value.replace('"', QStringLiteral("\"\""));
    return QStringLiteral("\"%1\"").arg(value);
}

int jsonInt(const QJsonObject& object, const QStringList& keys, int fallback)
{
    for (const QString& key : keys)
    {
        const QJsonValue value = object.value(key);
        if (value.isDouble())
            return value.toInt(fallback);
        if (value.isString())
        {
            bool ok = false;
            const int parsed = value.toString().toInt(&ok);
            if (ok)
                return parsed;
        }
    }
    return fallback;
}

QJsonArray extractEventsArray(const QJsonObject& object)
{
    const QStringList directKeys = {
        QStringLiteral("items"),
        QStringLiteral("events"),
        QStringLiteral("results"),
        QStringLiteral("records"),
        QStringLiteral("logs")
    };

    for (const QString& key : directKeys)
    {
        const QJsonValue value = object.value(key);
        if (value.isArray())
            return value.toArray();
    }

    const QJsonValue dataValue = object.value(QStringLiteral("data"));
    if (dataValue.isArray())
        return dataValue.toArray();

    if (dataValue.isObject())
    {
        const QJsonObject dataObject = dataValue.toObject();
        for (const QString& key : directKeys)
        {
            const QJsonValue value = dataObject.value(key);
            if (value.isArray())
                return value.toArray();
        }
    }

    return {};
}

QJsonObject unwrapEvent(const QJsonObject& source)
{
    const QJsonValue nested = source.value(QStringLiteral("event"));
    if (nested.isObject())
    {
        QJsonObject event = nested.toObject();
        for (auto it = source.constBegin(); it != source.constEnd(); ++it)
        {
            if (!event.contains(it.key()) && it.key() != QStringLiteral("event"))
                event.insert(it.key(), it.value());
        }
        return event;
    }
    return source;
}

} // namespace

EventsView::EventsView(
    const QString& apiBaseUrl,
    const QString& token,
    const QString& trustedCertificateFingerprint,
    QWidget* parent)
    : QWidget(parent),
    apiBaseUrl_(apiBaseUrl.trimmed()),
    token_(token.trimmed()),
    trustedCertificateFingerprint_(
        normalizedFingerprint(trustedCertificateFingerprint))
{
    while (apiBaseUrl_.endsWith(QLatin1Char('/')))
        apiBaseUrl_.chop(1);

    network_ = new QNetworkAccessManager(this);
    autoRefreshTimer_ = new QTimer(this);
    autoRefreshTimer_->setInterval(kAutoRefreshIntervalMs);

    buildUi();
    applyStyle();

    connect(
        autoRefreshTimer_,
        &QTimer::timeout,
        this,
        [this]()
        {
            if (!isLoading_)
                loadPage();
        });

    autoRefreshTimer_->start();

    QTimer::singleShot(0, this, &EventsView::reload);
}

EventsView::~EventsView()
{
    stop();
}

void EventsView::buildUi()
{
    auto* rootLayout = new QVBoxLayout(this);
    rootLayout->setContentsMargins(20, 18, 20, 18);
    rootLayout->setSpacing(12);

    // Header
    auto* headerCard = new QFrame(this);
    headerCard->setObjectName(QStringLiteral("eventsHeaderCard"));
    auto* headerLayout = new QHBoxLayout(headerCard);
    headerLayout->setContentsMargins(20, 16, 20, 16);
    headerLayout->setSpacing(12);

    auto* titleLayout = new QVBoxLayout;
    titleLayout->setSpacing(3);

    auto* titleLabel = new QLabel(QStringLiteral("Журнал событий"), headerCard);
    titleLabel->setObjectName(QStringLiteral("eventsTitle"));

    auto* subtitleLabel = new QLabel(
        QStringLiteral("История действий, подключений и системных запросов"),
        headerCard);
    subtitleLabel->setObjectName(QStringLiteral("eventsSubtitle"));

    titleLayout->addWidget(titleLabel);
    titleLayout->addWidget(subtitleLabel);
    headerLayout->addLayout(titleLayout, 1);

    refreshButton_ = new QPushButton(QStringLiteral("Обновить"), headerCard);
    refreshButton_->setObjectName(QStringLiteral("primaryButton"));
    refreshButton_->setCursor(Qt::PointingHandCursor);
    refreshButton_->setMinimumWidth(112);

    exportButton_ = new QPushButton(QStringLiteral("Экспорт CSV"), headerCard);
    exportButton_->setObjectName(QStringLiteral("secondaryButton"));
    exportButton_->setCursor(Qt::PointingHandCursor);
    exportButton_->setMinimumWidth(118);

    headerLayout->addWidget(refreshButton_);
    headerLayout->addWidget(exportButton_);
    rootLayout->addWidget(headerCard);

    // Filters
    auto* filterCard = new QFrame(this);
    filterCard->setObjectName(QStringLiteral("eventsFilterCard"));

    auto* filterLayout = new QHBoxLayout(filterCard);
    filterLayout->setContentsMargins(14, 12, 14, 12);
    filterLayout->setSpacing(10);

    searchEdit_ = new QLineEdit(filterCard);
    searchEdit_->setObjectName(QStringLiteral("eventsSearch"));
    searchEdit_->setPlaceholderText(
        QStringLiteral("Поиск по действию, пользователю, IP или описанию…"));
    searchEdit_->setClearButtonEnabled(true);
    searchEdit_->setMinimumWidth(240);

    categoryFilter_ = new QComboBox(filterCard);
    categoryFilter_->setObjectName(QStringLiteral("eventsCategoryFilter"));
    categoryFilter_->addItem(QStringLiteral("Все категории"), QString());
    categoryFilter_->setMinimumWidth(150);

    levelFilter_ = new QComboBox(filterCard);
    levelFilter_->setObjectName(QStringLiteral("eventsLevelFilter"));
    levelFilter_->addItem(QStringLiteral("Все уровни"), QString());
    levelFilter_->addItem(QStringLiteral("Информация"), QStringLiteral("INFO"));
    levelFilter_->addItem(QStringLiteral("Предупреждение"), QStringLiteral("WARNING"));
    levelFilter_->addItem(QStringLiteral("Ошибка"), QStringLiteral("ERROR"));
    levelFilter_->addItem(QStringLiteral("Критический"), QStringLiteral("CRITICAL"));
    levelFilter_->addItem(QStringLiteral("Отладка"), QStringLiteral("DEBUG"));
    levelFilter_->setMinimumWidth(150);

    resultFilter_ = new QComboBox(filterCard);
    resultFilter_->setObjectName(QStringLiteral("eventsResultFilter"));
    resultFilter_->addItem(QStringLiteral("Любой результат"), QString());
    resultFilter_->addItem(QStringLiteral("Успешные"), QStringLiteral("success"));
    resultFilter_->addItem(QStringLiteral("Неудачные"), QStringLiteral("failure"));
    resultFilter_->addItem(QStringLiteral("Без статуса"), QStringLiteral("unknown"));
    resultFilter_->setMinimumWidth(145);

    filterLayout->addWidget(searchEdit_, 1);
    filterLayout->addWidget(categoryFilter_);
    filterLayout->addWidget(levelFilter_);
    filterLayout->addWidget(resultFilter_);
    rootLayout->addWidget(filterCard);

    // Table and details
    auto* splitter = new QSplitter(Qt::Vertical, this);
    splitter->setObjectName(QStringLiteral("eventsSplitter"));
    splitter->setChildrenCollapsible(false);

    auto* tableCard = new QFrame(splitter);
    tableCard->setObjectName(QStringLiteral("eventsTableCard"));
    auto* tableLayout = new QVBoxLayout(tableCard);
    tableLayout->setContentsMargins(12, 12, 12, 12);
    tableLayout->setSpacing(8);

    auto* tableCaption = new QHBoxLayout;
    auto* tableTitle = new QLabel(QStringLiteral("Записи журнала"), tableCard);
    tableTitle->setObjectName(QStringLiteral("sectionTitle"));
    countLabel_ = new QLabel(QStringLiteral("0 записей"), tableCard);
    countLabel_->setObjectName(QStringLiteral("mutedLabel"));
    tableCaption->addWidget(tableTitle);
    tableCaption->addStretch(1);
    tableCaption->addWidget(countLabel_);
    tableLayout->addLayout(tableCaption);

    eventsTree_ = new QTreeWidget(tableCard);
    eventsTree_->setObjectName(QStringLiteral("eventsTree"));
    eventsTree_->setColumnCount(8);
    eventsTree_->setHeaderLabels({
        QStringLiteral("Время"),
        QStringLiteral("Уровень"),
        QStringLiteral("Категория"),
        QStringLiteral("Действие"),
        QStringLiteral("Пользователь"),
        QStringLiteral("IP-адрес"),
        QStringLiteral("Результат"),
        QStringLiteral("Описание")
    });
    eventsTree_->setRootIsDecorated(false);
    eventsTree_->setItemsExpandable(false);
    eventsTree_->setAlternatingRowColors(true);
    eventsTree_->setSelectionBehavior(QAbstractItemView::SelectRows);
    eventsTree_->setSelectionMode(QAbstractItemView::SingleSelection);
    eventsTree_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    eventsTree_->setUniformRowHeights(true);
    eventsTree_->setSortingEnabled(true);
    eventsTree_->sortByColumn(0, Qt::DescendingOrder);
    eventsTree_->header()->setStretchLastSection(true);
    eventsTree_->header()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    eventsTree_->header()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    eventsTree_->header()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    eventsTree_->header()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    eventsTree_->header()->setSectionResizeMode(4, QHeaderView::ResizeToContents);
    eventsTree_->header()->setSectionResizeMode(5, QHeaderView::ResizeToContents);
    eventsTree_->header()->setSectionResizeMode(6, QHeaderView::ResizeToContents);
    tableLayout->addWidget(eventsTree_, 1);

    auto* detailsCard = new QFrame(splitter);
    detailsCard->setObjectName(QStringLiteral("eventsDetailsCard"));
    auto* detailsLayout = new QVBoxLayout(detailsCard);
    detailsLayout->setContentsMargins(14, 12, 14, 12);
    detailsLayout->setSpacing(8);

    auto* detailsCaption = new QHBoxLayout;
    auto* detailsTitle = new QLabel(QStringLiteral("Подробности события"), detailsCard);
    detailsTitle->setObjectName(QStringLiteral("sectionTitle"));
    detailsCaption->addWidget(detailsTitle);
    detailsCaption->addStretch(1);
    detailsLayout->addLayout(detailsCaption);

    detailsText_ = new QPlainTextEdit(detailsCard);
    detailsText_->setObjectName(QStringLiteral("eventsDetailsText"));
    detailsText_->setReadOnly(true);
    detailsText_->setPlaceholderText(
        QStringLiteral("Выберите событие в таблице, чтобы увидеть подробную информацию."));
    detailsText_->setMinimumHeight(120);
    detailsLayout->addWidget(detailsText_, 1);

    splitter->addWidget(tableCard);
    splitter->addWidget(detailsCard);
    splitter->setStretchFactor(0, 4);
    splitter->setStretchFactor(1, 2);
    splitter->setSizes({520, 230});
    rootLayout->addWidget(splitter, 1);

    // Footer / pagination
    auto* footerCard = new QFrame(this);
    footerCard->setObjectName(QStringLiteral("eventsFooterCard"));
    auto* footerLayout = new QHBoxLayout(footerCard);
    footerLayout->setContentsMargins(12, 8, 12, 8);
    footerLayout->setSpacing(10);

    statusLabel_ = new QLabel(QStringLiteral("Подключение к журналу событий…"), footerCard);
    statusLabel_->setObjectName(QStringLiteral("eventsStatus"));

    previousButton_ = new QPushButton(QStringLiteral("Назад"), footerCard);
    previousButton_->setObjectName(QStringLiteral("secondaryButton"));
    previousButton_->setCursor(Qt::PointingHandCursor);

    pageLabel_ = new QLabel(QStringLiteral("Страница 1 из 1"), footerCard);
    pageLabel_->setObjectName(QStringLiteral("mutedLabel"));
    pageLabel_->setAlignment(Qt::AlignCenter);
    pageLabel_->setMinimumWidth(150);

    nextButton_ = new QPushButton(QStringLiteral("Далее"), footerCard);
    nextButton_->setObjectName(QStringLiteral("secondaryButton"));
    nextButton_->setCursor(Qt::PointingHandCursor);

    footerLayout->addWidget(statusLabel_, 1);
    footerLayout->addWidget(previousButton_);
    footerLayout->addWidget(pageLabel_);
    footerLayout->addWidget(nextButton_);
    rootLayout->addWidget(footerCard);

    connect(refreshButton_, &QPushButton::clicked, this, &EventsView::reload);
    connect(exportButton_, &QPushButton::clicked, this, &EventsView::exportCsv);
    connect(previousButton_, &QPushButton::clicked, this, &EventsView::previousPage);
    connect(nextButton_, &QPushButton::clicked, this, &EventsView::nextPage);
    connect(eventsTree_, &QTreeWidget::itemSelectionChanged,
            this, &EventsView::onSelectionChanged);

    connect(searchEdit_, &QLineEdit::textChanged,
            this, [this](const QString&) { applyFilters(); });
    connect(categoryFilter_, &QComboBox::currentIndexChanged,
            this, [this](int) { applyFilters(); });
    connect(levelFilter_, &QComboBox::currentIndexChanged,
            this, [this](int) { applyFilters(); });
    connect(resultFilter_, &QComboBox::currentIndexChanged,
            this, [this](int) { applyFilters(); });

    detailsText_->setPlainText(
        QStringLiteral("Выберите событие в таблице, чтобы увидеть подробную информацию."));
}

void EventsView::applyStyle()
{
    setStyleSheet(QStringLiteral(R"QSS(
        QWidget {
            background: #F2F1EC;
            color: #252421;
            font-family: "Segoe UI";
            font-size: 9pt;
        }

        QFrame#eventsHeaderCard,
        QFrame#eventsFilterCard,
        QFrame#eventsTableCard,
        QFrame#eventsDetailsCard,
        QFrame#eventsFooterCard {
            background: #FFFFFF;
            border: 1px solid #E5E1D8;
            border-radius: 8px;
        }

        QLabel#eventsTitle {
            color: #252421;
            font-size: 18pt;
            font-weight: 700;
            background: transparent;
        }

        QLabel#eventsSubtitle,
        QLabel#mutedLabel,
        QLabel#eventsStatus {
            color: #77736C;
            background: transparent;
        }

        QLabel#sectionTitle {
            color: #252421;
            font-size: 10pt;
            font-weight: 700;
            background: transparent;
        }

        QLineEdit,
        QComboBox,
        QPlainTextEdit,
        QTreeWidget {
            background: #FFFFFF;
            color: #252421;
            border: 1px solid #DEDAD1;
            border-radius: 6px;
            padding: 7px 9px;
            selection-background-color: #FBEDE3;
            selection-color: #252421;
        }

        QLineEdit:focus,
        QComboBox:focus,
        QPlainTextEdit:focus,
        QTreeWidget:focus {
            border: 1px solid #D66C35;
        }

        QComboBox::drop-down {
            border: none;
            width: 22px;
        }

        QComboBox QAbstractItemView {
            background: #FFFFFF;
            color: #252421;
            selection-background-color: #FBEDE3;
            selection-color: #252421;
            border: 1px solid #DEDAD1;
        }

        QTreeWidget {
            padding: 3px;
            alternate-background-color: #FAF9F6;
            outline: 0;
        }

        QTreeWidget::item {
            min-height: 29px;
            padding: 4px 5px;
            border-bottom: 1px solid #F0EDE7;
        }

        QTreeWidget::item:selected {
            background: #FBEDE3;
            color: #252421;
        }

        QHeaderView::section {
            background: #F7F6F2;
            color: #514E48;
            border: none;
            border-bottom: 1px solid #E5E1D8;
            padding: 8px 7px;
            font-weight: 700;
        }

        QPlainTextEdit {
            background: #FCFBF8;
            border: 1px solid #E5E1D8;
            padding: 10px;
            font-family: "Consolas", "Segoe UI";
            font-size: 9pt;
        }

        QPushButton {
            border-radius: 6px;
            padding: 8px 13px;
            min-height: 18px;
            font-weight: 600;
        }

        QPushButton#primaryButton {
            background: #D66C35;
            color: #FFFFFF;
            border: 1px solid #D66C35;
        }

        QPushButton#primaryButton:hover {
            background: #BE5B2A;
            border-color: #BE5B2A;
        }

        QPushButton#primaryButton:disabled {
            background: #D8B29D;
            border-color: #D8B29D;
            color: #F8F4F0;
        }

        QPushButton#secondaryButton {
            background: #FFFFFF;
            color: #34312C;
            border: 1px solid #DEDAD1;
        }

        QPushButton#secondaryButton:hover {
            background: #F7F5F0;
            border-color: #C9C2B7;
        }

        QPushButton#secondaryButton:disabled {
            background: #F5F3EF;
            color: #A6A198;
            border-color: #EAE7E0;
        }

        QSplitter::handle {
            background: #E5E1D8;
            height: 5px;
        }
    )QSS"));
}

void EventsView::reload()
{
    currentPage_ = 1;
    loadPage();
}

void EventsView::stop()
{
    if (autoRefreshTimer_)
        autoRefreshTimer_->stop();

    if (activeReply_)
    {
        disconnect(activeReply_, nullptr, this, nullptr);
        activeReply_->abort();
        activeReply_->deleteLater();
        activeReply_.clear();
    }

    isLoading_ = false;
}

void EventsView::loadPage()
{
    if (isLoading_)
        return;

    if (apiBaseUrl_.isEmpty())
    {
        setStatus(QStringLiteral("Не задан адрес Central API."), true);
        return;
    }

    if (token_.isEmpty())
    {
        setStatus(QStringLiteral("Отсутствует токен авторизации."), true);
        return;
    }

    static const QRegularExpression fingerprintPattern(QStringLiteral("^[0-9A-F]{64}$"));
    if (!fingerprintPattern.match(trustedCertificateFingerprint_).hasMatch())
    {
        setStatus(QStringLiteral("Некорректный SHA-256 отпечаток сертификата. Запрос отменён."), true);
        return;
    }

    QUrl url(apiBaseUrl_ + QStringLiteral("/api/v1/admin/events"));
    QUrlQuery query;
    // Support both common pagination conventions used by FastAPI endpoints.
    // FastAPI ignores query parameters that the selected route does not declare.
    query.addQueryItem(QStringLiteral("page"), QString::number(currentPage_));
    query.addQueryItem(QStringLiteral("page_size"), QString::number(pageSize_));
    query.addQueryItem(QStringLiteral("limit"), QString::number(pageSize_));
    query.addQueryItem(QStringLiteral("offset"), QString::number((currentPage_ - 1) * pageSize_));
    url.setQuery(query);

    QNetworkRequest request(url);
    request.setRawHeader("Authorization", "Bearer " + token_.toUtf8());
    request.setRawHeader("Accept", "application/json");
    request.setHeader(
        QNetworkRequest::ContentTypeHeader,
        QStringLiteral("application/json"));
    request.setTransferTimeout(kRequestTimeoutMs);

    isLoading_ = true;
    refreshButton_->setEnabled(false);
    refreshButton_->setText(QStringLiteral("Загрузка…"));
    setStatus(QStringLiteral("Загрузка событий…"));

    QNetworkReply* reply = network_->get(request);
    activeReply_ = reply;

    configureCertificatePinning(
        reply,
        trustedCertificateFingerprint_,
        this);

    connect(
        reply,
        &QNetworkReply::finished,
        this,
        [this, reply]() { handleReply(reply); });
}

void EventsView::handleReply(QNetworkReply* reply)
{
    if (!reply)
        return;

    const QByteArray body = reply->readAll();
    const QNetworkReply::NetworkError networkError = reply->error();
    const QString networkErrorText = reply->errorString();
    const int httpStatus = reply->attribute(
                                    QNetworkRequest::HttpStatusCodeAttribute).toInt();

    if (activeReply_ == reply)
        activeReply_.clear();

    reply->deleteLater();
    isLoading_ = false;
    refreshButton_->setEnabled(true);
    refreshButton_->setText(QStringLiteral("Обновить"));

    if (networkError != QNetworkReply::NoError)
    {
        QString message = QStringLiteral("Не удалось загрузить журнал: %1")
                              .arg(networkErrorText);
        if (httpStatus > 0)
            message += QStringLiteral(" (HTTP %1)").arg(httpStatus);
        setStatus(message, true);
        return;
    }

    parseReply(body, httpStatus);
}

void EventsView::parseReply(const QByteArray& body, int httpStatus)
{
    QJsonParseError parseError;
    const QJsonDocument document = QJsonDocument::fromJson(body, &parseError);

    if (parseError.error != QJsonParseError::NoError)
    {
        setStatus(
            QStringLiteral("Central API вернул некорректный JSON: %1")
                .arg(parseError.errorString()),
            true);
        return;
    }

    if (httpStatus >= 400)
    {
        QString reason = QStringLiteral("HTTP %1").arg(httpStatus);
        if (document.isObject())
        {
            const QJsonObject object = document.object();
            const QString detail = firstString(object, {"detail", "message", "error"});
            if (!detail.isEmpty())
                reason += QStringLiteral(" — ") + detail;
        }
        setStatus(QStringLiteral("Ошибка получения журнала: %1").arg(reason), true);
        return;
    }

    QJsonObject root;
    if (document.isObject())
        root = document.object();

    QJsonArray items;
    if (document.isArray())
        items = document.array();
    else
        items = extractEventsArray(root);

    if (!document.isArray() && items.isEmpty() && !root.isEmpty())
    {
        const QString detail = firstString(root, {"detail", "message", "error"});
        if (!detail.isEmpty())
        {
            setStatus(QStringLiteral("Central API: %1").arg(detail), true);
            return;
        }
    }

    pageEvents_.clear();
    pageEvents_.reserve(items.size());

    for (const QJsonValue& value : items)
    {
        if (value.isObject())
            pageEvents_.append(unwrapEvent(value.toObject()));
    }

    QJsonObject paginationObject = root;
    if (root.value(QStringLiteral("data")).isObject())
        paginationObject = root.value(QStringLiteral("data")).toObject();
    if (paginationObject.value(QStringLiteral("pagination")).isObject())
        paginationObject = paginationObject.value(QStringLiteral("pagination")).toObject();
    else if (root.value(QStringLiteral("pagination")).isObject())
        paginationObject = root.value(QStringLiteral("pagination")).toObject();

    totalEvents_ = jsonInt(
        paginationObject,
        {QStringLiteral("total"), QStringLiteral("total_count"),
         QStringLiteral("count"), QStringLiteral("total_items")},
        pageEvents_.size());

    const int reportedPages = jsonInt(
        paginationObject,
        {QStringLiteral("total_pages"), QStringLiteral("pages")},
        0);

    if (reportedPages > 0)
        totalPages_ = reportedPages;
    else
        totalPages_ = qMax(1, (totalEvents_ + pageSize_ - 1) / pageSize_);

    currentPage_ = qBound(1, currentPage_, totalPages_);

    if (totalEvents_ == 0)
        totalEvents_ = pageEvents_.size();

    renderEvents();
    updatePagination();

    const QString message = pageEvents_.isEmpty()
                                ? QStringLiteral("Журнал событий пуст.")
                                : QStringLiteral("Загружено записей: %1. Автообновление включено.")
                                      .arg(pageEvents_.size());
    setStatus(message);
}

void EventsView::renderEvents()
{
    eventsTree_->setSortingEnabled(false);
    eventsTree_->clear();
    displayedEvents_.clear();

    // Refresh category choices while preserving the selected category.
    const QString selectedCategory = categoryFilter_->currentData().toString();
    QSet<QString> categories;
    for (const QJsonObject& event : pageEvents_)
    {
        const QString category = firstString(event, {"category"});
        if (!category.isEmpty())
            categories.insert(category);
    }

    categoryFilter_->blockSignals(true);
    categoryFilter_->clear();
    categoryFilter_->addItem(QStringLiteral("Все категории"), QString());
    QStringList sortedCategories = categories.values();
    std::sort(sortedCategories.begin(), sortedCategories.end(),
              [](const QString& left, const QString& right)
              {
                  return categoryTitle(left).localeAwareCompare(categoryTitle(right)) < 0;
              });
    for (const QString& category : sortedCategories)
        categoryFilter_->addItem(categoryTitle(category), category);

    const int categoryIndex = categoryFilter_->findData(selectedCategory);
    categoryFilter_->setCurrentIndex(categoryIndex >= 0 ? categoryIndex : 0);
    categoryFilter_->blockSignals(false);

    applyFilters();
}

void EventsView::applyFilters()
{
    if (!eventsTree_)
        return;

    const QString search = searchEdit_->text().trimmed().toLower();
    const QString selectedCategory = categoryFilter_->currentData().toString();
    const QString selectedLevel = levelFilter_->currentData().toString().toUpper();
    const QString selectedResult = resultFilter_->currentData().toString();

    eventsTree_->setSortingEnabled(false);
    eventsTree_->clear();
    displayedEvents_.clear();

    for (const QJsonObject& event : pageEvents_)
    {
        const QString category = firstString(event, {"category"});
        const QString level = firstString(event, {"level", "severity"}).toUpper();
        const EventOutcome outcome = eventOutcome(event);

        if (!selectedCategory.isEmpty() && category != selectedCategory)
            continue;

        if (!selectedLevel.isEmpty() && level != selectedLevel)
            continue;

        if (selectedResult == QStringLiteral("success") && outcome != EventOutcome::Success)
            continue;
        if (selectedResult == QStringLiteral("failure") && outcome != EventOutcome::Failure)
            continue;
        if (selectedResult == QStringLiteral("unknown") && outcome != EventOutcome::Unknown)
            continue;

        if (!search.isEmpty() && !filterTextForEvent(event).contains(search))
            continue;

        const int sourceIndex = displayedEvents_.size();
        displayedEvents_.append(event);

        auto* item = new QTreeWidgetItem(eventsTree_);
        item->setData(0, Qt::UserRole, sourceIndex);
        item->setText(0, timestampText(event));
        item->setText(1, levelTitle(level));
        item->setText(2, categoryTitle(category));
        item->setText(3, actionTitle(
                             firstString(event, {"action", "event_type", "type"})));
        item->setText(4, usernameText(event));
        item->setText(5, ipText(event));
        item->setText(6, outcomeTitle(outcome));
        item->setText(7, descriptionText(event));
        item->setToolTip(7, descriptionText(event));

        const QColor foreground = outcome == EventOutcome::Success
                                      ? kSuccessColor
                                      : outcome == EventOutcome::Failure
                                            ? kFailureColor
                                            : kTextColor;

        item->setForeground(1, QBrush(
                                   level.toLower() == QStringLiteral("error") ||
                                           level.toLower() == QStringLiteral("critical")
                                       ? kFailureColor
                                       : level.toLower() == QStringLiteral("warning")
                                             ? kWarningColor
                                             : kSecondaryTextColor));
        item->setForeground(3, QBrush(foreground));
        item->setForeground(6, QBrush(foreground));

        if (outcome == EventOutcome::Success)
            item->setBackground(6, QBrush(kSuccessBackground));
        else if (outcome == EventOutcome::Failure)
            item->setBackground(6, QBrush(kFailureBackground));
        else
            item->setBackground(6, QBrush(kWarningBackground));
    }

    eventsTree_->setSortingEnabled(true);
    eventsTree_->sortItems(0, Qt::DescendingOrder);

    countLabel_->setText(
        QStringLiteral("Показано %1 из %2 на этой странице")
            .arg(displayedEvents_.size())
            .arg(pageEvents_.size()));

    if (displayedEvents_.isEmpty())
    {
        detailsText_->setPlainText(
            pageEvents_.isEmpty()
                ? QStringLiteral("Для выбранного периода записей пока нет.")
                : QStringLiteral("По заданным фильтрам события не найдены."));
    }
    else
    {
        eventsTree_->setCurrentItem(eventsTree_->topLevelItem(0));
        onSelectionChanged();
    }
}

void EventsView::onSelectionChanged()
{
    const QList<QTreeWidgetItem*> selected = eventsTree_->selectedItems();
    if (selected.isEmpty())
    {
        detailsText_->setPlainText(
            QStringLiteral("Выберите событие в таблице, чтобы увидеть подробную информацию."));
        return;
    }

    const int index = selected.first()->data(0, Qt::UserRole).toInt();
    if (index < 0 || index >= displayedEvents_.size())
    {
        detailsText_->clear();
        return;
    }

    const QJsonObject event = displayedEvents_.at(index);
    detailsText_->setPlainText(readableEventDetails(event));

    const EventOutcome outcome = eventOutcome(event);
    if (outcome == EventOutcome::Success)
        detailsText_->setStyleSheet(QStringLiteral(
            "QPlainTextEdit { border: 1px solid #BFDCC8; border-left: 4px solid #287A50; }"));
    else if (outcome == EventOutcome::Failure)
        detailsText_->setStyleSheet(QStringLiteral(
            "QPlainTextEdit { border: 1px solid #E8C5BF; border-left: 4px solid #B64236; }"));
    else
        detailsText_->setStyleSheet(QStringLiteral(
            "QPlainTextEdit { border: 1px solid #E5D5B2; border-left: 4px solid #9A6A22; }"));
}

void EventsView::exportCsv()
{
    if (displayedEvents_.isEmpty())
    {
        setStatus(QStringLiteral("Нет записей для экспорта."), true);
        return;
    }

    const QString path = QFileDialog::getSaveFileName(
        this,
        QStringLiteral("Экспорт журнала событий"),
        QStringLiteral("serverguard-events.csv"),
        QStringLiteral("CSV-файлы (*.csv)") );

    if (path.isEmpty())
        return;

    QFile file(path);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate))
    {
        setStatus(QStringLiteral("Не удалось создать CSV-файл: %1").arg(file.errorString()), true);
        return;
    }

    QByteArray csv;
    csv.append("\xEF\xBB\xBF");

    const QStringList headers = {
        QStringLiteral("Время"),
        QStringLiteral("Уровень"),
        QStringLiteral("Категория"),
        QStringLiteral("Действие"),
        QStringLiteral("Пользователь"),
        QStringLiteral("IP-адрес"),
        QStringLiteral("Результат"),
        QStringLiteral("Описание"),
        QStringLiteral("Дополнительные данные")
    };

    QStringList headerCells;
    for (const QString& header : headers)
        headerCells.append(csvCell(header));
    csv.append(headerCells.join(QLatin1Char(';')).toUtf8());
    csv.append("\r\n");

    for (const QJsonObject& event : displayedEvents_)
    {
        const QJsonObject details = event.value(QStringLiteral("details")).toObject();
        const QString detailsText = QString::fromUtf8(
            QJsonDocument(details).toJson(QJsonDocument::Compact));

        const QStringList values = {
            timestampText(event),
            levelTitle(firstString(event, {"level", "severity"})),
            categoryTitle(firstString(event, {"category"})),
            actionTitle(firstString(event, {"action", "event_type", "type"})),
            usernameText(event),
            ipText(event),
            outcomeTitle(eventOutcome(event)),
            descriptionText(event),
            detailsText
        };

        QStringList cells;
        for (const QString& value : values)
            cells.append(csvCell(value));
        csv.append(cells.join(QLatin1Char(';')).toUtf8());
        csv.append("\r\n");
    }

    const qint64 written = file.write(csv);
    file.close();

    if (written != csv.size())
    {
        setStatus(QStringLiteral("CSV-файл записан не полностью."), true);
        return;
    }

    setStatus(QStringLiteral("Экспортировано записей: %1.").arg(displayedEvents_.size()));
}

void EventsView::previousPage()
{
    if (currentPage_ <= 1 || isLoading_)
        return;

    --currentPage_;
    loadPage();
}

void EventsView::nextPage()
{
    if (currentPage_ >= totalPages_ || isLoading_)
        return;

    ++currentPage_;
    loadPage();
}

void EventsView::updatePagination()
{
    pageLabel_->setText(
        QStringLiteral("Страница %1 из %2").arg(currentPage_).arg(totalPages_));
    previousButton_->setEnabled(currentPage_ > 1 && !isLoading_);
    nextButton_->setEnabled(currentPage_ < totalPages_ && !isLoading_);
}

void EventsView::setStatus(const QString& message, bool isError)
{
    statusLabel_->setText(message);
    statusLabel_->setStyleSheet(
        isError
            ? QStringLiteral("color: #B64236; background: transparent;")
            : QStringLiteral("color: #77736C; background: transparent;"));
    updatePagination();
}
