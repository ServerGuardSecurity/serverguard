#include "eventsview.h"

#include "super_admin/assets/porttexts.h"
#include "common/i18n/centraltexts.h"
#include "common/apiclient.h"

#include <QAbstractItemView>
#include <QBrush>
#include <QColor>
#include <QComboBox>
#include <QDateTime>
#include <QFile>
#include <QFileDialog>
#include <QFrame>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QHash>
#include <QObject>
#include <QSet>
#include <QStringList>
#include <QDebug>
#include <QJsonArray>
#include <QJsonValue>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSplitter>
#include <QTimer>
#include <QTreeWidget>
#include <QTreeWidgetItem>
#include <QUrlQuery>
#include <QVBoxLayout>

#include <algorithm>
#include <initializer_list>

namespace
{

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
        return QObject::tr("Not specified");

    if (value.isString())
        return value.toString();

    if (value.isBool())
        return value.toBool()
                   ? QObject::tr("Yes")
                   : QObject::tr("No");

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
        return QObject::tr("Additional data");

    return QObject::tr("Not specified");
}

QString detailKeyTitle(const QString& key)
{
    static const QHash<QString, QString> titles = {
        {QStringLiteral("method"), QObject::tr("Request method")},
        {QStringLiteral("path"), QObject::tr("Request path")},
        {QStringLiteral("status"), QObject::tr("HTTP response code")},
        {QStringLiteral("duration_ms"), QObject::tr("Processing time")},
        {QStringLiteral("reason"), QObject::tr("Reason")},
        {QStringLiteral("description"), QObject::tr("Description")},
        {QStringLiteral("message"), QObject::tr("Message")},
        {QStringLiteral("username"), QObject::tr("User")},
        {QStringLiteral("username_attempted"), QObject::tr("Entered login")},
        {QStringLiteral("attempted_username"), QObject::tr("Entered login")},
        {QStringLiteral("email"), QObject::tr("Email")},
        {QStringLiteral("login"), QObject::tr("Login")},
        {QStringLiteral("role"), QObject::tr("Role")},
        {QStringLiteral("ip"), QObject::tr("IP address")},
        {QStringLiteral("ip_address"), QObject::tr("IP address")},
        {QStringLiteral("user_agent"), QObject::tr("Browser / client")},
        {QStringLiteral("attempt"), QObject::tr("Attempt")},
        {QStringLiteral("attempts"), QObject::tr("Number of attempts")},
        {QStringLiteral("locked"), QObject::tr("Account locked")},
        {QStringLiteral("expires_at"), QObject::tr("Valid until", "expiry")},
        {QStringLiteral("created_at"), QObject::tr("Creation date")},
        {QStringLiteral("server"), QObject::tr("Server")},
        {QStringLiteral("hostname"), QObject::tr("Node name")},
        {QStringLiteral("port"), QObject::tr("Port")},
        {QStringLiteral("operation"), QObject::tr("Operation")},
        {QStringLiteral("resource"), QObject::tr("Resource")},
        {QStringLiteral("success"), QObject::tr("Success")},
        {QStringLiteral("event_type"), QObject::tr("Event type")},
        {QStringLiteral("category"), QObject::tr("Category")},
        {QStringLiteral("level"), QObject::tr("Level")},
        {QStringLiteral("result"), QObject::tr("Result")},
        {QStringLiteral("status_code"), QObject::tr("HTTP response code")},
        {QStringLiteral("organization"), QObject::tr("Organization")},
        {QStringLiteral("organization_id"), QObject::tr("Organization ID")},
        {QStringLiteral("user_id"), QObject::tr("User ID")},
        {QStringLiteral("source_ip"), QObject::tr("Source IP address")},
        {QStringLiteral("usernames"), QObject::tr("User names")},
        {QStringLiteral("methods"), QObject::tr("Sign-in methods")},
        {QStringLiteral("first_at"), QObject::tr("First attempt")},
        {QStringLiteral("last_at"), QObject::tr("Last attempt")},
        {QStringLiteral("occurred_at"), QObject::tr("Sign-in time")},
        {QStringLiteral("key"), QObject::tr("Key")},
        {QStringLiteral("key_type"), QObject::tr("Key type")},
        {QStringLiteral("fingerprint"), QObject::tr("Key fingerprint")},
        {QStringLiteral("file"), QObject::tr("File")},
        {QStringLiteral("line"), QObject::tr("Line")},
        {QStringLiteral("home"), QObject::tr("Home directory")},
        {QStringLiteral("shell"), QObject::tr("Shell")},
        {QStringLiteral("changes"), QObject::tr("Changes")},
        {QStringLiteral("old"), QObject::tr("Before")},
        {QStringLiteral("modules"), QObject::tr("Modules")},
        {QStringLiteral("restart"), QObject::tr("Agent restart")},
        {QStringLiteral("interval_seconds"), QObject::tr("Telemetry interval, s")},
        {QStringLiteral("security_scan_interval"), QObject::tr("Security check interval, s")},
        {QStringLiteral("new"), QObject::tr("After")},
        {QStringLiteral("protocol"), QObject::tr("Protocol")},
        {QStringLiteral("addresses"), QObject::tr("Addresses")},
        {QStringLiteral("exposure"), QObject::tr("Who can reach it")},
        {QStringLiteral("program"), QObject::tr("Program")},
        {QStringLiteral("path"), QObject::tr("Program file")},
        {QStringLiteral("previous_path"), QObject::tr("Previous program file")},
        {QStringLiteral("unit"), QObject::tr("Service of the system")},
        {QStringLiteral("service"), QObject::tr("Service")},
        {QStringLiteral("reasons"), QObject::tr("Reasons")},
        {QStringLiteral("kind"), QObject::tr("Kind")},
        {QStringLiteral("connections"), QObject::tr("Number of connections")},
        {QStringLiteral("pid"), QObject::tr("Process number (PID)")},
        {QStringLiteral("local_port"), QObject::tr("Port on the server")},
        {QStringLiteral("remote_port"), QObject::tr("Port of the other side")},
        {QStringLiteral("count"), QObject::tr("Count")},
        {QStringLiteral("ports"), QObject::tr("Ports")},
        {QStringLiteral("public_id"), QObject::tr("Public ID")},
        {QStringLiteral("chain"), QObject::tr("Chain of the message")},
        {QStringLiteral("cause"), QObject::tr("Cause")},
        {QStringLiteral("no_answer_since"), QObject::tr("No answer since")},
        {QStringLiteral("neighbours_also_failed"), QObject::tr("Neighbours that also failed")}
    };

    const auto it = titles.constFind(key.toLower());
    if (it != titles.cend())
        return it.value();

    QString readable = key;
    readable.replace('_', ' ');
    readable = readable.trimmed();

    if (readable.isEmpty())
        return QObject::tr("Field");

    readable[0] = readable.at(0).toUpper();
    return readable;
}

QString detailValueText(const QString& key, const QJsonValue& value)
{
    if (value.isNull() || value.isUndefined())
        return QObject::tr("Not specified");

    if (value.isBool())
    {
        const bool enabled = value.toBool();
        if (key == QStringLiteral("success"))
            return enabled ? QObject::tr("Success")
                           : QObject::tr("Failed");
        if (key == QStringLiteral("locked"))
            return enabled ? QObject::tr("Yes") : QObject::tr("No");
        return enabled ? QObject::tr("Yes") : QObject::tr("No");
    }

    if (value.isDouble())
    {
        const double number = value.toDouble();
        if (key == QStringLiteral("duration_ms"))
            return QObject::tr("%1 ms").arg(QString::number(number, 'g', 8));
        return QString::number(number, 'g', 12);
    }

    if (value.isString())
    {
        QString text = value.toString();
        if (key == QStringLiteral("exposure"))
            return PortTexts::exposure(text);
        if (key == QStringLiteral("kind"))
            return PortTexts::flood(text);
        if (key == QStringLiteral("success"))
        {
            const QString normalized = text.trimmed().toLower();
            if (normalized == QStringLiteral("true") ||
                normalized == QStringLiteral("success") ||
                normalized == QStringLiteral("ok"))
                return QObject::tr("Success");
            if (normalized == QStringLiteral("false") ||
                normalized == QStringLiteral("failed") ||
                normalized == QStringLiteral("error"))
                return QObject::tr("Failed");
        }
        return text.isEmpty() ? QObject::tr("Not specified") : text;
    }

    return QObject::tr("Additional data");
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
                             QObject::tr(": No data"));
            }
            else
            {
                lines.append(indent + detailKeyTitle(key) + QStringLiteral(":"));
                for (int i = 0; i < array.size(); ++i)
                {
                    const QJsonValue child = array.at(i);
                    if (child.isObject())
                    {
                        lines.append(indent + QObject::tr("  Entry %1:").arg(i + 1));
                        appendReadableObject(lines, child.toObject(), depth + 2);
                    }
                    else
                    {
                        lines.append(indent + QStringLiteral("  • ") +
                                     (key == QStringLiteral("reasons")
                                          ? PortTexts::risk(child.toString()).title
                                          : jsonValueToText(child)));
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
        return QObject::tr("Access");
    if (value == QStringLiteral("auth") || value == QStringLiteral("authentication"))
        return QObject::tr("Authentication");
    if (value == QStringLiteral("system"))
        return QObject::tr("System");
    if (value == QStringLiteral("errors") || value == QStringLiteral("error"))
        return QObject::tr("Errors");
    if (value == QStringLiteral("security"))
        return QObject::tr("Security");
    if (value == QStringLiteral("admin") || value == QStringLiteral("administration"))
        return QObject::tr("Administration");
    if (value == QStringLiteral("infrastructure"))
        return QObject::tr("Infrastructure");
    if (value == QStringLiteral("users") || value == QStringLiteral("user"))
        return QObject::tr("Users");

    if (category.trimmed().isEmpty())
        return QObject::tr("No category");

    QString result = category;
    result.replace('_', ' ');
    result[0] = result.at(0).toUpper();
    return result;
}

QString actionTitle(const QString& action)
{
    const QString value = action.trimmed().toLower();

    if (value == QStringLiteral("login_success"))
        return QObject::tr("Successful sign-in");
    if (value == QStringLiteral("login_failed"))
        return QObject::tr("Failed sign-in attempt");
    if (value == QStringLiteral("http_request"))
        return QObject::tr("HTTP request");
    if (value == QStringLiteral("unhandled_exception"))
        return QObject::tr("Unhandled error");
    if (value == QStringLiteral("server_started"))
        return QObject::tr("Server started");
    if (value == QStringLiteral("server_stopped"))
        return QObject::tr("Server stopped");
    if (value == QStringLiteral("invitation_created"))
        return QObject::tr("Invitation created");
    if (value == QStringLiteral("invitation_accepted"))
        return QObject::tr("Invitation accepted");
    if (value == QStringLiteral("password_changed"))
        return QObject::tr("Password changed");
    if (value == QStringLiteral("password_change_required"))
        return QObject::tr("Password change required");
    if (value == QStringLiteral("ssh_login_success"))
        return QObject::tr("SSH sign-in");
    if (value == QStringLiteral("ssh_login_failed"))
        return QObject::tr("Failed SSH sign-in");
    if (value == QStringLiteral("ssh_key_added"))
        return QObject::tr("SSH key added");
    if (value == QStringLiteral("ssh_key_removed"))
        return QObject::tr("SSH key removed");
    if (value == QStringLiteral("agent_settings_changed"))
        return QObject::tr("Agent settings changed");
    if (value == QStringLiteral("server_lost"))
        return QObject::tr("Server unavailable");
    if (value == QStringLiteral("controller_lost"))
        return QObject::tr("Controller unavailable");
    if (value == QStringLiteral("server_back"))
        return QObject::tr("Connection to the server restored");
    if (value == QStringLiteral("controller_replaced"))
        return QObject::tr("Backup controller activated");
    if (value == QStringLiteral("controller_restored"))
        return QObject::tr("Controller is working again");
    if (value == QStringLiteral("connection_warning"))
        return QObject::tr("Controller cannot see the server");
    if (value == QStringLiteral("central_unreachable"))
        return QObject::tr("Server cannot reach Central");
    if (value == QStringLiteral("central_outage_log"))
        return QObject::tr("Log of the time without Central");
    if (value == QStringLiteral("connection_restored"))
        return QObject::tr("Controller sees the server again");
    if (value == QStringLiteral("map_settings_changed"))
        return QObject::tr("Map settings changed");
    if (value == QStringLiteral("notification_policy_changed"))
        return QObject::tr("Notification rules changed");
    if (value == QStringLiteral("account_locked"))
        return QObject::tr("Account locked");
    if (value == QStringLiteral("administrator_created"))
        return QObject::tr("Administrator created", "event");
    if (value == QStringLiteral("administrator_registered"))
        return QObject::tr("Administrator completed registration");
    if (value == QStringLiteral("invitation_recreated"))
        return QObject::tr("New invitation link created");
    if (value == QStringLiteral("administrator_deleted"))
        return QObject::tr("Administrator deleted");
    if (value == QStringLiteral("administrator_access_changed"))
        return QObject::tr("Administrator permissions changed");
    if (value == QStringLiteral("central_started"))
        return QObject::tr("Central started");
    if (value == QStringLiteral("disk_high"))
        return QObject::tr("Disk space is running low");
    if (value == QStringLiteral("disk_critical"))
        return QObject::tr("Disk is almost full");
    if (value == QStringLiteral("disk_ok"))
        return QObject::tr("Enough disk space again");
    if (value == QStringLiteral("memory_high"))
        return QObject::tr("Memory is almost full");
    if (value == QStringLiteral("memory_ok"))
        return QObject::tr("Memory is free again");
    if (value == QStringLiteral("agent_module_failed"))
        return QObject::tr("Agent module failure");
    if (value == QStringLiteral("agent_module_ok"))
        return QObject::tr("Agent modules are working again");
    if (value == QStringLiteral("port_opened"))
        return QObject::tr("New open port");
    if (value == QStringLiteral("port_closed"))
        return QObject::tr("Port closed");
    if (value == QStringLiteral("port_owner_changed"))
        return QObject::tr("Port taken by another program");
    if (value == QStringLiteral("port_exposed"))
        return QObject::tr("Risky port is reachable from the network");
    if (value == QStringLiteral("port_suspicious"))
        return QObject::tr("Suspicious program on a port");
    if (value == QStringLiteral("reverse_shell"))
        return QObject::tr("Command shell controlled over the network");
    if (value == QStringLiteral("connection_flood"))
        return QObject::tr("Too many connections");
    if (value == QStringLiteral("user_created"))
        return QObject::tr("Linux user created");
    if (value == QStringLiteral("user_deleted"))
        return QObject::tr("Linux user deleted");
    if (value == QStringLiteral("user_modified"))
        return QObject::tr("Linux user modified");

    if (action.trimmed().isEmpty())
        return QObject::tr("Event");

    QString result = action;
    result.replace('_', ' ');
    result[0] = result.at(0).toUpper();
    return result;
}

QString levelTitle(const QString& level)
{
    const QString value = level.trimmed().toUpper();

    if (value == QStringLiteral("ERROR") || value == QStringLiteral("FATAL"))
        return QObject::tr("Error");
    if (value == QStringLiteral("CRITICAL"))
        return QObject::tr("Critical");
    if (value == QStringLiteral("WARNING") || value == QStringLiteral("WARN"))
        return QObject::tr("Warning");
    if (value == QStringLiteral("DEBUG"))
        return QObject::tr("Debug");
    if (value == QStringLiteral("INFO") || value.isEmpty())
        return QObject::tr("Information");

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
        return QObject::tr("Success");
    case EventOutcome::Failure:
        return QObject::tr("Failed", "result");
    case EventOutcome::Unknown:
    default:
        return QObject::tr("Recorded");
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
    description = centralText(description);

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
            httpSummary += QObject::tr(" (%1 ms)").arg(duration);
        return httpSummary;
    }

    if (description.isEmpty())
        description = actionTitle(firstString(event, {"action", "event_type", "type"}));

    return description;
}

// Whether the server itself said it, or somebody else said it about the server.
QString deliveryTitle(const QJsonObject& event)
{
    const QString delivery = event.value(QStringLiteral("delivery")).toString();
    if (delivery == QStringLiteral("direct"))
        return QObject::tr("Directly from the server");
    if (delivery == QStringLiteral("relayed"))
        return QObject::tr("Through an intermediary");
    if (delivery == QStringLiteral("central"))
        return QObject::tr("Observed by Central");
    if (delivery == QStringLiteral("neighbours"))
        return QObject::tr("From the server, through neighbours");
    return QStringLiteral("—");
}

// Agent Relay v2: server -> neighbours -> Central.
QString deliveryWay(const QJsonObject& event)
{
    QStringList way;
    for (const QJsonValue& hop : event.value(QStringLiteral("delivery_path")).toArray())
        way << hop.toString();
    if (way.isEmpty())
        return QString();
    way.prepend(event.value(QStringLiteral("details")).toObject().value(QStringLiteral("server")).toString());
    way.append(QStringLiteral("Central"));
    return way.join(QStringLiteral(" → "));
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
           << deliveryTitle(event)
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
    lines << QObject::tr("EVENT DETAILS");
    lines << QObject::tr("Result: %1").arg(outcomeTitle(outcome));
    lines << QObject::tr("Level: %1").arg(level);
    lines << QObject::tr("Category: %1").arg(category);
    lines << QObject::tr("Action: %1").arg(action);
    lines << QObject::tr("Description: %1").arg(descriptionText(event));
    lines << QString();
    lines << QObject::tr("TIME AND SOURCE");
    lines << QObject::tr("Time: %1").arg(timestampText(event));
    lines << QObject::tr("User: %1").arg(usernameText(event));
    lines << QObject::tr("IP address: %1").arg(ipText(event));
    lines << QObject::tr("Received: %1").arg(deliveryTitle(event));
    if (event.value(QStringLiteral("delivery")).toString() == QStringLiteral("relayed"))
        lines << QObject::tr("Another server reported this. It does not confirm a direct connection with the server.");
    if (event.value(QStringLiteral("delivery")).toString() == QStringLiteral("neighbours"))
    {
        lines << QObject::tr("Way: %1").arg(deliveryWay(event));
        lines << QObject::tr("The server itself signed the event; the neighbours only carried it and could not read or "
                             "change it.");
    }

    const QString publicId = firstString(event, {"public_id", "id", "event_id"});
    if (!publicId.isEmpty())
        lines << QObject::tr("ID: %1").arg(publicId);

    const QJsonObject details = event.value(QStringLiteral("details")).toObject();
    if (!details.isEmpty())
    {
        lines << QString();
        lines << QObject::tr("ADDITIONAL INFORMATION");
        appendReadableObject(lines, details);
    }

    const QJsonObject actor = event.value(QStringLiteral("user")).toObject();
    if (!actor.isEmpty())
    {
        lines << QString();
        lines << QObject::tr("ACCOUNT");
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
    const QString& trustedFingerprints,
    QWidget* parent)
    : QWidget(parent),
    api_(new ApiClient(apiBaseUrl, trustedFingerprints, this))
{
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

    auto* titleLabel = new QLabel(QObject::tr("Event log"), headerCard);
    titleLabel->setObjectName(QStringLiteral("eventsTitle"));

    auto* subtitleLabel = new QLabel(
        QObject::tr("History of actions, connections and system requests"),
        headerCard);
    subtitleLabel->setObjectName(QStringLiteral("eventsSubtitle"));

    titleLayout->addWidget(titleLabel);
    titleLayout->addWidget(subtitleLabel);
    headerLayout->addLayout(titleLayout, 1);

    refreshButton_ = new QPushButton(QObject::tr("Refresh"), headerCard);
    refreshButton_->setObjectName(QStringLiteral("primaryButton"));
    refreshButton_->setCursor(Qt::PointingHandCursor);
    refreshButton_->setMinimumWidth(112);

    exportButton_ = new QPushButton(QObject::tr("Export CSV"), headerCard);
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
        QObject::tr("Search by action, user, IP or description…"));
    searchEdit_->setClearButtonEnabled(true);
    searchEdit_->setMinimumWidth(240);

    categoryFilter_ = new QComboBox(filterCard);
    categoryFilter_->setObjectName(QStringLiteral("eventsCategoryFilter"));
    categoryFilter_->addItem(QObject::tr("All categories"), QString());
    categoryFilter_->setMinimumWidth(150);

    levelFilter_ = new QComboBox(filterCard);
    levelFilter_->setObjectName(QStringLiteral("eventsLevelFilter"));
    levelFilter_->addItem(QObject::tr("All levels"), QString());
    levelFilter_->addItem(QObject::tr("Information"), QStringLiteral("INFO"));
    levelFilter_->addItem(QObject::tr("Warning"), QStringLiteral("WARNING"));
    levelFilter_->addItem(QObject::tr("Error"), QStringLiteral("ERROR"));
    levelFilter_->addItem(QObject::tr("Critical"), QStringLiteral("CRITICAL"));
    levelFilter_->addItem(QObject::tr("Debug"), QStringLiteral("DEBUG"));
    levelFilter_->setMinimumWidth(150);

    resultFilter_ = new QComboBox(filterCard);
    resultFilter_->setObjectName(QStringLiteral("eventsResultFilter"));
    resultFilter_->addItem(QObject::tr("Any result"), QString());
    resultFilter_->addItem(QObject::tr("Successful"), QStringLiteral("success"));
    resultFilter_->addItem(QObject::tr("Failed", "filter"), QStringLiteral("failure"));
    resultFilter_->addItem(QObject::tr("No status"), QStringLiteral("unknown"));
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
    auto* tableTitle = new QLabel(QObject::tr("Log entries"), tableCard);
    tableTitle->setObjectName(QStringLiteral("sectionTitle"));
    countLabel_ = new QLabel(QObject::tr("0 entries"), tableCard);
    countLabel_->setObjectName(QStringLiteral("mutedLabel"));
    tableCaption->addWidget(tableTitle);
    tableCaption->addStretch(1);
    tableCaption->addWidget(countLabel_);
    tableLayout->addLayout(tableCaption);

    eventsTree_ = new QTreeWidget(tableCard);
    eventsTree_->setObjectName(QStringLiteral("eventsTree"));
    eventsTree_->setColumnCount(9);
    eventsTree_->setHeaderLabels({
        QObject::tr("Time"),
        QObject::tr("Level"),
        QObject::tr("Category"),
        QObject::tr("Action"),
        QObject::tr("User"),
        QObject::tr("IP address"),
        QObject::tr("Result"),
        QObject::tr("Description"),
        QObject::tr("Received")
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
    eventsTree_->header()->setSectionResizeMode(8, QHeaderView::ResizeToContents);
    eventsTree_->header()->moveSection(8, 7);  // the description stays last and takes the rest
    tableLayout->addWidget(eventsTree_, 1);

    auto* detailsCard = new QFrame(splitter);
    detailsCard->setObjectName(QStringLiteral("eventsDetailsCard"));
    auto* detailsLayout = new QVBoxLayout(detailsCard);
    detailsLayout->setContentsMargins(14, 12, 14, 12);
    detailsLayout->setSpacing(8);

    auto* detailsCaption = new QHBoxLayout;
    auto* detailsTitle = new QLabel(QObject::tr("Event details"), detailsCard);
    detailsTitle->setObjectName(QStringLiteral("sectionTitle"));
    detailsCaption->addWidget(detailsTitle);
    detailsCaption->addStretch(1);
    detailsLayout->addLayout(detailsCaption);

    detailsText_ = new QPlainTextEdit(detailsCard);
    detailsText_->setObjectName(QStringLiteral("eventsDetailsText"));
    detailsText_->setReadOnly(true);
    detailsText_->setPlaceholderText(
        QObject::tr("Select an event in the table to see its details."));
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

    statusLabel_ = new QLabel(QObject::tr("Connecting to the event log…"), footerCard);
    statusLabel_->setObjectName(QStringLiteral("eventsStatus"));

    previousButton_ = new QPushButton(QObject::tr("Back"), footerCard);
    previousButton_->setObjectName(QStringLiteral("secondaryButton"));
    previousButton_->setCursor(Qt::PointingHandCursor);

    pageLabel_ = new QLabel(QObject::tr("Page 1 of 1"), footerCard);
    pageLabel_->setObjectName(QStringLiteral("mutedLabel"));
    pageLabel_->setAlignment(Qt::AlignCenter);
    pageLabel_->setMinimumWidth(150);

    nextButton_ = new QPushButton(QObject::tr("Next"), footerCard);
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
        QObject::tr("Select an event in the table to see its details."));
}

void EventsView::applyStyle()
{
    setStyleSheet(QStringLiteral(R"QSS(
        QPlainTextEdit {
            background: #FCFBF8;
            font-family: "Consolas", "Segoe UI";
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

    stopped_ = true;
}

void EventsView::loadPage()
{
    if (isLoading_ || stopped_)
        return;

    QUrlQuery query;
    // Support both common pagination conventions used by FastAPI endpoints.
    // FastAPI ignores query parameters that the selected route does not declare.
    query.addQueryItem(QStringLiteral("page"), QString::number(currentPage_));
    query.addQueryItem(QStringLiteral("page_size"), QString::number(pageSize_));
    query.addQueryItem(QStringLiteral("limit"), QString::number(pageSize_));
    query.addQueryItem(QStringLiteral("offset"), QString::number((currentPage_ - 1) * pageSize_));

    isLoading_ = true;
    refreshButton_->setEnabled(false);
    refreshButton_->setText(QObject::tr("Loading…"));
    setStatus(QObject::tr("Loading events…"));

    api_->request("GET", QStringLiteral("/api/v1/admin/events?") + query.toString(),
                  [this](const ApiClient::Response& response) { handleResponse(response); });
}

void EventsView::handleResponse(const ApiClient::Response& response)
{
    if (stopped_)
        return;

    isLoading_ = false;
    refreshButton_->setEnabled(true);
    refreshButton_->setText(QObject::tr("Refresh"));

    if (!response.ok)
    {
        setStatus(QObject::tr("Could not load the log: %1").arg(response.error), true);
        return;
    }

    const QJsonObject& root = response.object;
    const QJsonArray items = extractEventsArray(root);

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
                                ? QObject::tr("The event log is empty.")
                                : QObject::tr("Entries loaded: %1. Auto-refresh is on.")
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
    categoryFilter_->addItem(QObject::tr("All categories"), QString());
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
        item->setText(8, deliveryTitle(event));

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
        QObject::tr("Shown %1 of %2 on this page")
            .arg(displayedEvents_.size())
            .arg(pageEvents_.size()));

    if (displayedEvents_.isEmpty())
    {
        detailsText_->setPlainText(
            pageEvents_.isEmpty()
                ? QObject::tr("There are no entries for the selected period yet.")
                : QObject::tr("No events match the filters."));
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
            QObject::tr("Select an event in the table to see its details."));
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
        setStatus(QObject::tr("There are no entries to export."), true);
        return;
    }

    const QString path = QFileDialog::getSaveFileName(
        this,
        QObject::tr("Export the event log"),
        QStringLiteral("serverguard-events.csv"),
        QObject::tr("CSV files (*.csv)") );

    if (path.isEmpty())
        return;

    QFile file(path);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate))
    {
        setStatus(QObject::tr("Could not create the CSV file: %1").arg(file.errorString()), true);
        return;
    }

    QByteArray csv;
    csv.append("\xEF\xBB\xBF");

    const QStringList headers = {
        QObject::tr("Time"),
        QObject::tr("Level"),
        QObject::tr("Category"),
        QObject::tr("Action"),
        QObject::tr("User"),
        QObject::tr("IP address"),
        QObject::tr("Result"),
        QObject::tr("Description"),
        QObject::tr("Received"),
        QObject::tr("Additional data")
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
            deliveryTitle(event),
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
        setStatus(QObject::tr("The CSV file was not written completely."), true);
        return;
    }

    setStatus(QObject::tr("Entries exported: %1.").arg(displayedEvents_.size()));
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
        QObject::tr("Page %1 of %2").arg(currentPage_).arg(totalPages_));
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
