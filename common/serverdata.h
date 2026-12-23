#ifndef SERVERDATA_H
#define SERVERDATA_H

#include <QColor>
#include <QObject>
#include <QString>
#include <QtGlobal>

// Central server ("main server"), filled from /api/v1/server/statistics
// and kept fresh from /api/v1/server/network.
struct MainServerSnapshot
{
    QString username;
    QString email;
    QString role;
    QString osVersion;
    QString hostname;
    QString kernel;
    int cpuCount = 0;

    qint64 ramTotal = 0;
    qint64 ramUsed = 0;
    qint64 ramFree = 0;
    qint64 diskTotal = 0;
    qint64 diskUsed = 0;
    qint64 diskFree = 0;
};

// Managed server, from /api/v1/infrastructure/servers.
struct ManagedServer
{
    QString publicId;
    QString name;
    QString hostname;
    QString status;
    QString managementIp;
    QString managementUsername;
    unsigned int managementPort = 22;
    QString publicIp;
    QString description;
    QString network;  // "data center / network", empty with an older Central
};

inline QString formatByteSize(qint64 bytes)
{
    if (bytes < 0)
        return QObject::tr("Unknown");

    static const char *units[] = {"B", "KB", "MB", "GB", "TB"};
    double value = static_cast<double>(bytes);
    int unit = 0;
    while (value >= 1024.0 && unit < 4)
    {
        value /= 1024.0;
        ++unit;
    }
    return QString::number(value, 'f', unit == 0 ? 0 : 2) + " " + QLatin1String(units[unit]);
}

inline int usagePercent(qint64 used, qint64 total)
{
    if (total <= 0)
        return 0;
    return qBound(0, static_cast<int>((used * 100) / total), 100);
}

inline QColor serverStatusColor(const QString& status)
{
    const QString s = status.trimmed().toLower();
    if (s == "online" || s == "active" || s == "ready")
        return QColor("#237A4A");
    if (s == "pending")
        return QColor("#9A6A22");
    if (s == "offline" || s == "timeout" || s == "auth_failed" || s == "config_error"
        || s == "certificate_invalid" || s.endsWith(QLatin1String("_error")))
        return QColor("#B64236");
    return QColor("#69675F");
}

#endif // SERVERDATA_H