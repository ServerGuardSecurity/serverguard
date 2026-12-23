#include "porttexts.h"

#include <QHash>
#include <QObject>

namespace PortTexts
{

Risk risk(const QString& code)
{
    if (code == QStringLiteral("memory_only"))
        return {QObject::tr("Program exists only in memory"),
                QObject::tr("There is no file of this program on the disk. Malware often hides this way."), true};
    if (code == QStringLiteral("program_deleted"))
        return {QObject::tr("Program file was deleted"),
                QObject::tr("The program is running, but its file is gone from the disk. Find out who started it."), true};
    if (code == QStringLiteral("writable_directory"))
        return {QObject::tr("Program runs from a temporary folder"),
                QObject::tr("Any user can write to /tmp, /var/tmp and /dev/shm. Services are not installed there."), true};
    if (code == QStringLiteral("shell"))
        return {QObject::tr("Command shell or relay on a port"),
                QObject::tr("Whoever connects to this port may be able to run commands on the server."), true};
    if (code == QStringLiteral("hidden_file"))
        return {QObject::tr("Hidden program file"),
                QObject::tr("The name of the program file begins with a dot, so it is not seen in ordinary lists.")};
    if (code == QStringLiteral("backdoor_port"))
        return {QObject::tr("Port is popular with malware"),
                QObject::tr("The number alone proves nothing, but the program is unknown. Check what it is.")};
    if (code == QStringLiteral("exposed_service"))
        return {QObject::tr("Internal service is open to the network"),
                QObject::tr("Databases, caches and the Docker API should listen on 127.0.0.1 or be closed by a firewall.")};
    if (code == QStringLiteral("unencrypted"))
        return {QObject::tr("Unencrypted protocol"),
                QObject::tr("Passwords and data can be read on their way. Use SSH, SFTP or another protected protocol.")};
    if (code == QStringLiteral("unknown_owner"))
        return {QObject::tr("Program could not be found"),
                QObject::tr("The port is open, but no process owns it. It may belong to the kernel, to a container or to a "
                            "hidden program.")};
    if (code == QStringLiteral("program_updated"))
        return {QObject::tr("Restart needed after an update"),
                QObject::tr("The program was updated on the disk, but the old version is still running.")};
    return {code, QString()};
}

QString exposure(const QString& code)
{
    if (code == QStringLiteral("local"))
        return QObject::tr("Only this server");
    if (code == QStringLiteral("network"))
        return QObject::tr("Local network");
    if (code == QStringLiteral("internet"))
        return QObject::tr("Internet address");
    if (code == QStringLiteral("all"))
        return QObject::tr("All networks");
    return code;
}

QString purpose(const QString& code)
{
    static const QHash<QString, const char*> names = {
        {QStringLiteral("remote_access"), QT_TRANSLATE_NOOP("QObject", "remote access")},
        {QStringLiteral("web"), QT_TRANSLATE_NOOP("QObject", "web server")},
        {QStringLiteral("proxy"), QT_TRANSLATE_NOOP("QObject", "proxy")},
        {QStringLiteral("database"), QT_TRANSLATE_NOOP("QObject", "database")},
        {QStringLiteral("cache"), QT_TRANSLATE_NOOP("QObject", "in-memory storage")},
        {QStringLiteral("messages"), QT_TRANSLATE_NOOP("QObject", "message broker")},
        {QStringLiteral("mail"), QT_TRANSLATE_NOOP("QObject", "mail")},
        {QStringLiteral("dns"), QT_TRANSLATE_NOOP("QObject", "domain names")},
        {QStringLiteral("vpn"), QT_TRANSLATE_NOOP("QObject", "VPN")},
        {QStringLiteral("files"), QT_TRANSLATE_NOOP("QObject", "file sharing")},
        {QStringLiteral("time"), QT_TRANSLATE_NOOP("QObject", "time synchronization")},
        {QStringLiteral("network"), QT_TRANSLATE_NOOP("QObject", "network settings")},
        {QStringLiteral("monitoring"), QT_TRANSLATE_NOOP("QObject", "monitoring")},
        {QStringLiteral("containers"), QT_TRANSLATE_NOOP("QObject", "containers")},
        {QStringLiteral("directory"), QT_TRANSLATE_NOOP("QObject", "user directory")},
        {QStringLiteral("printing"), QT_TRANSLATE_NOOP("QObject", "printing")},
    };
    const char *name = names.value(code);
    return name ? QObject::tr(name) : QString();
}

QString flood(const QString& code)
{
    if (code == QStringLiteral("syn"))
        return QObject::tr("Many half-open connections (SYN flood)");
    if (code == QStringLiteral("client"))
        return QObject::tr("Many connections from one address");
    return code;
}

} // namespace PortTexts
