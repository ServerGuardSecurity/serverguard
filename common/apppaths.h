#ifndef APPPATHS_H
#define APPPATHS_H

#include <QDir>
#include <QStandardPaths>
#include <QString>

// Where the program keeps its own files on this computer.
namespace AppPaths
{

// Encrypted settings and keys (central_config.dat, ssh_*.dat):
//   Windows  %APPDATA%\ServerGuard\Central
//   Linux    $XDG_CONFIG_HOME/ServerGuard/Central, usually ~/.config/ServerGuard/Central
// Empty if the system does not say where the user's settings are.
inline QString configDirectory()
{
#ifdef Q_OS_WIN
    // Not QStandardPaths: it adds the organization and program names, and the
    // files of earlier versions are here.
    const QString base = qEnvironmentVariable("APPDATA").trimmed();
#else
    const QString base = QStandardPaths::writableLocation(QStandardPaths::GenericConfigLocation);
#endif
    return base.isEmpty() ? QString() : QDir(base).filePath(QStringLiteral("ServerGuard/Central"));
}

} // namespace AppPaths

#endif // APPPATHS_H
