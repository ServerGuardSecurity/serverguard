#ifndef INSTALLERPATH_H
#define INSTALLERPATH_H

#include "common/updates/desktopupdater.h"

#include <QCoreApplication>
#include <QDebug>
#include <QDir>
#include <QFileInfo>
#include <QString>

// The "installer" directory is shipped together with the program:
//
//   ServerGuardCentral/
//   |-- Server.exe
//   `-- installer/
//
// Its files are run as root on servers, so they are not taken from fixed or
// shared places of the disk. Search order:
//   1. environment variable SERVERGUARD_INSTALLER_DIR (for development)
//   2. "installer" next to the program or in one of its parent directories
//      (e.g. build/Desktop-Debug/ -> project folder)
//
//   3. the verified packages of the update server (DesktopUpdater::serverKit):
//      the normal case for a program installed by ServerGuardSetup.exe
//
// If nothing is found, the expected place next to the program is returned, so
// that an error message shows where the files must be.
inline QString findInstallerRoot()
{
    const auto isInstallerRoot = [](const QString& path)
    {
        return QFileInfo::exists(path + QStringLiteral("/modules/system_check.py"))
               && QFileInfo::exists(path + QStringLiteral("/fastapi/server.py"))
               && QFileInfo::exists(path + QStringLiteral("/sg_agent/__init__.py"));
    };

    const QString fromEnvironment = qEnvironmentVariable("SERVERGUARD_INSTALLER_DIR").trimmed();
    if (!fromEnvironment.isEmpty() && isInstallerRoot(fromEnvironment))
        return QDir::cleanPath(fromEnvironment);

    QDir directory(QCoreApplication::applicationDirPath());
    for (int level = 0; level < 8; ++level)
    {
        const QString candidate = directory.filePath(QStringLiteral("installer"));
        if (isInstallerRoot(candidate))
            return QDir::cleanPath(candidate);
        if (!directory.cdUp())
            break;
    }
    QString error;
    const QString kit = DesktopUpdater::serverKit(error);
    if (isInstallerRoot(kit))
        return kit;
    qWarning() << "No files for installing servers:" << error;
    return QDir::cleanPath(QCoreApplication::applicationDirPath() + QStringLiteral("/installer"));
}

#endif // INSTALLERPATH_H
