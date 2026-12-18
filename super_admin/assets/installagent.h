#ifndef INSTALLAGENT_H
#define INSTALLAGENT_H

#include <QString>
#include <QStringList>
#include <functional>

namespace InstallAgent
{

bool install(
    const QString& host,
    unsigned int port,
    const QString& user,
    const QString& password,
    const QString& enrollmentToken,
    const QString& apiBaseUrl,
    const QStringList& certificateFingerprints,
    QString& output,
    QString& errorMessage,
    std::function<void(const QString&)> progressCallback = nullptr
    );

}

#endif // INSTALLAGENT_H