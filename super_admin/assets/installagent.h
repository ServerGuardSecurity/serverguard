#ifndef INSTALLAGENT_H
#define INSTALLAGENT_H

#include "common/sshclient.h"

#include <QString>
#include <QStringList>
#include <functional>

namespace InstallAgent
{

bool install(
    const QString& host,
    unsigned int port,
    const QString& user,
    const SshPrompts& prompts,
    const QString& enrollmentToken,
    const QString& apiBaseUrl,
    const QStringList& certificateFingerprints,
    QString& output,
    QString& errorMessage,
    std::function<void(const QString&)> progressCallback = nullptr,
    const SshAccess::Choice& access = {}
    );

// Brings the Central of this program to a server where Central is installed:
// libraries, a try of the migration, a copy of the database, the migration, the
// new API. Settings, certificate and data stay. live gets the output at once.
bool updateCentral(
    const QString& host,
    unsigned int port,
    const QString& user,
    const SshPrompts& prompts,
    QString& errorMessage,
    std::function<void(const QString&)> live,
    const SshAccess::Choice& access = {}
    );

}

#endif // INSTALLAGENT_H