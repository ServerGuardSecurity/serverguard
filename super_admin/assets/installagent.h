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

// Agent Relay v2 (docs/02-architecture/agent-relay.md, 3.3): the key is made on the
// server (relay-init), never leaves it; exchange() takes the certificate request to
// Central with the one-time token and gives back Central's answer (JSON), which the
// agent checks and keeps (relay-install). Installs python3-cryptography if missing.
// newKey: a new key, after a compromise.
bool registerRelay(
    const QString& host,
    unsigned int port,
    const QString& user,
    const SshPrompts& prompts,
    const std::function<bool(const QString& csr, QByteArray& answer, QString& error)>& exchange,
    bool newKey,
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