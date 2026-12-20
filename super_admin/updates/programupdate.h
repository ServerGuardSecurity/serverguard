#ifndef PROGRAMUPDATE_H
#define PROGRAMUPDATE_H

#include <QObject>
#include <QString>

#include <functional>

// The newest version of this program in the GitHub Releases of the project.
// The repository is private, so the program "gh" asks for it: it is signed in
// on the computer of the developer. No token is stored anywhere in here.
// Versions are made by release.ps1.
namespace ProgramUpdate
{

struct Release
{
    QString version;  // empty: nothing found, see error
    QString notes;
    QString sha256;
    qint64 size = 0;
    QString error;
};

QString currentVersion();
bool isNewer(const QString& version);

// The callback is not called after the receiver is deleted.
void look(QObject *receiver, const std::function<void(const Release&)>& done);

// Downloads, checks and unpacks next to the program. With an empty error the
// program has to be closed now: a small script then exchanges the directories,
// starts the new version and brings back this one if it does not start.
void install(const Release& release, QObject *receiver, const std::function<void(const QString& error)>& done);

// Called at every start: answers the script, or tells that the new version did not work.
void started(const QStringList& arguments);

} // namespace ProgramUpdate

#endif // PROGRAMUPDATE_H
