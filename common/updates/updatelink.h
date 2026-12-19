#ifndef UPDATELINK_H
#define UPDATELINK_H

class QApplication;

// What the running program and ServerGuardUpdater.exe say to each other:
// the updater asks it to close, and a new version reports that it has started.
namespace UpdateLink
{

void start(QApplication& app);

}

#endif // UPDATELINK_H
