#ifndef DESKTOPUPDATER_H
#define DESKTOPUPDATER_H

#include "common/apiclient.h"

#include <QFrame>
#include <QJsonObject>
#include <QString>

#include <functional>

class QLabel;
class QPushButton;

// Starts ServerGuardUpdater.exe, which downloads, verifies and installs. This
// program itself knows nothing about signatures and changes no files.
namespace DesktopUpdater
{

// Empty when this copy was not installed by ServerGuardSetup.exe.
QString program();

// What Central allows: channel, pinned version and its own version.
using Policy = QJsonObject;

// The answer of "ServerGuardUpdater.exe --check --json".
void check(const Policy& policy, QObject *receiver, const std::function<void(const QJsonObject&)>& callback);

// Opens the window of the updater. It closes this program itself.
bool update(const Policy& policy);
bool rollBack();

// The files for installing Central and agents over SSH, from verified packages.
// They are removed when the program ends. Empty and an error when it failed.
QString serverKit(QString& error);

} // namespace DesktopUpdater

// One line on top of a window: a new version of this program is there.
class UpdateBanner final : public QFrame
{
public:
    explicit UpdateBanner(ApiClient *api, QWidget *parent = nullptr);

private:
    void look();
    void show(const QJsonObject& answer);

    ApiClient *api_;
    QJsonObject policy_;
    QLabel *text_ = nullptr;
    QPushButton *button_ = nullptr;
};

#endif // DESKTOPUPDATER_H
