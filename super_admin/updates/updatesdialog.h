#ifndef UPDATESDIALOG_H
#define UPDATESDIALOG_H

#include "programupdate.h"

#include <QDialog>
#include <QJsonArray>

#include <functional>

class ApiClient;
class QLabel;
class QPushButton;
class QTreeWidget;

// Program, Central and agents have one version number and come in one archive.
// First the program updates itself, then it brings its Central and its agent to
// the servers over SSH.
class UpdatesDialog final : public QDialog
{
public:
    UpdatesDialog(ApiClient *api, const ProgramUpdate::Release& release, QWidget *parent = nullptr);
    ~UpdatesDialog() override;

    // Set by the main window, which knows how to reach the servers.
    std::function<void()> onUpdateCentral;
    std::function<void(const QJsonObject& server)> onUpdateAgent;

    void reload();

private:
    void showProgram(const ProgramUpdate::Release& release);
    void showServers(const QJsonObject& answer);
    void updateProgram();
    void updateAgents();

    ApiClient *api_;
    ProgramUpdate::Release release_;
    QLabel *program_ = nullptr;
    QPushButton *programButton_ = nullptr;
    QLabel *central_ = nullptr;
    QPushButton *centralButton_ = nullptr;
    QTreeWidget *agents_ = nullptr;
    QPushButton *agentsButton_ = nullptr;
    QLabel *status_ = nullptr;
};

#endif // UPDATESDIALOG_H
