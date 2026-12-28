#ifndef SSHSESSIONSVIEW_H
#define SSHSESSIONSVIEW_H

#include "common/apiclient.h"

#include <QWidget>

class QCheckBox;
class QLabel;
class QPushButton;
class QTreeWidget;

// The journal of SSH sessions on the servers in the administrator's access
// (ssh.sessions.view): who, where, as whom, from where, how long, how it ended.
// With ssh.sessions.terminate a running session can be asked to close.
class SshSessionsView : public QWidget
{
public:
    SshSessionsView(ApiClient* api, QWidget* parent = nullptr);
    void reload();

private:
    void terminate();

    ApiClient* api_;
    QCheckBox* activeOnly_ = nullptr;
    QTreeWidget* sessions_ = nullptr;
    QPushButton* terminateButton_ = nullptr;
    QLabel* status_ = nullptr;
};

#endif // SSHSESSIONSVIEW_H
