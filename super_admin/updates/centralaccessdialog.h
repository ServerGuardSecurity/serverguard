#ifndef CENTRALACCESSDIALOG_H
#define CENTRALACCESSDIALOG_H

#include "common/sshaccess.h"

#include <QDialog>
#include <QString>

class QComboBox;
class QFormLayout;
class QLineEdit;
class QSpinBox;
class QWidget;

// Asked before Central is updated: which user of the server to sign in as over
// SSH, and with what. Remembered on this computer like the choice for the
// managed servers (SshAccess); passwords are not.
class CentralAccessDialog final : public QDialog
{
public:
    // user and port are offered when nothing is remembered for this host.
    CentralAccessDialog(const QString& host, unsigned int port, const QString& user, QWidget* parent);

    QString user() const;
    unsigned int port() const;
    const SshAccess::Choice& access() const { return access_; }

    void accept() override;

private:
    void showAccess(const SshAccess::Choice& access);
    void loadAccess();
    void updateRows();
    SshAccess::Method method() const;

    QString host_;
    SshAccess::Choice access_;
    QFormLayout* form_ = nullptr;
    QLineEdit* user_ = nullptr;
    QSpinBox* port_ = nullptr;
    QComboBox* method_ = nullptr;
    QWidget* keyRow_ = nullptr;
    QLineEdit* keyFile_ = nullptr;
};

#endif // CENTRALACCESSDIALOG_H
