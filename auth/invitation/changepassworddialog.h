#ifndef CHANGEPASSWORDDIALOG_H
#define CHANGEPASSWORDDIALOG_H

#include <QDialog>
#include <QString>

namespace Ui { class ChangePasswordDialog; }
class ApiClient;

// Replaces the temporary password of the signed-in user. Accepted only after
// Central has changed the password.
class ChangePasswordDialog : public QDialog
{
    Q_OBJECT

public:
    // Shows the dialog, which deletes itself.
    static ChangePasswordDialog *start(ApiClient *api, const QString &currentPassword, QWidget *parent);

    ~ChangePasswordDialog() override;

private:
    ChangePasswordDialog(ApiClient *api, const QString &currentPassword, QWidget *parent);
    void change();
    void showStatus(const QString &text, bool isError);

    Ui::ChangePasswordDialog *ui;
    ApiClient *api_ = nullptr;
    QString currentPassword_;
};

#endif // CHANGEPASSWORDDIALOG_H
