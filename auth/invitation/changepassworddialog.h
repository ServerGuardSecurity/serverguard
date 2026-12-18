#ifndef CHANGEPASSWORDDIALOG_H
#define CHANGEPASSWORDDIALOG_H

#include <QDialog>

namespace Ui { class ChangePasswordDialog; }
class QLineEdit;
class QLabel;
class QPushButton;

class ChangePasswordDialog : public QDialog
{
    Q_OBJECT

public:
    explicit ChangePasswordDialog(QWidget *parent = nullptr);
    ~ChangePasswordDialog() override;

    QLineEdit *newPasswordEdit() const;
    QLineEdit *confirmPasswordEdit() const;
    QLabel *statusLabel() const;
    QPushButton *changeButton() const;

private:
    Ui::ChangePasswordDialog *ui;
};

#endif // CHANGEPASSWORDDIALOG_H