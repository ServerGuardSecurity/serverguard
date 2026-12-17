#include "changepassworddialog.h"
#include "ui_changepassworddialog.h"

ChangePasswordDialog::ChangePasswordDialog(QWidget *parent)
    : QDialog(parent)
    , ui(new Ui::ChangePasswordDialog)
{
    ui->setupUi(this);
    setAttribute(Qt::WA_DeleteOnClose);
    setModal(true);
}

ChangePasswordDialog::~ChangePasswordDialog() { delete ui; }

QLineEdit *ChangePasswordDialog::newPasswordEdit() const { return ui->newPasswordEdit; }
QLineEdit *ChangePasswordDialog::confirmPasswordEdit() const { return ui->confirmPasswordEdit; }
QLabel *ChangePasswordDialog::statusLabel() const { return ui->statusLabel; }
QPushButton *ChangePasswordDialog::changeButton() const { return ui->changeButton; }