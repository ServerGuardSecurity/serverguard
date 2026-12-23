#include "changepassworddialog.h"
#include "ui_changepassworddialog.h"

#include "common/apiclient.h"

#include <QLabel>
#include <QLineEdit>
#include <QObject>
#include <QPointer>
#include <QPushButton>

ChangePasswordDialog::ChangePasswordDialog(ApiClient *api, const QString &currentPassword, QWidget *parent)
    : QDialog(parent)
    , ui(new Ui::ChangePasswordDialog)
    , api_(api)
    , currentPassword_(currentPassword)
{
    ui->setupUi(this);
    setAttribute(Qt::WA_DeleteOnClose);
    setModal(true);

    connect(ui->confirmPasswordEdit, &QLineEdit::returnPressed, ui->changeButton, &QPushButton::click);
    connect(ui->changeButton, &QPushButton::clicked, this, &ChangePasswordDialog::change);
}

ChangePasswordDialog::~ChangePasswordDialog()
{
    currentPassword_.fill(QChar());
    delete ui;
}

ChangePasswordDialog *ChangePasswordDialog::start(ApiClient *api, const QString &currentPassword, QWidget *parent)
{
    auto *dialog = new ChangePasswordDialog(api, currentPassword, parent);
    dialog->show();
    dialog->ui->newPasswordEdit->setFocus();
    return dialog;
}

void ChangePasswordDialog::showStatus(const QString &text, bool isError)
{
    ui->statusLabel->setStyleSheet(QStringLiteral("color: %1; font-size: 11px; background: transparent;")
                                       .arg(isError ? QStringLiteral("#B94335") : QStringLiteral("#77736C")));
    ui->statusLabel->setText(text);
}

void ChangePasswordDialog::change()
{
    const QString newPassword = ui->newPasswordEdit->text();
    const QString confirmation = ui->confirmPasswordEdit->text();

    if (newPassword.size() < 12)
        return showStatus(QObject::tr("The new password must contain at least 12 characters."), true);
    if (newPassword != confirmation)
        return showStatus(QObject::tr("The passwords do not match."), true);
    if (newPassword == currentPassword_)
        return showStatus(QObject::tr("The new password must differ from the temporary password."), true);

    const auto setEditable = [](ChangePasswordDialog *dialog, bool editable)
    {
        dialog->ui->newPasswordEdit->setEnabled(editable);
        dialog->ui->confirmPasswordEdit->setEnabled(editable);
        dialog->ui->changeButton->setEnabled(editable);
    };
    setEditable(this, false);
    showStatus(QObject::tr("Updating password..."), false);

    api_->request("POST", QStringLiteral("/api/v1/auth/change-password"),
                  [self = QPointer<ChangePasswordDialog>(this), setEditable](const ApiClient::Response &response)
                  {
                      if (!self)
                          return;
                      if (response.ok)
                          return self->accept();
                      setEditable(self, true);
                      self->showStatus(response.error, true);
                  },
                  QJsonObject{{"current_password", currentPassword_},
                              {"new_password", newPassword},
                              {"confirm_new_password", confirmation}});
}
