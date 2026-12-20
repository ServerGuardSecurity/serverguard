#include "startwindow.h"
#include "ui_startwindow.h"

#include "auth/login/loginwindow.h"
#include "auth/registration/registrationwindow.h"
#include "auth/invitation/invitationwindow.h"
#include "common/i18n/language.h"

#include <QPushButton>

StartWindow::StartWindow(QWidget *parent)
    : QMainWindow(parent)
    , ui(new Ui::StartWindow)
{
    ui->setupUi(this);
    ui->contentLayout->insertWidget(0, Language::createButton(this, false), 0, Qt::AlignRight);

    connect(
        ui->loginButton,
        &QPushButton::clicked,
        this,
        &StartWindow::openLoginWindow
        );

    connect(
        ui->registrationButton,
        &QPushButton::clicked,
        this,
        &StartWindow::openRegistrationWindow
        );

    connect(
        ui->invitationButton,
        &QPushButton::clicked,
        this,
        &StartWindow::openInvitationWindow
        );
}

StartWindow::~StartWindow()
{
    delete ui;
}

void StartWindow::openLoginWindow()
{
    LoginWindow *login = new LoginWindow(this);

    login->setAttribute(Qt::WA_DeleteOnClose);
    login->show();
}

void StartWindow::openRegistrationWindow()
{
    RegistrationWindow *registration =
        new RegistrationWindow(this);

    registration->setAttribute(Qt::WA_DeleteOnClose);
    registration->show();
}

void StartWindow::openInvitationWindow()
{
    InvitationWindow *invitation = new InvitationWindow(this);

    invitation->setAttribute(Qt::WA_DeleteOnClose);
    invitation->show();
}