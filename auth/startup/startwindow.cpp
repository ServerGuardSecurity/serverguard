#include "startwindow.h"
#include "ui_startwindow.h"

#include "auth/login/loginwindow.h"
#include "auth/registration/registrationwindow.h"
#include "auth/invitation/invitationwindow.h"
#include "common/i18n/language.h"

#include <QCloseEvent>
#include <QCoreApplication>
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
    replaceWith(new LoginWindow);
}

void StartWindow::openRegistrationWindow()
{
    replaceWith(new RegistrationWindow);
}

void StartWindow::openInvitationWindow()
{
    replaceWith(new InvitationWindow);
}

// Only one window at a time: this one returns when the other is gone. The other
// has no parent, otherwise it would have no button in the taskbar.
void StartWindow::replaceWith(QWidget *window)
{
    window->setAttribute(Qt::WA_DeleteOnClose);
    connect(window, &QObject::destroyed, this, [this]()
            {
                show();
                raise();
                activateWindow();
            });

    window->show();
    window->raise();
    window->activateWindow();
    hide();
}

// The program does not quit with its last window (see main.cpp), and no other
// window is open while this one is visible.
void StartWindow::closeEvent(QCloseEvent *event)
{
    QMainWindow::closeEvent(event);
    if (event->isAccepted())
        QCoreApplication::exit(0);
}
