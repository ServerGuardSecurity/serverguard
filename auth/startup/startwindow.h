#ifndef STARTWINDOW_H
#define STARTWINDOW_H

#include <QMainWindow>

QT_BEGIN_NAMESPACE
namespace Ui {
class StartWindow;
}
QT_END_NAMESPACE

class StartWindow : public QMainWindow
{
    Q_OBJECT

public:
    explicit StartWindow(QWidget *parent = nullptr);
    ~StartWindow();

protected:
    void closeEvent(QCloseEvent *event) override;

private slots:
    void openLoginWindow();
    void openRegistrationWindow();
    void openInvitationWindow();

private:
    void replaceWith(QWidget *window);

    Ui::StartWindow *ui;
};

#endif // STARTWINDOW_H