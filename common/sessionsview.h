#ifndef SESSIONSVIEW_H
#define SESSIONSVIEW_H

#include <QString>
#include <QWidget>

class ApiClient;
class QLabel;
class QPushButton;
class QTreeWidget;

// Computers where a user is signed in, with the possibility to end a session.
class SessionsView final : public QWidget
{
    Q_OBJECT

public:
    // path is /api/v1/auth/sessions for the own sessions or
    // /api/v1/admin/administrators/<id>/sessions for those of somebody else.
    SessionsView(ApiClient *api, const QString& path, QWidget *parent = nullptr);

    // The same in a window of its own.
    static void open(ApiClient *api, const QString& path, const QString& title, QWidget *parent);

    void reload();

protected:
    void showEvent(QShowEvent *event) override;

private:
    void revoke(const QString& path, const QString& question);

    ApiClient *api_ = nullptr;
    QString path_;
    QTreeWidget *list_ = nullptr;
    QLabel *status_ = nullptr;
    QPushButton *revokeOne_ = nullptr;
};

#endif // SESSIONSVIEW_H
