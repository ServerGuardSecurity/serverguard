#ifndef VIEWERPAGE_H
#define VIEWERPAGE_H

#include "common/apiclient.h"

#include <QWidget>

class QLabel;
class QTableWidget;
class QTimer;
class QVBoxLayout;

// A page of the Viewer window. It asks Central only while it is visible (and
// every REFRESH_MS then), shows what it got and never offers to change
// anything: Central refuses changes of a Viewer anyway (request_guard.py).
class ViewerPage : public QWidget
{
    Q_OBJECT

public:
    static constexpr int REFRESH_MS = 30000;

    explicit ViewerPage(ApiClient *api, const QString &title, QWidget *parent = nullptr);

    // Ask Central again now (the Refresh button, a new answer of the agent).
    virtual void reload() = 0;

signals:
    // A server was chosen on this page: the window opens its details.
    void serverChosen(const QString &publicId);

protected:
    void showEvent(QShowEvent *event) override;
    void hideEvent(QHideEvent *event) override;

    // GET path; on success done(answer), otherwise the error is shown.
    void get(const QString &path, const std::function<void(const QJsonObject &)> &done);
    void setStatus(const QString &text, bool error = false);
    QVBoxLayout *body() const { return body_; }

    // A read-only table with the given column titles, sortable, whole rows selected.
    static QTableWidget *makeTable(const QStringList &columns, QWidget *parent);
    static void setCell(QTableWidget *table, int row, int column, const QString &text,
                        const QVariant &data = QVariant());

    ApiClient *api_ = nullptr;
    bool loading_ = false;

private:
    QVBoxLayout *body_ = nullptr;
    QLabel *status_ = nullptr;
    QTimer *timer_ = nullptr;
};

#endif // VIEWERPAGE_H
