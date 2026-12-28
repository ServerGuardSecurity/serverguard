#ifndef BASTIONSVIEW_H
#define BASTIONSVIEW_H

#include "common/apiclient.h"

#include <QJsonArray>
#include <QJsonObject>
#include <QWidget>

class QLabel;
class QPushButton;
class QTreeWidget;

// Bastions (SSH jump hosts) and the SSH route of networks and servers
// (stage 7). Nothing secret is kept: the program signs in to a bastion the way
// it signs in to a server, and checks its key against the fingerprint here.
// Changes need ssh.bastions.manage where the bastion or the object is.
class BastionsView : public QWidget
{
public:
    BastionsView(ApiClient* api, bool canManage, QWidget* parent = nullptr);
    void reload();

    // The body of POST/PATCH /api/v1/ssh/bastions.
    struct Bastion
    {
        QString name, host, username, fingerprint, description;
        int port = 22;
        QString placeScope;  // data_center or network_zone, empty: the whole company
        QString placeId;
        QJsonObject toJson() const;
        QStringList problems() const;
    };

private:
    void edit(bool creating);
    void archive();
    void route();

    ApiClient* api_;
    bool canManage_;
    QTreeWidget* bastions_ = nullptr;
    QPushButton* addButton_ = nullptr;
    QPushButton* editButton_ = nullptr;
    QPushButton* archiveButton_ = nullptr;
    QPushButton* routeButton_ = nullptr;
    QLabel* status_ = nullptr;
    QJsonArray items_;
    QJsonObject catalog_;
};

#endif // BASTIONSVIEW_H
