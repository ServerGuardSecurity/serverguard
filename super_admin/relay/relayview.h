#ifndef RELAYVIEW_H
#define RELAYVIEW_H

#include "common/apiclient.h"

#include <QJsonArray>
#include <QJsonObject>
#include <QWidget>

#include <functional>

class QLabel;
class QPushButton;
class QTabWidget;
class QTreeWidget;

// Agent Relay v2 (docs/02-architecture/agent-relay.md): which servers carry the
// events of others to Central, who may hand events to whom, what waits, what
// went wrong. Everything here is decided in Central; the agents get it signed.
class RelayView : public QWidget
{
public:
    struct Rights
    {
        bool configure = false;  // agents.configure: nodes, neighbours, settings
        bool enroll = false;     // agents.enroll: registration of a server
        bool revoke = false;     // agents.revoke: taking a certificate back
    };

    RelayView(ApiClient* api, Rights rights, QWidget* parent = nullptr);

    void reload();

    // Set by the main window: registers one server over SSH. server: the server as
    // /api/v1/infrastructure/servers gives it; newKey: after a compromise.
    std::function<void(const QJsonObject& server, bool newKey)> registerOverSsh;

private:
    void loadNodes();
    void loadLinks();
    void loadState();
    QJsonObject selectedNode() const;
    QJsonObject selectedLink() const;
    QJsonObject serverOf(const QString& publicId) const;

    void editSettings();
    void editNode();
    void startRegistration();
    void revoke();
    void editLink(const QJsonObject& link);
    void deleteLink();
    void approveLink();

    ApiClient* api_;
    Rights rights_;
    QTabWidget* tabs_ = nullptr;
    QLabel* summary_ = nullptr;
    QTreeWidget* nodes_ = nullptr;
    QTreeWidget* links_ = nullptr;
    QTreeWidget* undelivered_ = nullptr;
    QTreeWidget* stats_ = nullptr;
    QTreeWidget* errors_ = nullptr;
    QPushButton* approve_ = nullptr;
    QLabel* status_ = nullptr;
    QJsonArray nodeList_;
    QJsonArray linkList_;
    QJsonArray servers_;
    QJsonObject settings_;
};

#endif // RELAYVIEW_H
