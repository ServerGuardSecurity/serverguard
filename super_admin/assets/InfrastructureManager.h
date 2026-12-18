#ifndef INFRASTRUCTUREMANAGER_H
#define INFRASTRUCTUREMANAGER_H

#include <QJsonArray>
#include <QJsonObject>
#include <QObject>
#include <QString>

#include <functional>

class MainWindow;
class QEvent;
class ApiClient;
namespace Ui { class ManagedServerDialog; }

// Owns everything related to the infrastructure tree:
// loading, context menu, create dialogs and (cascade) deletion.
class InfrastructureManager final : public QObject
{
public:
    enum class Kind { DataCenter, Network, Group, Server };

    // What an item of the tree knows about itself, all in column 0.
    enum ItemRole
    {
        ManagementIpRole = Qt::UserRole,
        UserNameRole,
        PortRole,
        PublicIpRole,
        HostnameRole,
        PublicIdRole,
        KindRole,
        StatusRole
    };

    struct ApiResult
    {
        bool ok = false;
        QJsonObject object;
        QString error;
        int statusCode = 0;
    };

    using ApiCallback = std::function<void(const ApiResult&)>;
    using DoneCallback = std::function<void(bool, const QString&)>;

    explicit InfrastructureManager(MainWindow *window);

    void refreshInfrastructureView();
    std::function<void()> onTreeLoaded;
    bool handleEventFilter(QObject *watched, QEvent *event);

    void createDataCenter();
    void createNetwork();
    void createServerGroup();
    void createManagedServer();

    // Adds a server from the user's own network (a virtual machine, a home
    // server). It goes to a separate root, "Локальная сеть", which is created
    // together with its network and group when needed.
    void createLocalServer();

    // Deletes the item selected in the tree together with everything inside it.
    void deleteSelected();

    ApiClient *api() const { return m_api; }

    // JSON request to Central (GET / POST / PUT / DELETE).
    void apiRequest(const QString& method,
                    const QString& path,
                    const ApiCallback& callback,
                    const QJsonObject& payload = QJsonObject());

private:
    void loadCatalog(const std::function<void(const QJsonObject&)>& callback);
    void postRequest(const QString& path,
                     const QJsonObject& payload,
                     const QString& operationName);

    // Asks for the server, tests SSH and returns the request for Central
    // without its place in the tree; empty when cancelled or not reachable.
    QJsonObject askServer(const QString& title,
                          const std::function<void(Ui::ManagedServerDialog&)>& prepare,
                          bool local);
    // Passes on the existing id, or creates the node first when id is 0.
    void ensureNode(int id, const QString& path, const QJsonObject& payload,
                    const std::function<void(int)>& next);

    void deleteDirect(Kind kind, const QString& id, const QString& name, bool confirm);
    void deleteRecursive(Kind kind, const QString& id, const DoneCallback& done);
    void deleteEach(Kind childKind, const QJsonArray& items, int index,
                    const DoneCallback& done);

    MainWindow *m_window = nullptr;
    ApiClient *m_api = nullptr;
    int m_generation = 0;
};

#endif // INFRASTRUCTUREMANAGER_H