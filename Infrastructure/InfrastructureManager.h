#ifndef INFRASTRUCTUREMANAGER_H
#define INFRASTRUCTUREMANAGER_H

#include <QJsonArray>
#include <QJsonObject>
#include <QObject>
#include <QString>

#include <functional>

class MainWindow;
class QEvent;
class QNetworkAccessManager;

// Owns everything related to the infrastructure tree:
// loading, context menu, create dialogs and (cascade) deletion.
class InfrastructureManager final : public QObject
{
public:
    enum class Kind { DataCenter, Network, Group, Server };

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
    bool handleEventFilter(QObject *watched, QEvent *event);

    void createDataCenter();
    void createNetwork();
    void createServerGroup();
    void createManagedServer();

    // Deletes the item selected in the tree together with everything inside it.
    void cascadeDelete(Kind kind);

    // Generic pinned-certificate JSON request (GET / POST / DELETE).
    void apiRequest(const QString& method,
                    const QString& path,
                    const ApiCallback& callback,
                    const QJsonObject& payload = QJsonObject());

private:
    void loadCatalog(const std::function<void(const QJsonObject&)>& callback);
    void postRequest(const QString& path,
                     const QJsonObject& payload,
                     const QString& operationName);

    void deleteDirect(Kind kind, const QString& id, const QString& name, bool confirm);
    void deleteRecursive(Kind kind, const QString& id, const DoneCallback& done);
    void deleteEach(Kind childKind, const QJsonArray& items, int index,
                    const DoneCallback& done);

    MainWindow *m_window = nullptr;
    QNetworkAccessManager *m_nam = nullptr;
    int m_generation = 0;
};

#endif // INFRASTRUCTUREMANAGER_H