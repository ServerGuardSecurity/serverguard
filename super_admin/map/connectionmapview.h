#ifndef CONNECTIONMAPVIEW_H
#define CONNECTIONMAPVIEW_H

#include <QHash>
#include <QJsonArray>
#include <QJsonObject>
#include <QString>
#include <QWidget>

#include <functional>

class MapCanvas;
class MapNodeItem;
class QFrame;
class QGraphicsScene;
class QLabel;
class QPushButton;
class QTimer;

// The "Map" page: Central, controllers and servers as a connection diagram.
// Data comes from /api/v1/infrastructure/map and is requested only while the
// page is visible.
class ConnectionMapView final : public QWidget
{
    Q_OBJECT

public:
    struct Response
    {
        bool ok = false;
        int statusCode = 0;
        QJsonObject object;
        QString error;
    };
    using Callback = std::function<void(const Response&)>;
    using Request = std::function<void(const QString& method, const QString& path,
                                       const QJsonObject& payload, const Callback& callback)>;

    ConnectionMapView(Request request, const QString& centralAddress, QWidget *parent = nullptr);

    // Shown instead of the map when there are no servers. The default speaks to
    // whoever can add them.
    void setEmptyText(const QString& text) { emptyText_ = text; }
    void reload();
    void showNodes(const QJsonArray& nodes);
    void selectNode(const QString& id);

protected:
    void showEvent(QShowEvent *event) override;
    void hideEvent(QHideEvent *event) override;

private:
    void buildScene();
    void updateDetails();
    void setStale(const QString& message);
    void openSettings();
    void editSettings(const QJsonObject& settings);

    Request request_;
    QString centralAddress_;
    QString emptyText_;

    QJsonArray nodes_;                   // as received
    QHash<QString, QJsonObject> byId_;   // including "central"
    QHash<QString, MapNodeItem*> items_;
    QString selectedId_;
    bool loaded_ = false;
    bool loading_ = false;

    QGraphicsScene *scene_ = nullptr;
    MapCanvas *canvas_ = nullptr;
    QLabel *statusLabel_ = nullptr;
    QPushButton *settingsButton_ = nullptr;
    QFrame *detailsPanel_ = nullptr;
    QLabel *detailsTitle_ = nullptr;
    QLabel *detailsText_ = nullptr;
    QTimer *timer_ = nullptr;
    bool stale_ = false;
};

#endif // CONNECTIONMAPVIEW_H
