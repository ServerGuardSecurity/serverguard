#include "connectionmapview.h"

#include "mapcanvas.h"

#include <QCheckBox>
#include <QDateTime>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QFrame>
#include <QGraphicsItem>
#include <QGraphicsPathItem>
#include <QGraphicsScene>
#include <QHBoxLayout>
#include <QLabel>
#include <QMessageBox>
#include <QObject>
#include <QPainter>
#include <QPointer>
#include <QPushButton>
#include <QSpinBox>
#include <QStyleOptionGraphicsItem>
#include <QTime>
#include <QTimer>
#include <QVBoxLayout>

#include <utility>

namespace
{

constexpr int kRefreshMs = 10000;

constexpr qreal kNodeWidth = 204;
constexpr qreal kNodeHeight = 92;
constexpr qreal kGapX = 28;
constexpr qreal kGapY = 64;
constexpr qreal kStackGap = 18;    // between servers listed below each other
constexpr qreal kStackIndent = 36; // room for the line on their left
constexpr int kWideRow = 6;        // more servers than this are listed vertically

const QString kCentral = QStringLiteral("central");

QColor linkColor(const QString& state)
{
    if (state == "ok")
        return QColor("#2E9E5B");
    if (state == "warning")
        return QColor("#E0A100");
    if (state == "lost")
        return QColor("#D33F3F");
    return QColor("#9B9A93");
}

QColor statusColor(const QString& status)
{
    if (status == "online")
        return linkColor("ok");
    if (status == "offline")
        return linkColor("lost");
    return linkColor(status);
}

QString statusText(const QString& status)
{
    if (status == "online")
        return QObject::tr("Online");
    if (status == "offline")
        return QObject::tr("Offline");
    if (status == "warning")
        return QObject::tr("Warning");
    return QObject::tr("Unknown");
}

QString roleText(const QString& role)
{
    if (role == "central")
        return QStringLiteral("Central");
    return role == "controller" ? QObject::tr("Controller") : QObject::tr("Server");
}

QString reasonText(const QString& reason)
{
    static const QHash<QString, QString> texts = {
        {"agent_reports", QObject::tr("The agent regularly reports to Central.")},
        {"ping_ok", QObject::tr("The agent is connected, the controller sees the server.")},
        {"ping_failed", QObject::tr("The agent is connected, but the controller no longer sees the server.")},
        {"ping_never_worked", QObject::tr(
                                        "The agent is connected. The controller has never received a ping reply: ping may be blocked.")},
        {"not_checked_yet", QObject::tr("The agent is connected. The controller has not reported a check yet.")},
        {"controller_cannot_check", QObject::tr(
                                        "The agent is connected. The controller has no connection check: update the agent or turn on "
                                        "the module.")},
        {"address_not_reachable", QObject::tr(
                                        "The agent is connected. The controller cannot reach the server address: another network or "
                                        "NAT.")},
        {"controller_lost", QObject::tr("The agent is connected, but the controller is unavailable.")},
        {"agent_silent", QObject::tr("The agent has stopped reporting.")},
        {"agent_silent_ping_ok", QObject::tr(
                                        "The agent is silent, but the server answers the controller. Check the agent service.")},
        {"no_agent", QObject::tr("The agent is not installed yet or has never connected.")},
        {"no_access", QObject::tr("You do not have access to this server.")},
    };
    return texts.value(reason);
}

// Where the way to Central breaks; the codes of sg_agent/core/relay.py.
QString stageText(const QString& stage)
{
    static const QHash<QString, QString> texts = {
        {"dns", QObject::tr("The name of Central cannot be resolved (DNS).")},
        {"timeout", QObject::tr("Central does not answer, the connection times out.")},
        {"refused", QObject::tr("Central refuses the connection: the service or the port is down.")},
        {"unreachable", QObject::tr("There is no network route to Central.")},
        {"network", QObject::tr("Network error.")},
        {"certificate", QObject::tr("The certificate of Central is not confirmed.")},
        {"no_response", QObject::tr("The connection opens, but Central does not answer the request.")},
    };
    return texts.value(stage, stage);
}

QString nodeTitle(const QJsonObject& node)
{
    return node.value("hidden").toBool() ? QObject::tr("No access")
                                         : node.value("name").toString();
}

} // namespace

// ==================================================================== items

class MapNodeItem final : public QGraphicsItem
{
public:
    explicit MapNodeItem(const QJsonObject& node)
        : node_(node)
    {
        setFlag(ItemIsSelectable);
        setCursor(Qt::PointingHandCursor);
        // Moving and zooming the map then only copies ready pictures.
        setCacheMode(DeviceCoordinateCache);
    }

    QString id() const { return node_.value("id").toString(); }

    QRectF boundingRect() const override
    {
        return QRectF(-2, -2, kNodeWidth + 4, kNodeHeight + 4);
    }

    void paint(QPainter *painter, const QStyleOptionGraphicsItem *, QWidget *) override
    {
        const QString role = node_.value("role").toString();
        const bool dark = role == "central";
        const QColor status = statusColor(node_.value("status").toString());
        const QColor text = dark ? QColor("#FFFFFF") : QColor("#20211E");
        const QColor muted = dark ? QColor("#C9C7BD") : QColor("#77766E");

        painter->setRenderHint(QPainter::Antialiasing);
        const QString state = node_.value("link").toObject().value("state").toString();
        if (isSelected())
            painter->setPen(QPen(QColor("#E0701A"), 3));
        else if (state == "lost" || state == "warning")
            painter->setPen(QPen(linkColor(state), 2));
        else
            painter->setPen(QPen(dark ? QColor("#292A26") : QColor("#CFCCC0"), 1.2));
        painter->setBrush(dark ? QColor("#292A26")
                               : role == "controller" ? QColor("#FFF5E8") : QColor("#FFFFFF"));
        painter->drawRoundedRect(QRectF(0, 0, kNodeWidth, kNodeHeight), 10, 10);

        QFont font(QStringLiteral("Segoe UI"));
        const auto line = [&](qreal y, int pixels, int weight, const QColor& color,
                              const QString& value, qreal width, Qt::Alignment alignment = Qt::AlignLeft)
        {
            font.setPixelSize(pixels);
            font.setWeight(static_cast<QFont::Weight>(weight));
            painter->setFont(font);
            painter->setPen(color);
            painter->drawText(QRectF(12, y, width, pixels + 8), alignment | Qt::AlignVCenter,
                              QFontMetricsF(font).elidedText(value, Qt::ElideRight, width));
        };

        const qreal width = kNodeWidth - 24;
        line(7, 14, QFont::Bold, text, nodeTitle(node_), width);

        const QString ip = node_.value("ip").toString();
        line(29, 12, QFont::Normal, muted, ip.isEmpty() ? QObject::tr("IP unknown") : ip, width);

        const int controlled = node_.value("controlled").toInt();
        line(47, 12, QFont::DemiBold, muted, roleText(role), width);
        if (controlled > 0)
            line(47, 12, QFont::Normal, muted, QObject::tr("servers: %1").arg(controlled),
                 width, Qt::AlignRight);

        painter->setPen(Qt::NoPen);
        painter->setBrush(status);
        painter->drawEllipse(QRectF(12, 72, 9, 9));
        font.setPixelSize(12);
        font.setWeight(QFont::DemiBold);
        painter->setFont(font);
        painter->setPen(text);
        painter->drawText(QRectF(27, 66, width - 15, 20), Qt::AlignLeft | Qt::AlignVCenter,
                          statusText(node_.value("status").toString()));

        // Offline stays offline: the ping reply of a controller is only shown beside it.
        if (node_.value("status").toString() == "offline"
            && node_.value("relayed").toObject().value("reachable").toBool())
            line(66, 12, QFont::DemiBold, QColor("#B45A1C"), QObject::tr("ping only"), width, Qt::AlignRight);
        else if (!node_.value("replaces").toString().isEmpty())
            line(66, 12, QFont::DemiBold, QColor("#B45A1C"), QObject::tr("backup"), width, Qt::AlignRight);
    }

private:
    QJsonObject node_;
};

// ==================================================================== layout

namespace
{

// Places a server and everything below it; every level has its own row.
// Servers without own servers are listed below each other when the map would
// otherwise become too wide to read.
class TreeLayout
{
public:
    TreeLayout(const QHash<QString, QStringList>& children, QGraphicsScene *scene,
               const QHash<QString, MapNodeItem*>& items, const QHash<QString, QJsonObject>& nodes)
        : children_(children), scene_(scene), items_(items), nodes_(nodes)
    {
        int leaves = 0;
        for (auto it = items.cbegin(); it != items.cend(); ++it)
            leaves += children.value(it.key()).isEmpty() ? 1 : 0;
        stack_ = leaves > kWideRow;
    }

    // Returns the width used, starting at x.
    qreal place(const QString& id, qreal x, qreal y)
    {
        MapNodeItem *item = items_.value(id);
        const QStringList below = children_.value(id);
        const qreal rowY = y + kNodeHeight + kGapY;

        if (below.isEmpty())
        {
            item->setPos(x, y);
            return kNodeWidth;
        }

        if (stack_ && id != kCentral && isStack(below))
        {
            item->setPos(x, y);
            qreal childY = rowY - kGapY + kStackGap * 1.5;
            for (const QString& child : below)
            {
                items_.value(child)->setPos(x + kStackIndent, childY);
                const QPointF start(x + kStackIndent / 2, y + kNodeHeight);
                const QPointF end(x + kStackIndent, childY + kNodeHeight / 2);
                addLink(child, {start, QPointF(start.x(), end.y()), end});
                childY += kNodeHeight + kStackGap;
            }
            return kNodeWidth + kStackIndent;
        }

        qreal used = 0;
        for (const QString& child : below)
        {
            if (used > 0)
                used += kGapX;
            used += place(child, x + used, rowY);
        }

        const qreal first = items_.value(below.first())->x();
        const qreal last = items_.value(below.last())->x();
        item->setPos((first + last) / 2, y);

        const QPointF start = item->pos() + QPointF(kNodeWidth / 2, kNodeHeight);
        for (const QString& child : below)
        {
            const QPointF end = items_.value(child)->pos() + QPointF(kNodeWidth / 2, 0);
            const qreal middle = y + kNodeHeight + kGapY / 2;
            addLink(child, {start, QPointF(start.x(), middle), QPointF(end.x(), middle), end});
        }
        return qMax(used, kNodeWidth);
    }

private:
    bool isStack(const QStringList& ids) const
    {
        for (const QString& id : ids)
            if (!children_.value(id).isEmpty())
                return false;
        return true;
    }

    void addLink(const QString& child, const QList<QPointF>& points)
    {
        const QString state = nodes_.value(child).value("link").toObject().value("state").toString();
        QPainterPath path(points.first());
        for (const QPointF& point : points)
            path.lineTo(point);

        // Not only the color: a lost connection is dashed, an unknown one dotted.
        QPen pen(linkColor(state), 3, Qt::SolidLine, Qt::FlatCap, Qt::RoundJoin);
        if (state == "lost")
            pen.setStyle(Qt::DashLine);
        else if (state != "ok" && state != "warning")
            pen.setStyle(Qt::DotLine);

        QGraphicsPathItem *link = scene_->addPath(path, pen);
        // Links share their first part: it works as long as one of them works.
        // A problem is seen on the server's own part and on its frame.
        link->setZValue(state == "ok" ? -1 : state == "warning" ? -2 : state == "lost" ? -3 : -4);
    }

    const QHash<QString, QStringList>& children_;
    QGraphicsScene *scene_;
    const QHash<QString, MapNodeItem*>& items_;
    const QHash<QString, QJsonObject>& nodes_;
    bool stack_ = false;
};

} // namespace

// ==================================================================== view

ConnectionMapView::ConnectionMapView(Request request, const QString& centralAddress, QWidget *parent)
    : QWidget(parent),
    request_(std::move(request)),
    centralAddress_(centralAddress),
    emptyText_(QObject::tr("There are no servers yet. Add them on the Assets page."))
{
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(10);

    auto *toolbar = new QHBoxLayout;
    statusLabel_ = new QLabel(QObject::tr("Loading the map..."), this);
    statusLabel_->setWordWrap(true);
    toolbar->addWidget(statusLabel_, 1);

    const auto addButton = [&](const QString& text, const QString& hint)
    {
        auto *button = new QPushButton(text, this);
        button->setToolTip(hint);
        button->setCursor(Qt::PointingHandCursor);
        toolbar->addWidget(button);
        return button;
    };
    QPushButton *zoomOut = addButton(QStringLiteral("−"), QObject::tr("Zoom out"));
    QPushButton *zoomIn = addButton(QStringLiteral("+"), QObject::tr("Zoom in"));
    QPushButton *fit = addButton(QObject::tr("Show all"), QObject::tr("Fit the map to the window"));
    settingsButton_ = addButton(QObject::tr("Map settings"), QObject::tr("Limits and intervals"));
    settingsButton_->hide();
    layout->addLayout(toolbar);

    auto *body = new QHBoxLayout;
    body->setSpacing(12);
    scene_ = new QGraphicsScene(this);
    canvas_ = new MapCanvas(scene_, this);
    body->addWidget(canvas_, 1);

    detailsPanel_ = new QFrame(this);
    detailsPanel_->setObjectName(QStringLiteral("mapDetails"));
    detailsPanel_->setFixedWidth(290);
    detailsPanel_->setStyleSheet(QStringLiteral(
        "QFrame#mapDetails { background: #FFFFFF; border: 1px solid #E2E0D8; border-radius: 10px; }"));
    auto *details = new QVBoxLayout(detailsPanel_);
    details->setContentsMargins(16, 14, 16, 14);
    detailsTitle_ = new QLabel(detailsPanel_);
    detailsTitle_->setTextFormat(Qt::PlainText);
    detailsTitle_->setWordWrap(true);
    detailsTitle_->setStyleSheet(QStringLiteral("font-size: 13pt; font-weight: 700;"));
    detailsText_ = new QLabel(detailsPanel_);
    detailsText_->setTextFormat(Qt::RichText);
    detailsText_->setWordWrap(true);
    detailsText_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    details->addWidget(detailsTitle_);
    details->addWidget(detailsText_);
    details->addStretch(1);
    detailsPanel_->hide();
    body->addWidget(detailsPanel_);
    layout->addLayout(body, 1);

    const auto legend = [](const QString& state, const QString& text)
    {
        return QStringLiteral("<span style='color:%1; font-size:14pt;'>■</span> %2")
            .arg(linkColor(state).name(), text);
    };
    layout->addWidget(new QLabel(
        QStringList{legend("ok", QObject::tr("connection works")),
                    legend("warning", QObject::tr("there is a warning")),
                    legend("lost", QObject::tr("connection lost")),
                    legend("unknown", QObject::tr("state unknown"))}
            .join(QStringLiteral("&nbsp;&nbsp;&nbsp;&nbsp;")), this));

    timer_ = new QTimer(this);
    timer_->setInterval(kRefreshMs);
    connect(timer_, &QTimer::timeout, this, &ConnectionMapView::reload);

    connect(zoomOut, &QPushButton::clicked, this, [this]() { canvas_->zoom(1 / 1.25); });
    connect(zoomIn, &QPushButton::clicked, this, [this]() { canvas_->zoom(1.25); });
    connect(fit, &QPushButton::clicked, this, [this]() { canvas_->fitAll(); });
    connect(settingsButton_, &QPushButton::clicked, this, &ConnectionMapView::openSettings);
    connect(scene_, &QGraphicsScene::selectionChanged, this, [this]()
            {
                const QList<QGraphicsItem*> selected = scene_->selectedItems();
                auto *item = selected.isEmpty() ? nullptr : dynamic_cast<MapNodeItem*>(selected.first());
                selectedId_ = item ? item->id() : QString();
                updateDetails();
            });
}

void ConnectionMapView::showEvent(QShowEvent *event)
{
    QWidget::showEvent(event);
    reload();
    timer_->start();
}

void ConnectionMapView::hideEvent(QHideEvent *event)
{
    timer_->stop();
    QWidget::hideEvent(event);
}

void ConnectionMapView::reload()
{
    if (loading_)
        return;
    loading_ = true;

    QPointer<ConnectionMapView> self(this);
    request_(QStringLiteral("GET"), QStringLiteral("/api/v1/infrastructure/map"), {},
             [self](const Response& response)
             {
                 if (!self)
                     return;
                 self->loading_ = false;

                 if (response.ok)
                 {
                     self->settingsButton_->setVisible(response.object.value("can_manage").toBool());
                     self->showNodes(response.object.value("nodes").toArray());
                     return;
                 }
                 if (response.statusCode == 404)
                     self->setStale(QObject::tr(
                                        "Central does not support the map yet. Update the API files on the server."));
                 else
                     self->setStale(QObject::tr("Could not get the data: ") + response.error);
             });
}

void ConnectionMapView::setStale(const QString& message)
{
    statusLabel_->setStyleSheet(QStringLiteral("color: #D33F3F; font-weight: 600;"));
    statusLabel_->setText(loaded_ ? message + QObject::tr(" The last known data is shown.") : message);
    if (loaded_ && byId_.value(kCentral).value("status").toString() != "unknown")
    {
        // The map was right once, but nobody knows whether it still is.
        for (QJsonObject& node : byId_)
            node.insert("status", QStringLiteral("unknown"));
        buildScene();
        updateDetails();
        stale_ = true;
    }
    for (QGraphicsItem *item : scene_->items())
        item->setOpacity(0.45);
}

void ConnectionMapView::showNodes(const QJsonArray& nodes)
{
    statusLabel_->setStyleSheet(QString());
    statusLabel_->setText(nodes.isEmpty()
                              ? emptyText_
                              : QObject::tr("Updated at %1").arg(QTime::currentTime().toString("HH:mm:ss")));

    // "Last seen" changes all the time but is shown only in the details.
    const auto drawn = [](QJsonArray list)
    {
        for (qsizetype i = 0; i < list.size(); ++i)
        {
            QJsonObject node = list.at(i).toObject();
            node.remove("last_seen_at");
            list[i] = node;
        }
        return list;
    };
    const bool changed = !loaded_ || std::exchange(stale_, false) || drawn(nodes) != drawn(nodes_);

    nodes_ = nodes;
    loaded_ = true;
    byId_.clear();
    int direct = 0;
    for (const QJsonValue& value : nodes)
    {
        const QJsonObject node = value.toObject();
        byId_.insert(node.value("id").toString(), node);
        direct += node.value("parent").toString() == kCentral ? 1 : 0;
    }
    byId_.insert(kCentral, {{"id", kCentral}, {"name", "Central"}, {"ip", centralAddress_},
                            {"role", "central"}, {"status", "online"}, {"controlled", direct}});

    if (changed)
        buildScene();
    else
        for (QGraphicsItem *item : scene_->items())
            item->setOpacity(1.0);
    updateDetails();
}

void ConnectionMapView::buildScene()
{
    const QString selected = selectedId_;
    {
        const QSignalBlocker blocker(scene_);
        items_.clear();
        scene_->clear();

        QHash<QString, QStringList> children;
        for (const QJsonValue& value : std::as_const(nodes_))
        {
            const QJsonObject node = value.toObject();
            children[node.value("parent").toString()].append(node.value("id").toString());
        }
        for (auto it = byId_.cbegin(); it != byId_.cend(); ++it)
        {
            auto *item = new MapNodeItem(it.value());
            scene_->addItem(item);
            items_.insert(it.key(), item);
        }
        TreeLayout(children, scene_, items_, byId_).place(kCentral, 0, 0);

        // The way a report of a cut off server took: over the other links.
        for (auto it = byId_.cbegin(); it != byId_.cend(); ++it)
        {
            const QJsonObject route = it.value().value("route").toObject();
            if (route.isEmpty())
                continue;
            QStringList way{it.key()};
            for (const QJsonValue& hop : route.value("path").toArray())
                way.append(hop.toString());
            way.append(kCentral);
            const QPointF centre(kNodeWidth / 2, kNodeHeight / 2);
            for (qsizetype i = 1; i < way.size(); ++i)
            {
                const MapNodeItem *from = items_.value(way.at(i - 1));
                const MapNodeItem *to = items_.value(way.at(i));
                if (!from || !to)
                    continue;
                const QPointF start = from->pos() + centre, end = to->pos() + centre;
                QPainterPath path(start);
                // Bent to the side, so that it does not lie on the ordinary links.
                path.quadTo((start + end) / 2 + QPointF(kNodeWidth * 0.7, 0), end);
                scene_->addPath(path, QPen(QColor("#D9731F"), 3, Qt::DashDotLine, Qt::RoundCap))->setZValue(-0.5);
            }
        }

        if (MapNodeItem *item = items_.value(selected))
            item->setSelected(true);
        else
            selectedId_.clear();
    }

    // Room around the map, so that it can be moved freely.
    const QRectF content = scene_->itemsBoundingRect().adjusted(-24, -24, 24, 24);
    canvas_->setSceneRect(content);
    if (!canvas_->touched())
        canvas_->fitAll();
    scene_->update();
}

void ConnectionMapView::selectNode(const QString& id)
{
    scene_->clearSelection();
    if (MapNodeItem *item = items_.value(id))
        item->setSelected(true);
}

void ConnectionMapView::updateDetails()
{
    const QJsonObject node = byId_.value(selectedId_);
    detailsPanel_->setVisible(!node.isEmpty());
    if (node.isEmpty())
        return;

    QString html;
    const auto row = [&html](const QString& name, const QString& value, const QColor& color = {})
    {
        if (value.isEmpty())
            return;
        html += QStringLiteral("<p style='margin:0 0 9px 0'><span style='color:#89877F'>%1</span><br>"
                               "<span style='%2'>%3</span></p>")
                    .arg(name, color.isValid() ? QStringLiteral("font-weight:600;color:") + color.name() : QString(),
                         value.toHtmlEscaped());
    };

    const QString status = node.value("status").toString();
    const QString parentId = node.value("parent").toString();
    row(QObject::tr("Status"), statusText(status), statusColor(status));
    row(QObject::tr("Role"), roleText(node.value("role").toString()));
    row(QObject::tr("Connection"), reasonText(node.value("link").toObject().value("reason").toString()));
    if (!node.value("hidden").toBool() && node.value("id").toString() != kCentral && status != "unknown")
        row(QObject::tr("Direct answer of the server"),
            status == "offline" ? QObject::tr("No: the agent of the server is silent.")
                                : QObject::tr("Yes: the agent of the server reports to Central."));
    const QJsonObject relayed = node.value("relayed").toObject();
    if (!relayed.isEmpty() && status != "unknown")
    {
        const QString by = relayed.value("by").toString();
        row(QObject::tr("Through an intermediary"),
            relayed.value("reachable").toBool()
                ? QObject::tr("Controller %1 gets a ping reply. This is not an answer of the server to Central.").arg(by)
                : QObject::tr("Controller %1 gets no ping reply.").arg(by));
    }
    row(QObject::tr("IP address"), node.value("ip").toString());
    row(QObject::tr("Host name"), node.value("hostname").toString());
    row(QObject::tr("Network"), node.value("network").toString());
    const QJsonObject route = node.value("route").toObject();
    if (!route.isEmpty() && status != "unknown")
    {
        QStringList chain{nodeTitle(node)};
        for (const QJsonValue& name : route.value("names").toArray())
            chain.append(name.isString() ? name.toString() : QObject::tr("No access"));
        chain.append(QStringLiteral("Central"));
        row(QObject::tr("Cannot reach Central"), stageText(route.value("stage").toString()), QColor("#D33F3F"));
        row(QObject::tr("The message came through"), chain.join(QStringLiteral(" → ")));
    }
    if (!parentId.isEmpty())
        row(QObject::tr("Controlled by"), nodeTitle(byId_.value(parentId)));
    if (!node.value("hidden").toBool())
        row(QObject::tr("Servers controlled"), QString::number(node.value("controlled").toInt()));
    row(QObject::tr("Backup controller"), node.value("backup").toString());
    row(QObject::tr("Temporarily replaces"), node.value("replaces").toString());
    row(QObject::tr("Temporarily replaced by"), node.value("replaced_by").toString());
    if (node.value("last_seen_at").isDouble())
        row(QObject::tr("Last direct signal of the server"),
            QDateTime::fromSecsSinceEpoch(static_cast<qint64>(node.value("last_seen_at").toDouble()))
                .toString("dd.MM.yyyy HH:mm:ss"));
    row(QObject::tr("Agent version"), node.value("agent_version").toString());

    detailsTitle_->setText(nodeTitle(node));
    detailsText_->setText(html);
}

// ==================================================================== settings

void ConnectionMapView::openSettings()
{
    QPointer<ConnectionMapView> self(this);
    request_(QStringLiteral("GET"), QStringLiteral("/api/v1/infrastructure/map/settings"), {},
             [self](const Response& response)
             {
                 if (!self)
                     return;
                 if (response.ok)
                     self->editSettings(response.object.value("settings").toObject());
                 else
                     QMessageBox::warning(self, QObject::tr("Map settings"), response.error);
             });
}

void ConnectionMapView::editSettings(const QJsonObject& settings)
{
    struct Field { const char *key; QString title; int minimum; int maximum; QString suffix; };
    const QString seconds = QObject::tr(" s");
    // The same limits as MapSettings in connection_map.py.
    const QList<Field> fields = {
        {"central_limit", QObject::tr("Servers directly under Central"), 1, 50, {}},
        {"controller_limit", QObject::tr("Servers per controller"), 1, 20, {}},
        {"check_interval", QObject::tr("Check the connection every"), 10, 3600, seconds},
        {"offline_after", QObject::tr("Treat as Offline after silence of"), 60, 3600, seconds},
        {"failover_after", QObject::tr("Activate the backup after"), 60, 86400, seconds},
    };

    QDialog dialog(this);
    dialog.setWindowTitle(QObject::tr("Map settings"));
    auto *form = new QFormLayout(&dialog);
    QHash<QString, QSpinBox*> inputs;
    for (const Field& field : fields)
    {
        auto *input = new QSpinBox(&dialog);
        input->setRange(field.minimum, field.maximum);
        input->setSuffix(field.suffix);
        input->setValue(settings.value(QLatin1String(field.key)).toInt());
        form->addRow(field.title, input);
        inputs.insert(QLatin1String(field.key), input);
    }
    auto *relay = new QCheckBox(QObject::tr("Pass messages of cut off servers through their neighbours"), &dialog);
    relay->setToolTip(QObject::tr("The agents then listen on the port below. It has to be open between the servers."));
    relay->setChecked(settings.value("relay_enabled").toBool());
    form->addRow(relay);
    auto *port = new QSpinBox(&dialog);
    port->setRange(1024, 65535);
    port->setValue(settings.value("relay_port").toInt(47600));
    form->addRow(QObject::tr("Relay port"), port);
    inputs.insert(QStringLiteral("relay_port"), port);
    auto *note = new QLabel(QObject::tr("Changing the first two values redistributes the servers."), &dialog);
    note->setWordWrap(true);
    form->addRow(note);
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel, &dialog);
    form->addRow(buttons);
    connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);

    if (dialog.exec() != QDialog::Accepted)
        return;

    QJsonObject payload;
    for (auto it = inputs.cbegin(); it != inputs.cend(); ++it)
        payload.insert(it.key(), it.value()->value());
    payload.insert(QStringLiteral("relay_enabled"), relay->isChecked());

    QPointer<ConnectionMapView> self(this);
    request_(QStringLiteral("PUT"), QStringLiteral("/api/v1/infrastructure/map/settings"), payload,
             [self](const Response& response)
             {
                 if (!self)
                     return;
                 if (response.ok)
                     self->reload();
                 else
                     QMessageBox::warning(self, QObject::tr("Map settings"), response.error);
             });
}
