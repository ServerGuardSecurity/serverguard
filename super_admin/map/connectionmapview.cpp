#include "connectionmapview.h"

#include <QDateTime>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QFrame>
#include <QGraphicsItem>
#include <QGraphicsPathItem>
#include <QGraphicsScene>
#include <QGraphicsView>
#include <QHBoxLayout>
#include <QLabel>
#include <QMessageBox>
#include <QPainter>
#include <QPointer>
#include <QPushButton>
#include <QScrollBar>
#include <QSpinBox>
#include <QStyleOptionGraphicsItem>
#include <QTime>
#include <QTimer>
#include <QVBoxLayout>
#include <QWheelEvent>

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
        return QStringLiteral("Online");
    if (status == "offline")
        return QStringLiteral("Offline");
    if (status == "warning")
        return QStringLiteral("Warning");
    return QStringLiteral("Неизвестно");
}

QString roleText(const QString& role)
{
    if (role == "central")
        return QStringLiteral("Central");
    return role == "controller" ? QStringLiteral("Controller") : QStringLiteral("Server");
}

QString reasonText(const QString& reason)
{
    static const QHash<QString, QString> texts = {
        {"agent_reports", QStringLiteral("Агент регулярно сообщает о себе в Central.")},
        {"ping_ok", QStringLiteral("Агент на связи, контроллер видит сервер.")},
        {"ping_failed", QStringLiteral("Агент на связи, но контроллер перестал видеть сервер.")},
        {"ping_never_worked", QStringLiteral("Агент на связи. Контроллер ни разу не получил ответ на ping: возможно, он запрещён.")},
        {"not_checked_yet", QStringLiteral("Агент на связи. Контроллер ещё не сообщил о проверке.")},
        {"controller_cannot_check", QStringLiteral("Агент на связи. На контроллере нет проверки связи: обновите агент или включите модуль.")},
        {"address_not_reachable", QStringLiteral("Агент на связи. Адрес сервера недоступен контроллеру: другая сеть или NAT.")},
        {"controller_lost", QStringLiteral("Агент на связи, но контроллер недоступен.")},
        {"agent_silent", QStringLiteral("Агент перестал сообщать о себе.")},
        {"agent_silent_ping_ok", QStringLiteral("Агент молчит, но сервер отвечает контроллеру. Проверьте службу агента.")},
        {"no_agent", QStringLiteral("Агент ещё не установлен или не подключался.")},
        {"no_access", QStringLiteral("У вас нет доступа к этому серверу.")},
    };
    return texts.value(reason);
}

QString nodeTitle(const QJsonObject& node)
{
    return node.value("hidden").toBool() ? QStringLiteral("Нет доступа")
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
        line(29, 12, QFont::Normal, muted, ip.isEmpty() ? QStringLiteral("IP неизвестен") : ip, width);

        const int controlled = node_.value("controlled").toInt();
        line(47, 12, QFont::DemiBold, muted, roleText(role), width);
        if (controlled > 0)
            line(47, 12, QFont::Normal, muted, QStringLiteral("серверов: %1").arg(controlled),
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

        if (!node_.value("replaces").toString().isEmpty())
            line(66, 12, QFont::DemiBold, QColor("#B45A1C"), QStringLiteral("резерв"), width, Qt::AlignRight);
    }

private:
    QJsonObject node_;
};

// ==================================================================== canvas

// Wheel zooms, dragging moves the map.
class ConnectionMapCanvas final : public QGraphicsView
{
public:
    using QGraphicsView::QGraphicsView;

    void zoom(qreal factor)
    {
        const qreal scale = transform().m11() * factor;
        if (scale < 0.1 || scale > 3.0)
            return;
        touched_ = true;
        this->scale(factor, factor);
    }

    void fitAll()
    {
        touched_ = false;
        const QRectF content = sceneRect();
        if (content.isEmpty() || viewport()->width() < 50)
            return;
        fitInView(content, Qt::KeepAspectRatio);
        if (transform().m11() > 1.0)  // a few servers should not become huge
        {
            resetTransform();
            centerOn(content.center());
        }
    }

    // Until the user zooms or moves the map it always shows everything.
    bool touched() const { return touched_; }

protected:
    void wheelEvent(QWheelEvent *event) override
    {
        if (event->angleDelta().y() != 0)
            zoom(event->angleDelta().y() > 0 ? 1.15 : 1 / 1.15);
        event->accept();
    }

    void mouseMoveEvent(QMouseEvent *event) override
    {
        const QPoint before(horizontalScrollBar()->value(), verticalScrollBar()->value());
        QGraphicsView::mouseMoveEvent(event);
        if (before != QPoint(horizontalScrollBar()->value(), verticalScrollBar()->value()))
            touched_ = true;
    }

    void resizeEvent(QResizeEvent *event) override
    {
        QGraphicsView::resizeEvent(event);
        if (!touched_)
            fitAll();
    }

private:
    bool touched_ = false;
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
    centralAddress_(centralAddress)
{
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(10);

    auto *toolbar = new QHBoxLayout;
    statusLabel_ = new QLabel(QStringLiteral("Загрузка карты..."), this);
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
    QPushButton *zoomOut = addButton(QStringLiteral("−"), QStringLiteral("Уменьшить"));
    QPushButton *zoomIn = addButton(QStringLiteral("+"), QStringLiteral("Увеличить"));
    QPushButton *fit = addButton(QStringLiteral("Показать всё"), QStringLiteral("Уместить карту в окно"));
    settingsButton_ = addButton(QStringLiteral("Настройки карты"), QStringLiteral("Лимиты и интервалы"));
    settingsButton_->hide();
    layout->addLayout(toolbar);

    auto *body = new QHBoxLayout;
    body->setSpacing(12);
    scene_ = new QGraphicsScene(this);
    canvas_ = new ConnectionMapCanvas(scene_, this);
    canvas_->setDragMode(QGraphicsView::ScrollHandDrag);
    canvas_->setTransformationAnchor(QGraphicsView::AnchorUnderMouse);
    canvas_->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    canvas_->setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    canvas_->setStyleSheet(QStringLiteral(
        "QGraphicsView { background: #FAF9F5; border: 1px solid #E2E0D8; border-radius: 10px; }"));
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
        QStringList{legend("ok", QStringLiteral("связь работает")),
                    legend("warning", QStringLiteral("есть предупреждение")),
                    legend("lost", QStringLiteral("связь потеряна")),
                    legend("unknown", QStringLiteral("состояние неизвестно"))}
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
                 if (response.statusCode == 401)
                 {
                     self->timer_->stop();
                     self->setStale(QStringLiteral("Сессия истекла. Войдите снова."));
                 }
                 else if (response.statusCode == 404)
                     self->setStale(QStringLiteral("Central ещё не поддерживает карту. Обновите файлы API на сервере."));
                 else
                     self->setStale(QStringLiteral("Не удалось получить данные: ") + response.error);
             });
}

void ConnectionMapView::setStale(const QString& message)
{
    statusLabel_->setStyleSheet(QStringLiteral("color: #D33F3F; font-weight: 600;"));
    statusLabel_->setText(loaded_ ? message + QStringLiteral(" Показаны последние известные данные.") : message);
    for (QGraphicsItem *item : scene_->items())
        item->setOpacity(0.45);
}

void ConnectionMapView::showNodes(const QJsonArray& nodes)
{
    statusLabel_->setStyleSheet(QString());
    statusLabel_->setText(nodes.isEmpty()
                              ? QStringLiteral("Серверов пока нет. Добавьте их на странице Assets.")
                              : QStringLiteral("Обновлено в %1").arg(QTime::currentTime().toString("HH:mm:ss")));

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
    const bool changed = !loaded_ || drawn(nodes) != drawn(nodes_);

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
    row(QStringLiteral("Статус"), statusText(status), statusColor(status));
    row(QStringLiteral("Роль"), roleText(node.value("role").toString()));
    row(QStringLiteral("Соединение"), reasonText(node.value("link").toObject().value("reason").toString()));
    row(QStringLiteral("IP-адрес"), node.value("ip").toString());
    row(QStringLiteral("Имя хоста"), node.value("hostname").toString());
    row(QStringLiteral("Сеть"), node.value("network").toString());
    if (!parentId.isEmpty())
        row(QStringLiteral("Кто контролирует"), nodeTitle(byId_.value(parentId)));
    if (!node.value("hidden").toBool())
        row(QStringLiteral("Серверов под контролем"), QString::number(node.value("controlled").toInt()));
    row(QStringLiteral("Резервный контроллер"), node.value("backup").toString());
    row(QStringLiteral("Временно заменяет"), node.value("replaces").toString());
    row(QStringLiteral("Временно заменён на"), node.value("replaced_by").toString());
    if (node.value("last_seen_at").isDouble())
        row(QStringLiteral("Последний сигнал агента"),
            QDateTime::fromSecsSinceEpoch(static_cast<qint64>(node.value("last_seen_at").toDouble()))
                .toString("dd.MM.yyyy HH:mm:ss"));
    row(QStringLiteral("Версия агента"), node.value("agent_version").toString());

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
                     QMessageBox::warning(self, QStringLiteral("Настройки карты"), response.error);
             });
}

void ConnectionMapView::editSettings(const QJsonObject& settings)
{
    struct Field { const char *key; QString title; int minimum; int maximum; QString suffix; };
    const QString seconds = QStringLiteral(" с");
    // The same limits as MapSettings in connection_map.py.
    const QList<Field> fields = {
        {"central_limit", QStringLiteral("Серверов напрямую у Central"), 1, 50, {}},
        {"controller_limit", QStringLiteral("Серверов у одного контроллера"), 1, 20, {}},
        {"check_interval", QStringLiteral("Проверять связь каждые"), 10, 3600, seconds},
        {"offline_after", QStringLiteral("Считать Offline после молчания"), 60, 3600, seconds},
        {"failover_after", QStringLiteral("Включать резерв через"), 60, 86400, seconds},
    };

    QDialog dialog(this);
    dialog.setWindowTitle(QStringLiteral("Настройки карты"));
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
    auto *note = new QLabel(QStringLiteral("При изменении первых двух значений серверы распределяются заново."), &dialog);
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

    QPointer<ConnectionMapView> self(this);
    request_(QStringLiteral("PUT"), QStringLiteral("/api/v1/infrastructure/map/settings"), payload,
             [self](const Response& response)
             {
                 if (!self)
                     return;
                 if (response.ok)
                     self->reload();
                 else
                     QMessageBox::warning(self, QStringLiteral("Настройки карты"), response.error);
             });
}
