#include "administratorsview.h"

#include "super_admin/map/mapcanvas.h"

#include <QDateTime>
#include <QFrame>
#include <QGraphicsItem>
#include <QGraphicsScene>
#include <QGraphicsSceneMouseEvent>
#include <QHBoxLayout>
#include <QLabel>
#include <QPainter>
#include <QPushButton>
#include <QScrollArea>
#include <QSignalBlocker>
#include <QTimer>
#include <QVBoxLayout>

#include <algorithm>
#include <functional>
#include <utility>

namespace
{

constexpr qreal kNodeWidth = 216;
constexpr qreal kNodeHeight = 78;
constexpr qreal kRoleHeight = 36;
constexpr qreal kGapX = 30;
constexpr qreal kGapY = 60;
constexpr qreal kStackGap = 14;
constexpr qreal kStackIndent = 30;  // room for the line left of the people
constexpr int kRefreshMs = 15000;   // a link may expire or be used meanwhile
constexpr int kTopRow = 5;          // Super Administrators next to each other

const QString kSuperAdmin = QStringLiteral("super_admin");
const QColor kLine("#BDB9AC");

struct Role
{
    const char *code;
    QString name;
    QString rights;
};

// In the order of the columns. The rights are those of ROLE_PERMISSIONS in
// infrastructure_api.py.
const QList<Role>& roles()
{
    const QString manage = QStringLiteral("Просмотр, управление агентами и изменение инфраструктуры");
    const QString operate = QStringLiteral("Просмотр и управление агентами");
    const QString view = QStringLiteral("Только просмотр");
    static const QList<Role> list = {
        {"super_admin", QStringLiteral("Super Administrator"), QStringLiteral("Полный доступ ко всему")},
        {"infrastructure_admin", QStringLiteral("Infrastructure Admin"), manage},
        {"ot_admin", QStringLiteral("OT Admin"), manage},
        {"security_admin", QStringLiteral("Security Admin"), view},
        {"operator", QStringLiteral("Operator"), operate},
        {"maintenance_support", QStringLiteral("Maintenance Support"), operate},
        {"auditor", QStringLiteral("Auditor"), view},
        {"viewer", QStringLiteral("Viewer"), view},
    };
    return list;
}

const Role *findRole(const QString& code)
{
    for (const Role& role : roles())
        if (code == QLatin1String(role.code))
            return &role;
    return nullptr;
}

QString roleName(const QString& code)
{
    const Role *role = findRole(code);
    return role ? role->name : code.isEmpty() ? QStringLiteral("Без роли") : code;
}

QString roleOf(const QJsonObject& administrator)
{
    return administrator.value("role").toString().trimmed().toLower();
}

QString fullName(const QJsonObject& administrator)
{
    const QString name = (administrator.value("first_name").toString() + ' '
                          + administrator.value("last_name").toString()).trimmed();
    return name.isEmpty() ? administrator.value("username").toString() : name;
}

QString statusText(const QString& status)
{
    if (status == "active")
        return QStringLiteral("Активен");
    if (status == "pending" || status == "invited")
        return QStringLiteral("Приглашён");
    if (status == "locked")
        return QStringLiteral("Заблокирован");
    if (status == "disabled" || status == "suspended")
        return QStringLiteral("Отключён");
    return status;
}

QColor statusColor(const QString& status)
{
    if (status == "active")
        return QColor("#2E9E5B");
    if (status == "pending" || status == "invited")
        return QColor("#D9A400");
    return QColor("#D33F3F");
}

QString registrationState(const QJsonObject& administrator)
{
    return administrator.value("registration").toObject().value("state").toString();
}

// An account that works but that nobody has registered for yet.
bool isNotRegistered(const QJsonObject& administrator)
{
    const QString state = registrationState(administrator);
    return administrator.value("status").toString() == "active" && !state.isEmpty() && state != "registered";
}

QString shortStatus(const QJsonObject& administrator)
{
    if (!isNotRegistered(administrator))
        return statusText(administrator.value("status").toString());
    const QString state = registrationState(administrator);
    return state == "expired"   ? QStringLiteral("Ссылка истекла")
           : state == "waiting" ? QStringLiteral("Ждёт регистрации")
                                : QStringLiteral("Нет ссылки");
}

QColor shortStatusColor(const QJsonObject& administrator)
{
    if (!isNotRegistered(administrator))
        return statusColor(administrator.value("status").toString());
    return registrationState(administrator) == "waiting" ? QColor("#D9A400") : QColor("#D33F3F");
}

QString timeText(const QJsonValue& seconds)
{
    return seconds.isDouble() ? QDateTime::fromSecsSinceEpoch(static_cast<qint64>(seconds.toDouble()))
                                    .toString(QStringLiteral("dd.MM.yyyy HH:mm"))
                              : QString();
}

QFont pixelFont(int pixels, QFont::Weight weight)
{
    QFont font(QStringLiteral("Segoe UI"));
    font.setPixelSize(pixels);
    font.setWeight(weight);
    return font;
}

// The title of a role column.
class RoleItem final : public QGraphicsItem
{
public:
    RoleItem(const QString& name, int count)
        : name_(name), count_(count)
    {
    }

    QRectF boundingRect() const override { return QRectF(-1, -1, kNodeWidth + 2, kRoleHeight + 2); }

    void paint(QPainter *painter, const QStyleOptionGraphicsItem *, QWidget *) override
    {
        painter->setRenderHint(QPainter::Antialiasing);
        painter->setPen(QPen(QColor("#EFCBA9"), 1.2));
        painter->setBrush(QColor("#FFF5E8"));
        painter->drawRoundedRect(QRectF(0, 0, kNodeWidth, kRoleHeight), 9, 9);
        const QRectF text(14, 0, kNodeWidth - 28, kRoleHeight);
        painter->setPen(QColor("#B45A1C"));
        painter->setFont(pixelFont(13, QFont::Bold));
        painter->drawText(text, Qt::AlignLeft | Qt::AlignVCenter,
                          painter->fontMetrics().elidedText(name_, Qt::ElideRight, qRound(text.width()) - 30));
        painter->drawText(text, Qt::AlignRight | Qt::AlignVCenter, QString::number(count_));
    }

private:
    QString name_;
    int count_;
};

} // namespace

// ==================================================================== items

class AdministratorNodeItem final : public QGraphicsItem
{
public:
    AdministratorNodeItem(const QJsonObject& administrator, std::function<void(const QString&)> open)
        : administrator_(administrator), open_(std::move(open))
    {
        setFlag(ItemIsSelectable);
        setCursor(Qt::PointingHandCursor);
        setCacheMode(DeviceCoordinateCache);
    }

    QString id() const { return administrator_.value("public_id").toString(); }
    const QJsonObject& administrator() const { return administrator_; }

    QRectF boundingRect() const override { return QRectF(-2, -2, kNodeWidth + 4, kNodeHeight + 4); }

    void paint(QPainter *painter, const QStyleOptionGraphicsItem *, QWidget *) override
    {
        const bool dark = roleOf(administrator_) == kSuperAdmin;
        const QString name = fullName(administrator_);
        const QColor muted = dark ? QColor("#C9C7BD") : QColor("#77766E");

        painter->setRenderHint(QPainter::Antialiasing);
        painter->setPen(isSelected() ? QPen(QColor("#E0701A"), 3)
                                     : QPen(dark ? QColor("#292A26") : QColor("#CFCCC0"), 1.2));
        painter->setBrush(dark ? QColor("#292A26") : QColor("#FFFFFF"));
        painter->drawRoundedRect(QRectF(0, 0, kNodeWidth, kNodeHeight), 10, 10);

        // Initials
        QString initials;
        for (const QString& part : name.split(' ', Qt::SkipEmptyParts).mid(0, 2))
            initials += part.at(0).toUpper();
        const QRectF circle(12, (kNodeHeight - 40) / 2, 40, 40);
        painter->setPen(Qt::NoPen);
        painter->setBrush(dark ? QColor("#D66C35") : QColor("#F1EEE6"));
        painter->drawEllipse(circle);
        painter->setPen(dark ? QColor("#FFFFFF") : QColor("#69675F"));
        painter->setFont(pixelFont(14, QFont::Bold));
        painter->drawText(circle, Qt::AlignCenter, initials);

        const qreal left = 62;
        const qreal width = kNodeWidth - left - 10;
        const auto line = [&](qreal y, qreal indent, const QFont& font, const QColor& color, const QString& text)
        {
            painter->setFont(font);
            painter->setPen(color);
            painter->drawText(QRectF(left + indent, y, width - indent, 20), Qt::AlignLeft | Qt::AlignVCenter,
                              QFontMetricsF(font).elidedText(text, Qt::ElideRight, width - indent));
        };
        line(9, 0, pixelFont(14, QFont::Bold), dark ? QColor("#FFFFFF") : QColor("#20211E"), name);
        line(29, 0, pixelFont(12, QFont::Normal), muted, administrator_.value("username").toString());
        line(49, 14, pixelFont(12, QFont::DemiBold), muted, shortStatus(administrator_));
        painter->setPen(Qt::NoPen);
        painter->setBrush(shortStatusColor(administrator_));
        painter->drawEllipse(QRectF(left, 55, 9, 9));
    }

protected:
    void mouseDoubleClickEvent(QGraphicsSceneMouseEvent *event) override
    {
        event->accept();
        open_(id());
    }

private:
    QJsonObject administrator_;
    std::function<void(const QString&)> open_;
};

// ==================================================================== view

AdministratorsView::AdministratorsView(QWidget *parent)
    : QWidget(parent)
{
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(12);

    auto *header = new QHBoxLayout;
    header->setSpacing(8);
    auto *titles = new QVBoxLayout;
    titles->setSpacing(0);
    auto *title = new QLabel(QStringLiteral("Access"), this);
    title->setObjectName(QStringLiteral("accessPageTitle"));
    statusLabel_ = new QLabel(QStringLiteral("Загрузка администраторов..."), this);
    statusLabel_->setObjectName(QStringLiteral("accessPageText"));
    statusLabel_->setWordWrap(true);
    titles->addWidget(title);
    titles->addWidget(statusLabel_);
    header->addLayout(titles, 1);

    const auto addButton = [&](const QString& text, const QString& hint)
    {
        auto *button = new QPushButton(text, this);
        button->setToolTip(hint);
        button->setCursor(Qt::PointingHandCursor);
        header->addWidget(button, 0, Qt::AlignVCenter);
        return button;
    };
    QPushButton *zoomOut = addButton(QStringLiteral("−"), QStringLiteral("Уменьшить"));
    QPushButton *zoomIn = addButton(QStringLiteral("+"), QStringLiteral("Увеличить"));
    QPushButton *fit = addButton(QStringLiteral("Показать всё"), QStringLiteral("Уместить схему в окно"));
    refreshButton_ = addButton(QStringLiteral("Обновить"), QString());
    createButton_ = addButton(QStringLiteral("Создать администратора"), QString());
    createButton_->setProperty("primary", true);
    createButton_->setEnabled(false);  // until Central confirms the rights
    layout->addLayout(header);

    auto *body = new QHBoxLayout;
    body->setSpacing(12);
    scene_ = new QGraphicsScene(this);
    canvas_ = new MapCanvas(scene_, this);
    body->addWidget(canvas_, 1);

    detailsPanel_ = new QFrame(this);
    detailsPanel_->setObjectName(QStringLiteral("accessDetails"));
    detailsPanel_->setFixedWidth(290);
    detailsPanel_->setStyleSheet(QStringLiteral(
        "QFrame#accessDetails { background: #FFFFFF; border: 1px solid #E2E0D8; border-radius: 10px; }"));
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
    auto *open = new QPushButton(QStringLiteral("Доступ и управление"), detailsPanel_);
    open->setProperty("primary", true);
    open->setCursor(Qt::PointingHandCursor);
    details->addWidget(detailsTitle_);
    detailsText_->setAlignment(Qt::AlignLeft | Qt::AlignTop);
    auto *scroll = new QScrollArea(detailsPanel_);
    scroll->setFrameShape(QFrame::NoFrame);
    scroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    scroll->setWidgetResizable(true);
    scroll->setWidget(detailsText_);
    details->addWidget(scroll, 1);
    invitationButton_ = new QPushButton(QStringLiteral("Пересоздать ссылку"), detailsPanel_);
    invitationButton_->setToolTip(QStringLiteral("Новая ссылка и новый временный пароль, старые перестанут работать"));
    invitationButton_->setCursor(Qt::PointingHandCursor);
    details->addWidget(invitationButton_);
    details->addWidget(open);
    detailsPanel_->hide();
    body->addWidget(detailsPanel_);
    layout->addLayout(body, 1);

    connect(zoomOut, &QPushButton::clicked, this, [this]() { canvas_->zoom(1 / 1.25); });
    connect(zoomIn, &QPushButton::clicked, this, [this]() { canvas_->zoom(1.25); });
    connect(fit, &QPushButton::clicked, this, [this]() { canvas_->fitAll(); });
    connect(refreshButton_, &QPushButton::clicked, this, &AdministratorsView::refreshRequested);
    connect(createButton_, &QPushButton::clicked, this, &AdministratorsView::createRequested);
    connect(invitationButton_, &QPushButton::clicked, this, [this]()
            {
                if (!selectedId_.isEmpty())
                    emit invitationRequested(selectedId_);
            });
    timer_ = new QTimer(this);
    timer_->setInterval(kRefreshMs);
    connect(timer_, &QTimer::timeout, this, &AdministratorsView::refreshRequested);
    connect(open, &QPushButton::clicked, this, [this]()
            {
                if (!selectedId_.isEmpty())
                    emit detailsRequested(selectedId_);
            });
    connect(scene_, &QGraphicsScene::selectionChanged, this, [this]()
            {
                const QList<QGraphicsItem*> selected = scene_->selectedItems();
                auto *item = selected.isEmpty() ? nullptr : dynamic_cast<AdministratorNodeItem*>(selected.first());
                selectedId_ = item ? item->id() : QString();
                updateDetails();
            });
}

void AdministratorsView::showStatus(const QString& text, bool error)
{
    statusLabel_->setStyleSheet(error ? QStringLiteral("color: #D33F3F; font-weight: 600;") : QString());
    statusLabel_->setText(text);
}

void AdministratorsView::showDenied(const QString& text)
{
    timer_->stop();
    loaded_ = false;
    administrators_ = {};
    buildScene();
    updateDetails();
    createButton_->setEnabled(false);
    showStatus(text, true);
}

void AdministratorsView::showEvent(QShowEvent *event)
{
    QWidget::showEvent(event);
    emit refreshRequested();
    timer_->start();
}

void AdministratorsView::hideEvent(QHideEvent *event)
{
    timer_->stop();
    QWidget::hideEvent(event);
}

QString AdministratorsView::registrationText(const QJsonObject& administrator)
{
    const QJsonObject registration = administrator.value("registration").toObject();
    const QString state = registration.value("state").toString();
    const QString expires = timeText(registration.value("expires_at"));
    if (state == "registered")
    {
        const QString when = timeText(registration.value("registered_at"));
        return when.isEmpty() ? QStringLiteral("Зарегистрирован") : QStringLiteral("Зарегистрирован ") + when;
    }
    if (state == "expired")
        return QStringLiteral("Не зарегистрирован. Срок ссылки истёк ") + expires;
    if (state == "waiting")
        return expires.isEmpty() ? QStringLiteral("Ещё не зарегистрирован. Ссылка действует без срока")
                                 : QStringLiteral("Ещё не зарегистрирован. Ссылка действует до ") + expires;
    if (state == "no_link")
        return QStringLiteral("Не зарегистрирован, действующей ссылки нет");
    return {};
}

void AdministratorsView::showAdministrators(const QJsonArray& administrators)
{
    int super = 0;
    int waiting = 0;
    for (const QJsonValue& value : administrators)
    {
        super += roleOf(value.toObject()) == kSuperAdmin ? 1 : 0;
        waiting += isNotRegistered(value.toObject()) ? 1 : 0;
    }
    showStatus(QStringLiteral("Всего: %1. Главных администраторов: %2. Не зарегистрировались: %3")
                   .arg(administrators.size()).arg(super).arg(waiting));
    createButton_->setEnabled(true);

    if (loaded_ && administrators == administrators_)
        return;
    loaded_ = true;
    administrators_ = administrators;
    buildScene();
    updateDetails();
}

void AdministratorsView::selectAdministrator(const QString& publicId)
{
    scene_->clearSelection();
    if (AdministratorNodeItem *item = items_.value(publicId))
        item->setSelected(true);
}

void AdministratorsView::buildScene()
{
    const QSignalBlocker blocker(scene_);
    items_.clear();
    scene_->clear();

    QHash<QString, QList<AdministratorNodeItem*>> people;
    QStringList columns;
    for (const Role& role : roles())
        columns.append(QLatin1String(role.code));
    for (const QJsonValue& value : std::as_const(administrators_))
    {
        const QJsonObject administrator = value.toObject();
        auto *item = new AdministratorNodeItem(
            administrator, [this](const QString& id)
            {
                // The dialog must not run inside the event of an item that a refresh deletes.
                QMetaObject::invokeMethod(this, [this, id]() { emit detailsRequested(id); }, Qt::QueuedConnection);
            });
        scene_->addItem(item);
        items_.insert(item->id(), item);
        const QString role = roleOf(administrator);
        people[role].append(item);
        if (!columns.contains(role))
            columns.append(role);  // a role this version does not know
    }
    columns.removeAll(kSuperAdmin);
    columns.removeIf([&people](const QString& role) { return !people.contains(role); });

    const auto addLine = [this](const QPointF& from, const QPointF& to)
    {
        scene_->addLine(QLineF(from, to), QPen(kLine, 2))->setZValue(-1);
    };

    const QList<AdministratorNodeItem*> top = people.value(kSuperAdmin);
    const int topColumns = qMin<int>(kTopRow, static_cast<int>(top.size()));
    const qreal topWidth = topColumns * (kNodeWidth + kGapX) - kGapX;
    const qreal columnWidth = kStackIndent + kNodeWidth;
    const qreal columnsWidth = columns.size() * (columnWidth + kGapX) - kGapX;
    const qreal center = qMax(topWidth, columnsWidth) / 2;

    // Super Administrators. Only the last row is connected with the roles;
    // the rows above it are linked to their neighbours below.
    qreal y = 0;
    QList<QPointF> bottoms;
    for (int start = 0; start < top.size(); start += kTopRow)
    {
        const int count = qMin<int>(kTopRow, static_cast<int>(top.size()) - start);
        qreal x = center - (count * (kNodeWidth + kGapX) - kGapX) / 2;
        bottoms.clear();
        for (int i = 0; i < count; ++i, x += kNodeWidth + kGapX)
        {
            top.at(start + i)->setPos(x, y);
            bottoms.append(QPointF(x + kNodeWidth / 2, y + kNodeHeight));
        }
        y += kNodeHeight + kStackGap;
    }
    const qreal rolesY = top.isEmpty() ? 0 : y - kStackGap + kGapY;

    // Role columns
    const qreal busY = rolesY - kGapY / 2;
    QList<qreal> ends;
    for (const QPointF& point : std::as_const(bottoms))
    {
        if (columns.isEmpty())
            break;
        addLine(point, QPointF(point.x(), busY));
        ends.append(point.x());
    }
    qreal x = center - columnsWidth / 2;
    for (const QString& role : std::as_const(columns))
    {
        const QList<AdministratorNodeItem*> members = people.value(role);
        auto *title = new RoleItem(roleName(role), static_cast<int>(members.size()));
        scene_->addItem(title);
        title->setPos(x, rolesY);
        if (!top.isEmpty())
        {
            const qreal middle = x + kNodeWidth / 2;
            addLine(QPointF(middle, busY), QPointF(middle, rolesY));
            ends.append(middle);
        }

        qreal itemY = rolesY + kRoleHeight + kStackGap;
        const qreal trunk = x + kStackIndent / 2;
        for (AdministratorNodeItem *item : members)
        {
            item->setPos(x + kStackIndent, itemY);
            addLine(QPointF(trunk, itemY + kNodeHeight / 2), QPointF(x + kStackIndent, itemY + kNodeHeight / 2));
            itemY += kNodeHeight + kStackGap;
        }
        addLine(QPointF(trunk, rolesY + kRoleHeight), QPointF(trunk, itemY - kStackGap - kNodeHeight / 2));
        x += columnWidth + kGapX;
    }
    if (ends.size() > 1)
    {
        const auto [first, last] = std::minmax_element(ends.cbegin(), ends.cend());
        addLine(QPointF(*first, busY), QPointF(*last, busY));
    }

    if (AdministratorNodeItem *item = items_.value(selectedId_))
        item->setSelected(true);
    else
        selectedId_.clear();

    canvas_->setSceneRect(scene_->itemsBoundingRect().adjusted(-24, -24, 24, 24));
    if (!canvas_->touched())
        canvas_->fitAll();
    canvas_->viewport()->update();
}

void AdministratorsView::updateDetails()
{
    const AdministratorNodeItem *item = items_.value(selectedId_);
    detailsPanel_->setVisible(item != nullptr);
    if (!item)
        return;

    const QJsonObject& administrator = item->administrator();
    const QJsonObject registration = administrator.value("registration").toObject();
    const QString code = roleOf(administrator);
    QString html;
    const auto row = [&html](const QString& name, const QString& value, const QString& style = QString())
    {
        if (!value.isEmpty())
            html += QStringLiteral("<p style='margin:0 0 9px 0'><span style='color:#89877F'>%1</span><br>"
                                   "<span style='%2'>%3</span></p>")
                        .arg(name, style, value.toHtmlEscaped());
    };
    row(QStringLiteral("Статус"), shortStatus(administrator),
        QStringLiteral("font-weight:600;color:") + shortStatusColor(administrator).name());
    row(QStringLiteral("Регистрация"), registrationText(administrator));
    row(QStringLiteral("Создан"), timeText(registration.value("created_at")));
    if (isNotRegistered(administrator))
        row(QStringLiteral("Последняя ссылка создана"), timeText(registration.value("invited_at")));
    row(QStringLiteral("Роль"), roleName(code));
    if (const Role *role = findRole(code))
        row(QStringLiteral("Что может"), role->rights);
    row(QStringLiteral("Логин"), administrator.value("username").toString());
    row(QStringLiteral("Email"), administrator.value("email").toString());
    row(QStringLiteral("Идентификатор"), item->id());

    detailsTitle_->setText(fullName(administrator));
    detailsText_->setText(html);
    invitationButton_->setVisible(isNotRegistered(administrator));
}
