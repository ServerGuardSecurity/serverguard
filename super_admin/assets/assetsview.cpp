#include "assetsview.h"

#include "InfrastructureManager.h"

#include <QFrame>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QPushButton>
#include <QScrollArea>
#include <QTreeWidget>
#include <QTreeWidgetItemIterator>
#include <QVBoxLayout>

namespace
{

using Manager = InfrastructureManager;
using Kind = InfrastructureManager::Kind;

Kind kindOf(const QTreeWidgetItem *item)
{
    return static_cast<Kind>(item->data(0, Manager::KindRole).toInt());
}

QString statusOf(const QTreeWidgetItem *item)
{
    return item->data(0, Manager::StatusRole).toString();
}

QString deleteText(Kind kind)
{
    switch (kind)
    {
    case Kind::DataCenter:
        return QStringLiteral("Удалить дата-центр и всё внутри");
    case Kind::Network:
        return QStringLiteral("Удалить сеть и всё внутри");
    case Kind::Group:
        return QStringLiteral("Удалить группу и её серверы");
    case Kind::Server:
        break;
    }
    return QStringLiteral("Удалить сервер");
}

// Shows an item when it, something above it or something below it matches.
bool filterItem(QTreeWidgetItem *item, const QString& text, bool parentMatches)
{
    bool matches = parentMatches || text.isEmpty();
    for (int column = 0; column < item->columnCount() && !matches; ++column)
        matches = item->text(column).contains(text, Qt::CaseInsensitive);

    bool visible = matches;
    for (int i = 0; i < item->childCount(); ++i)
        visible = filterItem(item->child(i), text, matches) || visible;
    item->setHidden(!visible);
    return visible;
}

struct Counts
{
    int networks = 0;
    int groups = 0;
    int servers = 0;
    int online = 0;
    int offline = 0;
};

void countBelow(const QTreeWidgetItem *item, Counts& counts)
{
    for (int i = 0; i < item->childCount(); ++i)
    {
        const QTreeWidgetItem *child = item->child(i);
        switch (kindOf(child))
        {
        case Kind::DataCenter:
            break;
        case Kind::Network:
            ++counts.networks;
            break;
        case Kind::Group:
            ++counts.groups;
            break;
        case Kind::Server:
            ++counts.servers;
            counts.online += statusOf(child) == "online" ? 1 : 0;
            counts.offline += statusOf(child) == "offline" ? 1 : 0;
            break;
        }
        countBelow(child, counts);
    }
}

} // namespace

AssetsView::AssetsView(InfrastructureManager *manager, QWidget *parent)
    : QWidget(parent),
    manager_(manager)
{
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(12);
    layout->addWidget(createHeader());
    layout->addWidget(createSummary());

    emptyLabel_ = new QLabel(this);
    emptyLabel_->setWordWrap(true);
    emptyLabel_->hide();
    layout->addWidget(emptyLabel_);

    tree_ = new QTreeWidget(this);
    tree_->setHeaderLabels({QStringLiteral("Название"), QStringLiteral("Тип"),
                            QStringLiteral("Описание"), QStringLiteral("Статус")});
    tree_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    tree_->setUniformRowHeights(true);
    tree_->setIndentation(22);
    tree_->setIconSize(QSize(12, 12));
    tree_->header()->setStretchLastSection(false);
    tree_->header()->setSectionResizeMode(0, QHeaderView::Stretch);
    tree_->header()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    tree_->header()->setSectionResizeMode(2, QHeaderView::Stretch);
    tree_->header()->setSectionResizeMode(3, QHeaderView::ResizeToContents);

    auto *body = new QHBoxLayout;
    body->setSpacing(12);
    body->addWidget(tree_, 1);
    body->addWidget(createDetails());
    layout->addLayout(body, 1);

    connect(tree_, &QTreeWidget::itemSelectionChanged, this, &AssetsView::updateDetails);
    connect(tree_, &QTreeWidget::itemDoubleClicked, this, [this](QTreeWidgetItem *item)
            {
                if (item && kindOf(item) == Kind::Server)
                    emit serverOpenRequested(item);
            });
    updateDetails();
}

QWidget *AssetsView::createHeader()
{
    auto *header = new QWidget(this);
    auto *layout = new QHBoxLayout(header);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(8);

    auto *titles = new QVBoxLayout;
    titles->setSpacing(0);
    auto *title = new QLabel(QStringLiteral("Assets"), header);
    title->setObjectName(QStringLiteral("assetsPageTitle"));
    auto *text = new QLabel(QStringLiteral("Дата-центры, сети, группы и серверы"), header);
    text->setObjectName(QStringLiteral("assetsPageText"));
    titles->addWidget(title);
    titles->addWidget(text);
    layout->addLayout(titles);
    layout->addStretch(1);

    search_ = new QLineEdit(header);
    search_->setPlaceholderText(QStringLiteral("Поиск по имени или адресу"));
    search_->setClearButtonEnabled(true);
    search_->setFixedWidth(240);
    connect(search_, &QLineEdit::textChanged, this, &AssetsView::applyFilter);
    layout->addWidget(search_);

    auto *refresh = new QPushButton(QStringLiteral("Обновить"), header);
    refresh->setCursor(Qt::PointingHandCursor);
    connect(refresh, &QPushButton::clicked, this, [this]() { manager_->refreshInfrastructureView(); });
    layout->addWidget(refresh);

    auto *add = new QPushButton(QStringLiteral("Добавить"), header);
    add->setProperty("primary", true);
    add->setCursor(Qt::PointingHandCursor);
    auto *menu = new QMenu(add);
    menu->addAction(QStringLiteral("Сервер"), this, [this]() { manager_->createManagedServer(); });
    menu->addAction(QStringLiteral("Сервер из моей локальной сети"), this, [this]() { manager_->createLocalServer(); });
    menu->addSeparator();
    menu->addAction(QStringLiteral("Группу серверов"), this, [this]() { manager_->createServerGroup(); });
    menu->addAction(QStringLiteral("Сеть"), this, [this]() { manager_->createNetwork(); });
    menu->addAction(QStringLiteral("Дата-центр"), this, [this]() { manager_->createDataCenter(); });
    add->setMenu(menu);
    layout->addWidget(add);
    return header;
}

QWidget *AssetsView::createSummary()
{
    auto *summary = new QWidget(this);
    auto *layout = new QHBoxLayout(summary);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(10);

    const auto addTile = [&](const QString& key, const QString& name, const QString& color)
    {
        auto *tile = new QFrame(summary);
        tile->setObjectName(QStringLiteral("assetsTile"));
        tile->setStyleSheet(QStringLiteral(
            "QFrame#assetsTile { background: #FFFFFF; border: 1px solid #E2E0D8; border-radius: 10px; }"));
        auto *row = new QHBoxLayout(tile);
        row->setContentsMargins(14, 8, 14, 8);
        auto *caption = new QLabel(name, tile);
        caption->setStyleSheet(QStringLiteral("color: #77766E; font-size: 9pt;"));
        auto *number = new QLabel(QStringLiteral("—"), tile);
        number->setStyleSheet(QStringLiteral("color: %1; font-size: 15pt; font-weight: 800;").arg(color));
        row->addWidget(caption);
        row->addStretch(1);
        row->addWidget(number);
        layout->addWidget(tile, 1);
        numbers_.insert(key, number);
    };
    const QString dark = QStringLiteral("#252620");
    addTile(QStringLiteral("centers"), QStringLiteral("Дата-центры"), dark);
    addTile(QStringLiteral("networks"), QStringLiteral("Сети"), dark);
    addTile(QStringLiteral("groups"), QStringLiteral("Группы"), dark);
    addTile(QStringLiteral("servers"), QStringLiteral("Серверы"), dark);
    addTile(QStringLiteral("online"), QStringLiteral("Online"), QStringLiteral("#2E9E5B"));
    addTile(QStringLiteral("offline"), QStringLiteral("Offline"), QStringLiteral("#D33F3F"));
    return summary;
}

QWidget *AssetsView::createDetails()
{
    auto *panel = new QFrame(this);
    panel->setObjectName(QStringLiteral("assetsDetails"));
    panel->setFixedWidth(290);
    panel->setStyleSheet(QStringLiteral(
        "QFrame#assetsDetails { background: #FFFFFF; border: 1px solid #E2E0D8; border-radius: 10px; }"));

    auto *layout = new QVBoxLayout(panel);
    layout->setContentsMargins(16, 14, 16, 14);
    layout->setSpacing(10);
    detailsTitle_ = new QLabel(panel);
    detailsTitle_->setTextFormat(Qt::PlainText);
    detailsTitle_->setWordWrap(true);
    detailsTitle_->setStyleSheet(QStringLiteral("font-size: 13pt; font-weight: 700;"));
    detailsText_ = new QLabel(panel);
    detailsText_->setTextFormat(Qt::RichText);
    detailsText_->setWordWrap(true);
    detailsText_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    layout->addWidget(detailsTitle_);
    detailsText_->setAlignment(Qt::AlignLeft | Qt::AlignTop);
    auto *scroll = new QScrollArea(panel);
    scroll->setFrameShape(QFrame::NoFrame);
    scroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    scroll->setWidgetResizable(true);
    scroll->setWidget(detailsText_);
    layout->addWidget(scroll, 1);

    openButton_ = new QPushButton(QStringLiteral("Открыть сервер"), panel);
    openButton_->setProperty("primary", true);
    openButton_->setCursor(Qt::PointingHandCursor);
    connect(openButton_, &QPushButton::clicked, this, [this]()
            {
                const QList<QTreeWidgetItem*> selected = tree_->selectedItems();
                if (!selected.isEmpty())
                    emit serverOpenRequested(selected.first());
            });
    layout->addWidget(openButton_);

    deleteButton_ = new QPushButton(panel);
    deleteButton_->setProperty("danger", true);
    deleteButton_->setCursor(Qt::PointingHandCursor);
    connect(deleteButton_, &QPushButton::clicked, this, [this]() { manager_->deleteSelected(); });
    layout->addWidget(deleteButton_);
    return panel;
}

void AssetsView::treeChanged()
{
    Counts counts;
    countBelow(tree_->invisibleRootItem(), counts);
    const auto show = [this](const char *key, int value)
    {
        numbers_.value(QLatin1String(key))->setText(QString::number(value));
    };
    show("centers", tree_->topLevelItemCount());
    show("networks", counts.networks);
    show("groups", counts.groups);
    show("servers", counts.servers);
    show("online", counts.online);
    show("offline", counts.offline);

    applyFilter();
    updateDetails();
}

void AssetsView::applyFilter()
{
    const QString text = search_->text().trimmed();
    bool found = false;
    for (int i = 0; i < tree_->topLevelItemCount(); ++i)
        found = filterItem(tree_->topLevelItem(i), text, false) || found;

    emptyLabel_->setText(tree_->topLevelItemCount() == 0
                             ? QStringLiteral("Здесь пока пусто. Нажмите «Добавить»: сначала дата-центр, затем сеть, "
                                              "группу и сервер. Сервер из локальной сети можно добавить сразу.")
                             : QStringLiteral("Ничего не найдено."));
    emptyLabel_->setVisible(!found);
}

void AssetsView::updateDetails()
{
    const QList<QTreeWidgetItem*> selected = tree_->selectedItems();
    const QTreeWidgetItem *item = selected.isEmpty() ? nullptr : selected.first();
    const bool server = item && kindOf(item) == Kind::Server;
    openButton_->setVisible(server);
    deleteButton_->setVisible(item != nullptr);
    if (!item)
    {
        detailsTitle_->setText(QStringLiteral("Подробности"));
        detailsText_->setText(QStringLiteral("<span style='color:#89877F'>Выберите объект в списке.</span>"));
        return;
    }

    QString html;
    const auto row = [&html](const QString& name, const QString& value)
    {
        if (!value.isEmpty())
            html += QStringLiteral("<p style='margin:0 0 9px 0'><span style='color:#89877F'>%1</span><br>%2</p>")
                        .arg(name, value.toHtmlEscaped());
    };
    row(QStringLiteral("Тип"), item->text(1));
    row(QStringLiteral("Статус"), item->text(3));

    QStringList place;
    for (const QTreeWidgetItem *above = item->parent(); above; above = above->parent())
        place.prepend(above->text(0));
    row(QStringLiteral("Расположение"), place.join(QStringLiteral(" → ")));

    if (server)
    {
        row(QStringLiteral("Имя хоста"), item->data(0, Manager::HostnameRole).toString());
        row(QStringLiteral("IP управления"), item->data(0, Manager::ManagementIpRole).toString());
        row(QStringLiteral("Внешний IP"), item->data(0, Manager::PublicIpRole).toString());
        const QString user = item->data(0, Manager::UserNameRole).toString();
        if (!user.isEmpty())
            row(QStringLiteral("SSH"), QStringLiteral("%1, порт %2").arg(user, item->data(0, Manager::PortRole).toString()));
    }
    else
    {
        row(QStringLiteral("Описание"), item->text(2));
        Counts counts;
        countBelow(item, counts);
        if (kindOf(item) == Kind::DataCenter)
            row(QStringLiteral("Сетей"), QString::number(counts.networks));
        if (kindOf(item) != Kind::Group)
            row(QStringLiteral("Групп"), QString::number(counts.groups));
        row(QStringLiteral("Серверов"), counts.servers == 0
                                            ? QStringLiteral("0")
                                            : QStringLiteral("%1, из них Online: %2").arg(counts.servers).arg(counts.online));
    }
    detailsTitle_->setText(item->text(0));
    detailsText_->setText(html);
    deleteButton_->setText(deleteText(kindOf(item)));
}
