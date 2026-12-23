#include "assetsview.h"

#include "InfrastructureManager.h"

#include <QFrame>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QObject>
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
        return QObject::tr("Delete the data center and everything inside");
    case Kind::Network:
        return QObject::tr("Delete the network and everything inside");
    case Kind::Group:
        return QObject::tr("Delete the group and its servers");
    case Kind::Server:
        break;
    }
    return QObject::tr("Delete the server");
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
    tree_->setHeaderLabels({QObject::tr("Name"), QObject::tr("Type"),
                            QObject::tr("Description"), QObject::tr("Status")});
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
    auto *title = new QLabel(QObject::tr("Assets"), header);
    title->setObjectName(QStringLiteral("assetsPageTitle"));
    auto *text = new QLabel(QObject::tr("Data centers, networks, groups and servers"), header);
    text->setObjectName(QStringLiteral("assetsPageText"));
    titles->addWidget(title);
    titles->addWidget(text);
    layout->addLayout(titles);
    layout->addStretch(1);

    search_ = new QLineEdit(header);
    search_->setPlaceholderText(QObject::tr("Search by name or address"));
    search_->setClearButtonEnabled(true);
    search_->setFixedWidth(240);
    connect(search_, &QLineEdit::textChanged, this, &AssetsView::applyFilter);
    layout->addWidget(search_);

    auto *refresh = new QPushButton(QObject::tr("Refresh"), header);
    refresh->setCursor(Qt::PointingHandCursor);
    connect(refresh, &QPushButton::clicked, this, [this]() { manager_->refreshInfrastructureView(); });
    layout->addWidget(refresh);

    auto *add = new QPushButton(QObject::tr("Add"), header);
    add->setProperty("primary", true);
    add->setCursor(Qt::PointingHandCursor);
    auto *menu = new QMenu(add);
    menu->addAction(QObject::tr("Server"), this, [this]() { manager_->createManagedServer(); });
    menu->addAction(QObject::tr("Server from my local network"), this, [this]() { manager_->createLocalServer(); });
    menu->addSeparator();
    menu->addAction(QObject::tr("Server group"), this, [this]() { manager_->createServerGroup(); });
    menu->addAction(QObject::tr("Network"), this, [this]() { manager_->createNetwork(); });
    menu->addAction(QObject::tr("Data center"), this, [this]() { manager_->createDataCenter(); });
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
    addTile(QStringLiteral("centers"), QObject::tr("Data centers"), dark);
    addTile(QStringLiteral("networks"), QObject::tr("Networks"), dark);
    addTile(QStringLiteral("groups"), QObject::tr("Groups"), dark);
    addTile(QStringLiteral("servers"), QObject::tr("Servers"), dark);
    addTile(QStringLiteral("online"), QObject::tr("Online"), QStringLiteral("#2E9E5B"));
    addTile(QStringLiteral("offline"), QObject::tr("Offline"), QStringLiteral("#D33F3F"));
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

    openButton_ = new QPushButton(QObject::tr("Open server"), panel);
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
                             ? QObject::tr(
                                        "Nothing here yet. Press “Add”: first a data center, then a network, a group and a server. A "
                                        "server from the local network can be added right away.")
                             : QObject::tr("Nothing found."));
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
        detailsTitle_->setText(QObject::tr("Details"));
        detailsText_->setText(QObject::tr("<span style='color:#89877F'>Select an object in the list.</span>"));
        return;
    }

    QString html;
    const auto row = [&html](const QString& name, const QString& value)
    {
        if (!value.isEmpty())
            html += QStringLiteral("<p style='margin:0 0 9px 0'><span style='color:#89877F'>%1</span><br>%2</p>")
                        .arg(name, value.toHtmlEscaped());
    };
    row(QObject::tr("Type"), item->text(1));
    row(QObject::tr("Status"), item->text(3));

    QStringList place;
    for (const QTreeWidgetItem *above = item->parent(); above; above = above->parent())
        place.prepend(above->text(0));
    row(QObject::tr("Location"), place.join(QStringLiteral(" → ")));

    if (server)
    {
        row(QObject::tr("Host name"), item->data(0, Manager::HostnameRole).toString());
        row(QObject::tr("Management IP"), item->data(0, Manager::ManagementIpRole).toString());
        row(QObject::tr("Public IP"), item->data(0, Manager::PublicIpRole).toString());
        const QString user = item->data(0, Manager::UserNameRole).toString();
        if (!user.isEmpty())
            row(QStringLiteral("SSH"), QObject::tr("%1, port %2").arg(user, item->data(0, Manager::PortRole).toString()));
    }
    else
    {
        row(QObject::tr("Description"), item->text(2));
        Counts counts;
        countBelow(item, counts);
        if (kindOf(item) == Kind::DataCenter)
            row(QObject::tr("Networks", "number"), QString::number(counts.networks));
        if (kindOf(item) != Kind::Group)
            row(QObject::tr("Groups", "number"), QString::number(counts.groups));
        row(QObject::tr("Servers", "number"), counts.servers == 0
                                            ? QStringLiteral("0")
                                            : QObject::tr("%1, of them Online: %2").arg(counts.servers).arg(counts.online));
    }
    detailsTitle_->setText(item->text(0));
    detailsText_->setText(html);
    deleteButton_->setText(deleteText(kindOf(item)));
}
