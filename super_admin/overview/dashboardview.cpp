#include "dashboardview.h"

#include "servercard.h"

#include <QFrame>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QObject>
#include <QPushButton>
#include <QResizeEvent>
#include <QScrollArea>
#include <QStringList>
#include <QTimer>
#include <QVBoxLayout>

namespace
{

constexpr int kCardColumnWidth = 250;   // ~4 cards on a 1000 px wide page
constexpr int kMaxColumns = 8;

QString usageLine(const QString& label, qint64 used, qint64 total)
{
    if (total <= 0)
        return label + QObject::tr(": no data");

    return QStringLiteral("%1: %2%  (%3 / %4)")
        .arg(label)
        .arg(usagePercent(used, total))
        .arg(formatByteSize(used))
        .arg(formatByteSize(total));
}

QString orDash(const QString& value)
{
    return value.isEmpty() ? QStringLiteral("-") : value;
}

} // namespace

// ==================================================================== construction

DashboardView::DashboardView(QWidget *parent)
    : QWidget(parent)
{
    auto *root = new QVBoxLayout(this);
    root->setContentsMargins(8, 8, 8, 8);
    root->setSpacing(14);

    // ---- header
    auto *header = new QHBoxLayout();
    auto *title = new QLabel(QObject::tr("Servers"), this);
    title->setObjectName("titleLabel");
    header->addWidget(title);
    header->addStretch();

    status_ = new QLabel(this);
    status_->setObjectName("statusLabel");
    header->addWidget(status_);

    auto *refresh = new QPushButton(QObject::tr("Refresh"), this);
    refresh->setCursor(Qt::PointingHandCursor);
    connect(refresh, &QPushButton::clicked, this, &DashboardView::refreshRequested);
    header->addWidget(refresh);
    root->addLayout(header);

    connection_ = new QLabel(this);
    connection_->setObjectName("connectionState");
    connection_->setWordWrap(true);
    root->addWidget(connection_);

    // ---- central server, centred
    auto *centerRow = new QHBoxLayout();
    centerRow->addStretch(1);

    mainCard_ = new ServerCard(ServerCard::Mode::Main, this);
    mainCard_->setMinimumWidth(360);
    mainCard_->setMaximumWidth(480);
    mainCard_->setTitle(QObject::tr("Central server"));
    mainCard_->setLines({QObject::tr("Waiting for data...")});
    connect(mainCard_, &ServerCard::clicked, this, &DashboardView::mainServerRequested);

    centerRow->addWidget(mainCard_, 1);
    centerRow->addStretch(1);
    root->addLayout(centerRow);

    // ---- managed servers
    auto *sectionTitle = new QLabel(QObject::tr("Managed servers"), this);
    sectionTitle->setObjectName("sectionLabel");
    root->addWidget(sectionTitle);

    auto *scroll = new QScrollArea(this);
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);
    scroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);

    gridHost_ = new QWidget(scroll);
    grid_ = new QGridLayout(gridHost_);
    grid_->setContentsMargins(0, 0, 0, 0);
    grid_->setSpacing(12);
    grid_->setAlignment(Qt::AlignTop);
    scroll->setWidget(gridHost_);
    root->addWidget(scroll, 1);

    emptyLabel_ = new QLabel(QObject::tr("No managed servers yet."), gridHost_);
    emptyLabel_->setObjectName("captionLabel");

    layoutCards();
    setConnection(ConnectionState::Unknown);
}

// ==================================================================== public API

void DashboardView::setMainServer(const MainServerSnapshot& s)
{
    mainCard_->setTitle(s.hostname.isEmpty() ? QObject::tr("Central server") : s.hostname);
    mainCard_->setSubtitle(s.osVersion);

    QStringList lines;
    lines << QObject::tr("CPU cores: %1").arg(s.cpuCount);
    lines << usageLine(QObject::tr("Memory"), s.ramUsed, s.ramTotal);
    lines << usageLine(QObject::tr("Storage"), s.diskUsed, s.diskTotal);
    lines << QObject::tr("Click the card for full details");
    mainCard_->setLines(lines);
}

void DashboardView::setManagedServers(const QList<ManagedServer>& servers)
{
    // Rebuild the cards only when something changed, so they do not flicker
    // on every poll.
    QStringList keys;
    for (const ManagedServer& s : servers)
    {
        keys << QStringList{s.publicId, s.name, s.hostname, s.status, s.managementIp,
                            s.managementUsername, QString::number(s.managementPort),
                            s.publicIp, s.description, s.network}.join(QLatin1Char('|'));
    }
    const QString signature = keys.join(QLatin1Char('\n'));
    if (signature == signature_)
        return;

    signature_ = signature;
    rebuildManagedCards(servers);
}

void DashboardView::setConnection(ConnectionState state)
{
    connection_->setText(QStringLiteral("%1   %2").arg(ConnectionStates::code(state), ConnectionStates::steps(state)));
    connection_->setToolTip(ConnectionStates::text(state));
    connection_->setStyleSheet(QStringLiteral("color: %1; font-weight: 600;").arg(ConnectionStates::color(state).name()));
    mainCard_->setStatus(ConnectionStates::code(state));

    if (state == ConnectionState::Online)
        return;

    // Without Central nothing is known about the servers: the last answer
    // must not look like the present state.
    for (ServerCard *card : std::as_const(managedCards_))
        card->setStatus(ConnectionStates::code(ConnectionState::Unknown));
    signature_.clear();
}

void DashboardView::setStatus(const QString& message)
{
    status_->setText(message);
}

// ==================================================================== cards

void DashboardView::rebuildManagedCards(const QList<ManagedServer>& servers)
{
    for (ServerCard *card : managedCards_)
    {
        grid_->removeWidget(card);
        card->deleteLater();
    }
    managedCards_.clear();

    for (const ManagedServer& server : servers)
    {
        auto *card = new ServerCard(ServerCard::Mode::Managed, gridHost_);
        card->setTitle(server.name.isEmpty() ? server.hostname : server.name);
        card->setSubtitle(server.hostname);
        card->setStatus(server.status);
        card->setToolTip(QObject::tr("Status based on the agent signals that Central receives."));

        QStringList lines;
        if (!server.network.isEmpty())
            lines << QObject::tr("Network: %1").arg(server.network);
        lines << QObject::tr("Management: %1:%2")
                     .arg(orDash(server.managementIp))
                     .arg(server.managementPort);
        lines << QObject::tr("Public IP: %1").arg(orDash(server.publicIp));
        if (!server.managementUsername.isEmpty())
            lines << QObject::tr("User: %1").arg(server.managementUsername);
        if (!server.description.isEmpty())
            lines << server.description;
        card->setLines(lines);

        connect(card, &ServerCard::detailsRequested, this,
                [this, server]() { emit managedServerDetailsRequested(server); });

        managedCards_.append(card);
    }

    layoutCards();
}

void DashboardView::layoutCards()
{
    grid_->removeWidget(emptyLabel_);
    for (ServerCard *card : managedCards_)
        grid_->removeWidget(card);

    // Reset the stretch of columns used by the previous layout.
    for (int c = 0; c < kMaxColumns; ++c)
        grid_->setColumnStretch(c, 0);

    if (managedCards_.isEmpty())
    {
        emptyLabel_->show();
        grid_->addWidget(emptyLabel_, 0, 0);
        return;
    }

    emptyLabel_->hide();
    const int columns = qBound(1, gridHost_->width() / kCardColumnWidth, kMaxColumns);

    // Every used column gets the same stretch, so the cards share the row width evenly.
    for (int c = 0; c < columns; ++c)
        grid_->setColumnStretch(c, 1);

    for (int i = 0; i < managedCards_.size(); ++i)
        grid_->addWidget(managedCards_.at(i), i / columns, i % columns);
}
void DashboardView::resizeEvent(QResizeEvent *event)
{
    QWidget::resizeEvent(event);
    // Let the scroll area finish its own layout first, then reflow the columns.
    QTimer::singleShot(0, this, &DashboardView::layoutCards);
}