#include "viewerwindow.h"

#include "common/updates/desktopupdater.h"
#include "common/notifications/notificationcenter.h"
#include "common/notifications/notificationsview.h"
#include "common/sessionsview.h"

#include <QDateTime>
#include <QFrame>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QJsonValue>
#include <QLabel>
#include <QLayoutItem>
#include <QList>
#include <QPushButton>
#include <QScrollArea>
#include <QTimer>
#include <QVBoxLayout>
#include <QWidget>

namespace
{

constexpr int CARD_COLUMNS = 3;
constexpr int REFRESH_INTERVAL_MS = 30000;

const QString SERVERS_API_PATH =
    QStringLiteral("/api/v1/viewer/servers");

QString orDash(const QString &text)
{
    return text.isEmpty() ? QStringLiteral("-") : text;
}

QString formatLastSeen(const QJsonValue &value)
{
    const QString iso = value.toString();

    if (iso.isEmpty())
        return QStringLiteral("never");

    const QDateTime dateTime =
        QDateTime::fromString(iso, Qt::ISODate).toLocalTime();

    return dateTime.isValid()
               ? dateTime.toString(QStringLiteral("dd.MM.yyyy HH:mm:ss"))
               : iso;
}

} // namespace


ViewerWindow::ViewerWindow(
    const CentralConfig &config,
    const QString &username,
    QWidget *parent)
    : QMainWindow(parent)
    , m_config(config)
    , m_username(username)
    , m_api(new ApiClient(config.apiBaseUrl, config.trusted(), this))
{
    setWindowTitle(QStringLiteral("ServerGuard Central - Viewer"));
    resize(980, 680);
    setMinimumSize(640, 480);

    applyStyle();

    setupUi();

    connect(
        m_refreshButton,
        &QPushButton::clicked,
        this,
        &ViewerWindow::loadServers);

    loadServers();
    m_refreshTimer->start();
    startNotifications();

    if (auto *layout = qobject_cast<QVBoxLayout *>(centralWidget()->layout()))
        layout->insertWidget(0, new UpdateBanner(m_api, centralWidget()));
}


void ViewerWindow::startNotifications()
{
    m_notificationCenter = new NotificationCenter(
        m_config.apiBaseUrl, m_config.trusted(), this, this);

    connect(
        m_notificationCenter,
        &NotificationCenter::unreadCountChanged,
        this,
        [this](int count)
        {
            m_notificationsButton->setText(
                count > 0 ? QStringLiteral("Messages (%1)").arg(count)
                          : QStringLiteral("Messages"));
        });

    connect(
        m_notificationCenter,
        &NotificationCenter::openRequested,
        this,
        [this](const QString &id)
        {
            showNormal();
            activateWindow();
            openNotifications(id);
        });

    connect(
        m_notificationsButton,
        &QPushButton::clicked,
        this,
        [this]() { openNotifications(); });

    m_notificationsButton->setEnabled(true);
    m_notificationCenter->start();
}


void ViewerWindow::openNotifications(const QString &id)
{
    if (m_notificationsView)
    {
        m_notificationsView->reload();
    }
    else
    {
        m_notificationsView = new NotificationsView(
            m_config.apiBaseUrl, m_config.trusted(), this);
        m_notificationsView->setAttribute(Qt::WA_DeleteOnClose);

        connect(
            m_notificationsView,
            &NotificationsView::notificationsChanged,
            m_notificationCenter,
            &NotificationCenter::refreshNow);

        connect(
            m_notificationsView,
            &QObject::destroyed,
            this,
            [this]() { m_notificationsView = nullptr; });
    }

    m_notificationsView->openNotification(id);
    m_notificationsView->show();
    m_notificationsView->raise();
    m_notificationsView->activateWindow();
}


void ViewerWindow::setupUi()
{
    QWidget *central = new QWidget(this);
    central->setObjectName(QStringLiteral("central"));
    setCentralWidget(central);

    QVBoxLayout *root = new QVBoxLayout(central);
    root->setContentsMargins(24, 20, 24, 16);
    root->setSpacing(10);

    QHBoxLayout *header = new QHBoxLayout();

    QLabel *title = new QLabel(QStringLiteral("Server status"), central);
    title->setObjectName(QStringLiteral("pageTitle"));

    m_refreshButton = new QPushButton(QStringLiteral("Refresh"), central);
    m_refreshButton->setCursor(Qt::PointingHandCursor);

    m_notificationsButton = new QPushButton(QStringLiteral("Messages"), central);
    m_notificationsButton->setCursor(Qt::PointingHandCursor);
    m_notificationsButton->setEnabled(false);

    header->addWidget(title);
    header->addStretch(1);
    auto *sessionsButton = new QPushButton(QStringLiteral("Sessions"), central);
    sessionsButton->setCursor(Qt::PointingHandCursor);
    connect(sessionsButton, &QPushButton::clicked, this, [this]()
            {
                SessionsView::open(m_api, QStringLiteral("/api/v1/auth/sessions"),
                                   QStringLiteral("Мои сеансы"), this);
            });

    header->addWidget(sessionsButton);
    header->addWidget(m_notificationsButton);
    header->addWidget(m_refreshButton);
    root->addLayout(header);

    QLabel *subtitle = new QLabel(
        QStringLiteral("Signed in as: %1").arg(m_username),
        central);
    subtitle->setObjectName(QStringLiteral("subtitleLabel"));
    root->addWidget(subtitle);

    m_summaryLabel = new QLabel(central);
    m_summaryLabel->setObjectName(QStringLiteral("summaryLabel"));
    root->addWidget(m_summaryLabel);

    QScrollArea *scroll = new QScrollArea(central);
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);
    scroll->viewport()->setStyleSheet(QStringLiteral("background: transparent;"));

    m_cardsContainer = new QWidget(scroll);
    m_cardsContainer->setObjectName(QStringLiteral("cardsContainer"));

    m_cardsLayout = new QGridLayout(m_cardsContainer);
    m_cardsLayout->setContentsMargins(0, 0, 0, 0);
    m_cardsLayout->setSpacing(12);

    scroll->setWidget(m_cardsContainer);
    root->addWidget(scroll, 1);

    m_statusLabel = new QLabel(central);
    m_statusLabel->setObjectName(QStringLiteral("statusLabel"));
    m_statusLabel->setAlignment(Qt::AlignCenter);
    m_statusLabel->setWordWrap(true);
    root->addWidget(m_statusLabel);

    m_refreshTimer = new QTimer(this);
    m_refreshTimer->setInterval(REFRESH_INTERVAL_MS);
    connect(m_refreshTimer, &QTimer::timeout, this, &ViewerWindow::loadServers);
}


void ViewerWindow::applyStyle()
{
    setStyleSheet(R"(
        QMainWindow {
            background-color: #111827;
        }

        QWidget#central {
            background-color: #111827;
        }

        QWidget#cardsContainer {
            background: transparent;
        }

        QLabel {
            color: #E5E7EB;
            font-size: 13px;
        }

        QLabel#pageTitle {
            color: #FFFFFF;
            font-size: 24px;
            font-weight: bold;
        }

        QLabel#subtitleLabel {
            color: #9CA3AF;
            font-size: 13px;
        }

        QLabel#summaryLabel {
            color: #E5E7EB;
            font-size: 14px;
            font-weight: bold;
        }

        QLabel#statusLabel {
            font-size: 12px;
        }

        QFrame#serverCard {
            background-color: #182334;
            border: 1px solid #2B3B52;
            border-radius: 10px;
        }

        QLabel#cardTitle {
            color: #FFFFFF;
            font-size: 15px;
            font-weight: bold;
        }

        QLabel#cardMuted {
            color: #9CA3AF;
            font-size: 12px;
        }

        QPushButton {
            background-color: #2563EB;
            border: none;
            border-radius: 6px;
            color: white;
            font-size: 13px;
            font-weight: bold;
            padding: 8px 18px;
        }

        QPushButton:hover {
            background-color: #1D4ED8;
        }

        QPushButton:pressed {
            background-color: #1E40AF;
        }

        QPushButton:disabled {
            background-color: #374151;
            color: #9CA3AF;
        }
    )");
}


void ViewerWindow::loadServers()
{
    if (m_requestInProgress)
        return;

    m_requestInProgress = true;
    m_refreshButton->setEnabled(false);
    showStatus(QStringLiteral("Loading servers..."), false);

    m_api->request("GET", SERVERS_API_PATH,
                   [this](const ApiClient::Response &response) { handleServers(response); });
}


void ViewerWindow::handleServers(const ApiClient::Response &response)
{
    m_requestInProgress = false;
    m_refreshButton->setEnabled(true);

    if (!response.ok)
    {
        // The cards show the last answer, not the present state.
        m_cardsContainer->setEnabled(false);
        m_summaryLabel->setText(QStringLiteral("Server state is unknown (%1)")
                                    .arg(ConnectionStates::code(response.state)));
        showStatus(response.error + QLatin1Char('\n') + ConnectionStates::steps(response.state), true);
        return;
    }

    m_cardsContainer->setEnabled(true);
    showServers(response.object.value(QStringLiteral("servers")).toArray());

    showStatus(
        QStringLiteral("%1   Last update: %2")
            .arg(ConnectionStates::steps(response.state),
                 QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss"))),
        false);
}


void ViewerWindow::showServers(const QJsonArray &servers)
{
    while (QLayoutItem *item = m_cardsLayout->takeAt(0))
    {
        if (QWidget *widget = item->widget())
            widget->deleteLater();

        delete item;
    }

    int working = 0;
    for (const QJsonValue &value : servers)
    {
        if (value.toObject().value(QStringLiteral("is_working")).toBool(false))
            ++working;
    }

    const int total = servers.size();

    m_summaryLabel->setText(
        QStringLiteral("Total: %1     Working: %2     Not working: %3")
            .arg(total)
            .arg(working)
            .arg(total - working));

    if (servers.isEmpty())
    {
        QLabel *empty = new QLabel(
            QStringLiteral("No servers are available for your account."),
            m_cardsContainer);
        empty->setAlignment(Qt::AlignCenter);
        m_cardsLayout->addWidget(empty, 0, 0, 1, CARD_COLUMNS);
        return;
    }

    int index = 0;
    for (const QJsonValue &value : servers)
    {
        const int row = index / CARD_COLUMNS;
        const int column = index % CARD_COLUMNS;

        m_cardsLayout->addWidget(
            createServerCard(value.toObject()),
            row,
            column,
            Qt::AlignTop);

        ++index;
    }

    const int rowCount = (total + CARD_COLUMNS - 1) / CARD_COLUMNS;
    m_cardsLayout->setRowStretch(rowCount, 1);

    for (int column = 0; column < CARD_COLUMNS; ++column)
        m_cardsLayout->setColumnStretch(column, 1);
}


QWidget *ViewerWindow::createServerCard(const QJsonObject &server)
{
    const bool working =
        server.value(QStringLiteral("is_working")).toBool(false);

    QFrame *card = new QFrame(m_cardsContainer);
    card->setObjectName(QStringLiteral("serverCard"));
    card->setMinimumWidth(240);

    QVBoxLayout *layout = new QVBoxLayout(card);
    layout->setContentsMargins(16, 14, 16, 14);
    layout->setSpacing(6);

    QLabel *nameLabel = new QLabel(
        orDash(server.value(QStringLiteral("name")).toString()),
        card);
    nameLabel->setObjectName(QStringLiteral("cardTitle"));
    nameLabel->setWordWrap(true);

    QLabel *hostLabel = new QLabel(
        orDash(server.value(QStringLiteral("hostname")).toString()),
        card);
    hostLabel->setObjectName(QStringLiteral("cardMuted"));

    QLabel *placeLabel = new QLabel(
        QStringLiteral("%1 / %2 / %3").arg(
            orDash(server.value(QStringLiteral("data_center")).toString()),
            orDash(server.value(QStringLiteral("network_zone")).toString()),
            orDash(server.value(QStringLiteral("server_group")).toString())),
        card);
    placeLabel->setObjectName(QStringLiteral("cardMuted"));
    placeLabel->setWordWrap(true);

    QLabel *typeLabel = new QLabel(
        QStringLiteral("Type: %1 · Criticality: %2").arg(
            orDash(server.value(QStringLiteral("server_type")).toString()),
            orDash(server.value(QStringLiteral("criticality")).toString())),
        card);

    QLabel *agentLabel = new QLabel(
        QStringLiteral("Agent: %1").arg(
            orDash(server.value(QStringLiteral("agent_status")).toString())),
        card);

    QLabel *badge = new QLabel(
        working ? QStringLiteral("WORKING") : QStringLiteral("NOT WORKING"),
        card);
    badge->setAlignment(Qt::AlignCenter);
    badge->setStyleSheet(
        QStringLiteral(
            "background-color: %1; color: white; font-weight: bold; "
            "border-radius: 6px; padding: 4px 8px;")
            .arg(working ? QStringLiteral("#059669") : QStringLiteral("#B91C1C")));

    QLabel *seenLabel = new QLabel(
        QStringLiteral("Last signal: %1").arg(
            formatLastSeen(server.value(QStringLiteral("last_seen_at")))),
        card);
    seenLabel->setObjectName(QStringLiteral("cardMuted"));
    seenLabel->setWordWrap(true);

    layout->addWidget(nameLabel);
    layout->addWidget(hostLabel);
    layout->addWidget(placeLabel);
    layout->addWidget(typeLabel);
    layout->addWidget(agentLabel);
    layout->addSpacing(4);
    layout->addWidget(badge);
    layout->addWidget(seenLabel);

    return card;
}


void ViewerWindow::showStatus(const QString &text, bool isError)
{
    m_statusLabel->setText(text);
    m_statusLabel->setStyleSheet(
        isError
            ? QStringLiteral("color: #F87171; font-size: 12px;")
            : QStringLiteral("color: #60A5FA; font-size: 12px;"));
}
