#include "viewerwindow.h"
#include "infrastructureview.h"
#include "responsibleview.h"
#include "viewerformat.h"
#include "super_admin/map/connectionmapview.h"
#include "common/i18n/language.h"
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
#include <QObject>
#include <QPushButton>
#include <QScrollArea>
#include <QTabWidget>
#include <QTimer>
#include <QUrl>
#include <QVBoxLayout>
#include <QWidget>

namespace
{

constexpr int CARD_COLUMNS = 3;
constexpr int REFRESH_INTERVAL_MS = 30000;

const QString SERVERS_API_PATH =
    QStringLiteral("/api/v1/viewer/servers");

} // namespace

using ViewerFormat::orDash;


ViewerWindow::ViewerWindow(
    const CentralConfig &config,
    const QString &username,
    QWidget *parent)
    : QMainWindow(parent)
    , m_config(config)
    , m_username(username)
    , m_api(new ApiClient(config.apiBaseUrl, config.trusted(), this))
{
    setWindowTitle(QObject::tr("ServerGuard Central - Viewer"));
    resize(980, 680);
    setMinimumSize(640, 480);

    applyStyle();

    setupUi();

    connect(
        m_refreshButton,
        &QPushButton::clicked,
        this,
        &ViewerWindow::refresh);

    loadServers();
    m_refreshTimer->start();
    startNotifications();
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
                count > 0 ? QObject::tr("Messages (%1)").arg(count)
                          : QObject::tr("Messages"));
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
        m_notificationsView->hideConfirmation();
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

    QLabel *title = new QLabel(QObject::tr("Monitoring"), central);
    title->setObjectName(QStringLiteral("pageTitle"));

    m_refreshButton = new QPushButton(QObject::tr("Refresh"), central);
    m_refreshButton->setCursor(Qt::PointingHandCursor);

    m_notificationsButton = new QPushButton(QObject::tr("Messages"), central);
    m_notificationsButton->setCursor(Qt::PointingHandCursor);
    m_notificationsButton->setEnabled(false);

    header->addWidget(title);
    header->addStretch(1);
    auto *sessionsButton = new QPushButton(QObject::tr("Sessions"), central);
    sessionsButton->setCursor(Qt::PointingHandCursor);
    connect(sessionsButton, &QPushButton::clicked, this, [this]()
            {
                SessionsView::open(m_api, QStringLiteral("/api/v1/auth/sessions"),
                                   QObject::tr("My sessions"), this);
            });

    header->addWidget(Language::createButton(central, true));
    header->addWidget(sessionsButton);
    header->addWidget(m_notificationsButton);
    header->addWidget(m_refreshButton);
    root->addLayout(header);

    QLabel *subtitle = new QLabel(
        QObject::tr("Signed in as: %1").arg(m_username),
        central);
    subtitle->setObjectName(QStringLiteral("subtitleLabel"));
    root->addWidget(subtitle);

    m_tabs = new QTabWidget(central);
    m_tabs->addTab(createServersTab(), QObject::tr("Servers"));
    createMapTab();
    m_infrastructure = new InfrastructureView(m_api);
    m_tabs->addTab(m_infrastructure, QObject::tr("Data centers"));
    m_responsible = new ResponsibleView(m_api);
    m_tabs->addTab(m_responsible, QObject::tr("Responsible"));
    root->addWidget(m_tabs, 1);

    m_refreshTimer = new QTimer(this);
    m_refreshTimer->setInterval(REFRESH_INTERVAL_MS);
    connect(m_refreshTimer, &QTimer::timeout, this, &ViewerWindow::loadServers);
}


QWidget *ViewerWindow::createServersTab()
{
    QWidget *page = new QWidget();
    QVBoxLayout *layout = new QVBoxLayout(page);

    m_summaryLabel = new QLabel(page);
    m_summaryLabel->setObjectName(QStringLiteral("summaryLabel"));
    layout->addWidget(m_summaryLabel);

    QScrollArea *scroll = new QScrollArea(page);
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);

    m_cardsContainer = new QWidget(scroll);
    m_cardsContainer->setObjectName(QStringLiteral("cardsContainer"));

    m_cardsLayout = new QGridLayout(m_cardsContainer);
    m_cardsLayout->setContentsMargins(0, 0, 0, 0);
    m_cardsLayout->setSpacing(12);

    scroll->setWidget(m_cardsContainer);
    layout->addWidget(scroll, 1);

    m_statusLabel = new QLabel(page);
    m_statusLabel->setObjectName(QStringLiteral("statusLabel"));
    m_statusLabel->setAlignment(Qt::AlignCenter);
    m_statusLabel->setWordWrap(true);
    layout->addWidget(m_statusLabel);

    return page;
}


// The same map as the administrators have. Central sends "can_manage": false to
// a Viewer, so the map offers no settings.
void ViewerWindow::createMapTab()
{
    m_map = new ConnectionMapView(
        [this](const QString &method, const QString &path, const QJsonObject &payload,
               const ConnectionMapView::Callback &callback)
        {
            m_api->request(method.toUtf8(), path,
                           [callback](const ApiClient::Response &response)
                           {
                               callback({response.ok, response.statusCode, response.object, response.error});
                           },
                           payload);
        },
        QUrl(m_config.apiBaseUrl).host());
    m_map->setEmptyText(QObject::tr("No servers are available for your account."));
    m_tabs->addTab(m_map, QObject::tr("Connection map"));
}


void ViewerWindow::refresh()
{
    // A hidden tab reloads by itself when it is opened.
    loadServers();
    if (m_tabs->currentWidget() == m_map)
        m_map->reload();
    else if (m_tabs->currentWidget() == m_infrastructure)
        m_infrastructure->reload();
    else if (m_tabs->currentWidget() == m_responsible)
        m_responsible->reload();
}


void ViewerWindow::applyStyle()
{
    setStyleSheet(R"(
        QLabel#pageTitle {
            color: #20211E;
            font-size: 24px;
            font-weight: bold;
        }

        QLabel#subtitleLabel {
            color: #69675F;
            font-size: 13px;
        }

        QLabel#summaryLabel {
            color: #292A26;
            font-size: 14px;
            font-weight: bold;
        }

        QLabel#statusLabel {
            font-size: 12px;
        }

        QFrame#serverCard {
            background-color: #FFFFFF;
            border: 1px solid #E2E0D8;
            border-radius: 10px;
        }

        QLabel#cardTitle {
            color: #20211E;
            font-size: 15px;
            font-weight: bold;
        }

        QLabel#cardMuted {
            color: #69675F;
            font-size: 12px;
        }
    )");
}


void ViewerWindow::loadServers()
{
    if (m_requestInProgress)
        return;

    m_requestInProgress = true;
    m_refreshButton->setEnabled(false);
    showStatus(QObject::tr("Loading servers..."), false);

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
        m_summaryLabel->setText(QObject::tr("Server state is unknown (%1)")
                                    .arg(ConnectionStates::code(response.state)));
        showStatus(response.error + QLatin1Char('\n') + ConnectionStates::steps(response.state), true);
        return;
    }

    m_cardsContainer->setEnabled(true);
    showServers(response.object.value(QStringLiteral("servers")).toArray());

    showStatus(
        QObject::tr("%1   Last update: %2")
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
        QObject::tr("Total: %1     Working: %2     Not working: %3")
            .arg(total)
            .arg(working)
            .arg(total - working));

    if (servers.isEmpty())
    {
        QLabel *empty = new QLabel(
            QObject::tr("No servers are available for your account."),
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
        QObject::tr("Type: %1 · Criticality: %2").arg(
            orDash(server.value(QStringLiteral("server_type")).toString()),
            orDash(server.value(QStringLiteral("criticality")).toString())),
        card);

    QLabel *agentLabel = new QLabel(
        QObject::tr("Agent: %1").arg(
            orDash(server.value(QStringLiteral("agent_status")).toString())),
        card);

    QLabel *badge = new QLabel(
        working ? QObject::tr("WORKING") : QObject::tr("NOT WORKING"),
        card);
    badge->setAlignment(Qt::AlignCenter);
    badge->setStyleSheet(
        QStringLiteral(
            "background-color: %1; color: white; font-weight: bold; "
            "border-radius: 6px; padding: 4px 8px;")
            .arg(working ? QStringLiteral("#237A4A") : QStringLiteral("#B64236")));

    QLabel *seenLabel = new QLabel(
        QObject::tr("Last signal: %1").arg(
            ViewerFormat::lastSeen(server.value(QStringLiteral("last_seen_at")))),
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
            ? QStringLiteral("color: #B64236; font-size: 12px;")
            : QStringLiteral("color: #69675F; font-size: 12px;"));
}
