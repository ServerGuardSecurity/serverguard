#include "viewerwindow.h"
#include "eventspage.h"
#include "monitoringpage.h"
#include "viewerpages.h"
#include "super_admin/map/connectionmapview.h"
#include "common/notifications/notificationcenter.h"
#include "common/notifications/notificationsview.h"

#include <QHBoxLayout>
#include <QJsonArray>
#include <QJsonValue>
#include <QLabel>
#include <QListWidget>
#include <QListWidgetItem>
#include <QObject>
#include <QPointer>
#include <QPushButton>
#include <QStackedWidget>
#include <QUrl>
#include <QVBoxLayout>
#include <QWidget>

ViewerWindow::ViewerWindow(const CentralConfig &config, const QString &username, QWidget *parent)
    : QMainWindow(parent)
    , m_config(config)
    , m_username(username)
    , m_api(new ApiClient(config.apiBaseUrl, config.trusted(), this))
{
    setWindowTitle(QObject::tr("ServerGuard Central - Viewer"));
    resize(1180, 760);
    setMinimumSize(820, 540);

    applyStyle();
    setupUi();
    loadWorkspace();
    startNotifications();
}

void ViewerWindow::setupUi()
{
    auto *central = new QWidget(this);
    central->setObjectName(QStringLiteral("central"));
    setCentralWidget(central);

    auto *root = new QVBoxLayout(central);
    root->setContentsMargins(20, 16, 20, 12);
    root->setSpacing(10);

    auto *header = new QHBoxLayout();
    auto *title = new QLabel(QObject::tr("Observation"), central);
    title->setObjectName(QStringLiteral("pageTitle"));
    m_subtitle = new QLabel(QObject::tr("Signed in as: %1 · read only").arg(m_username), central);
    m_subtitle->setObjectName(QStringLiteral("subtitleLabel"));
    m_notificationsButton = new QPushButton(QObject::tr("Messages"), central);
    m_notificationsButton->setEnabled(false);
    m_refreshButton = new QPushButton(QObject::tr("Refresh"), central);
    connect(m_refreshButton, &QPushButton::clicked, this, &ViewerWindow::refresh);
    header->addWidget(title);
    header->addSpacing(12);
    header->addWidget(m_subtitle, 1);
    header->addWidget(m_notificationsButton);
    header->addWidget(m_refreshButton);
    root->addLayout(header);

    auto *content = new QHBoxLayout();
    m_menu = new QListWidget(central);
    m_menu->setObjectName(QStringLiteral("sectionMenu"));
    m_menu->setFixedWidth(190);
    m_pages = new QStackedWidget(central);
    content->addWidget(m_menu);
    content->addWidget(m_pages, 1);
    root->addLayout(content, 1);
    connect(m_menu, &QListWidget::currentRowChanged, this, [this](int row)
            {
                if (auto *item = m_menu->item(row))
                    if (QWidget *page = m_byCode.value(item->data(Qt::UserRole).toString()))
                        m_pages->setCurrentWidget(page);
            });

    auto *servers = new ServersPage(m_api);
    m_details = new ServerDetailsPage(m_api);
    m_events = new EventsPage(m_api);
    m_monitoring = new MonitoringPage(m_api);
    auto *security = new SecurityPage(m_api);
    auto *agents = new AgentsPage(m_api);

    // The same map as the administrators have. Central sends "can_manage": false
    // and no addresses to a Viewer, so the map offers no settings.
    m_map = new ConnectionMapView(
        [this](const QString &method, const QString &path, const QJsonObject &payload,
               const ConnectionMapView::Callback &callback)
        {
            if (method != QLatin1String("GET"))
                return;  // nothing but looking from this window
            m_api->request(method.toUtf8(), path,
                           [callback](const ApiClient::Response &response)
                           { callback({response.ok, response.statusCode, response.object, response.error}); },
                           payload);
        },
        QUrl(m_config.apiBaseUrl).host());
    m_map->setEmptyText(QObject::tr("No servers are available for your account."));

    addSection(QStringLiteral("overview"), QObject::tr("Overview"), new OverviewPage(m_api, true));
    addSection(QStringLiteral("servers"), QObject::tr("Servers"), servers);
    addSection(QStringLiteral("details"), QObject::tr("Server Details"), m_details);
    addSection(QStringLiteral("events"), QObject::tr("Events"), m_events);
    addSection(QStringLiteral("monitoring"), QObject::tr("Monitoring"), m_monitoring);
    addSection(QStringLiteral("security"), QObject::tr("Security"), security);
    addSection(QStringLiteral("map"), QObject::tr("Map"), m_map);
    addSection(QStringLiteral("agents"), QObject::tr("Agents"), agents);
    addSection(QStringLiteral("updates"), QObject::tr("Updates"), new UpdatesPage(m_api));
    addSection(QStringLiteral("reports"), QObject::tr("Reports"), new ReportsPage(m_api));
    addSection(QStringLiteral("profile"), QObject::tr("Profile"), new ProfilePage(m_api, m_username));

    for (ViewerPage *page : std::initializer_list<ViewerPage *>{servers, security, agents})
        connect(page, &ViewerPage::serverChosen, this, &ViewerWindow::openServer);
    connect(m_details, &ServerDetailsPage::eventsRequested, this, [this](const QString &id)
            {
                m_events->showServer(id);
                openSection(QStringLiteral("events"));
            });
    connect(m_details, &ServerDetailsPage::monitoringRequested, this, [this](const QString &id)
            {
                m_monitoring->showServer(id);
                openSection(QStringLiteral("monitoring"));
            });
    m_menu->setCurrentRow(0);
}

void ViewerWindow::addSection(const QString &code, const QString &title, QWidget *page)
{
    auto *item = new QListWidgetItem(title, m_menu);
    item->setData(Qt::UserRole, code);
    m_pages->addWidget(page);
    m_byCode.insert(code, page);
}

QStringList ViewerWindow::sections() const
{
    QStringList codes;
    for (int row = 0; row < m_menu->count(); ++row)
        if (!m_menu->item(row)->isHidden())
            codes << m_menu->item(row)->data(Qt::UserRole).toString();
    return codes;
}

void ViewerWindow::applySections(const QStringList &allowed)
{
    // Server Details belongs to Servers; Profile is always there.
    for (int row = 0; row < m_menu->count(); ++row)
    {
        QListWidgetItem *item = m_menu->item(row);
        QString code = item->data(Qt::UserRole).toString();
        if (code == QLatin1String("details"))
            code = QStringLiteral("servers");
        item->setHidden(code != QLatin1String("profile") && !allowed.contains(code));
    }
    if (m_menu->currentItem() == nullptr || m_menu->currentItem()->isHidden())
        for (int row = 0; row < m_menu->count(); ++row)
            if (!m_menu->item(row)->isHidden())
            {
                m_menu->setCurrentRow(row);
                break;
            }
}

void ViewerWindow::openSection(const QString &code)
{
    for (int row = 0; row < m_menu->count(); ++row)
        if (m_menu->item(row)->data(Qt::UserRole).toString() == code && !m_menu->item(row)->isHidden())
        {
            m_menu->setCurrentRow(row);
            return;
        }
}

void ViewerWindow::openServer(const QString &publicId)
{
    if (publicId.isEmpty())
        return;
    m_details->showServer(publicId);
    openSection(QStringLiteral("details"));
}

void ViewerWindow::loadWorkspace()
{
    m_api->request("GET", QStringLiteral("/api/v1/auth/workspace"),
                   [self = QPointer<ViewerWindow>(this)](const ApiClient::Response &response)
                   {
                       if (!self || !response.ok)
                           return;  // every page still asks Central, which decides anyway
                       QStringList allowed;
                       for (const QJsonValue &value : response.object.value(QStringLiteral("viewer_sections")).toArray())
                           allowed << value.toString();
                       if (!allowed.isEmpty())
                           self->applySections(allowed);
                       const QString name = response.object.value(QStringLiteral("user")).toObject()
                                                .value(QStringLiteral("display_name")).toString();
                       if (!name.isEmpty())
                           self->m_subtitle->setText(QObject::tr("Signed in as: %1 · read only").arg(name));
                   });
}

void ViewerWindow::refresh()
{
    QWidget *page = m_pages->currentWidget();
    if (page == m_map)
        m_map->reload();
    else if (auto *viewerPage = qobject_cast<ViewerPage *>(page))
        viewerPage->reload();
}

void ViewerWindow::startNotifications()
{
    m_notificationCenter = new NotificationCenter(m_config.apiBaseUrl, m_config.trusted(), this, this);
    connect(m_notificationCenter, &NotificationCenter::unreadCountChanged, this, [this](int count)
            {
                m_notificationsButton->setText(count > 0 ? QObject::tr("Messages (%1)").arg(count)
                                                         : QObject::tr("Messages"));
            });
    connect(m_notificationCenter, &NotificationCenter::openRequested, this, [this](const QString &id)
            {
                showNormal();
                activateWindow();
                openNotifications(id);
            });
    connect(m_notificationsButton, &QPushButton::clicked, this, [this]() { openNotifications(); });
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
        m_notificationsView = new NotificationsView(m_config.apiBaseUrl, m_config.trusted(), this);
        // Acknowledging an alarm is an action of whoever handles it, not of a Viewer.
        m_notificationsView->hideConfirmation();
        m_notificationsView->setAttribute(Qt::WA_DeleteOnClose);
        connect(m_notificationsView, &NotificationsView::notificationsChanged, m_notificationCenter,
                &NotificationCenter::refreshNow);
        connect(m_notificationsView, &QObject::destroyed, this, [this]() { m_notificationsView = nullptr; });
    }
    m_notificationsView->openNotification(id);
    m_notificationsView->show();
    m_notificationsView->raise();
    m_notificationsView->activateWindow();
}

void ViewerWindow::applyStyle()
{
    setStyleSheet(R"(
        QLabel#pageTitle { color: #20211E; font-size: 24px; font-weight: bold; }
        QLabel#subtitleLabel { color: #69675F; font-size: 13px; }
        QLabel#sectionTitle { color: #20211E; font-size: 18px; font-weight: bold; }
        QLabel#summaryLabel { color: #292A26; font-size: 13px; font-weight: bold; }
        QLabel#hintLabel { color: #69675F; font-size: 12px; }
        QLabel#tile {
            background-color: #FFFFFF; border: 1px solid #E2E0D8; border-radius: 8px;
            padding: 10px; color: #292A26; font-size: 13px;
        }
        QListWidget#sectionMenu { font-size: 14px; border: 1px solid #E2E0D8; border-radius: 8px; padding: 4px; }
        QListWidget#sectionMenu::item { padding: 7px 8px; border-radius: 6px; }
        QListWidget#sectionMenu::item:selected { background-color: #2F6FB3; color: white; }
    )");
}
