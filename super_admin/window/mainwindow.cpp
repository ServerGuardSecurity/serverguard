#include "mainwindow.h"
#include "ui_mainwindow.h"
#include "common/consolewindow.h"
#include "common/i18n/language.h"
#include "super_admin/assets/serverdetaildialog.h"
#include "super_admin/map/connectionmapview.h"
#include "super_admin/overview/dashboardview.h"
#include "super_admin/overview/mainserverdialog.h"
#include "overviewcontroller.h"
#include "common/uistrings.h"
#include "common/apiclient.h"
#include "common/authsession.h"
#include "common/certificatepinning.h"
#include "common/installerpath.h"
#include "common/sessionsview.h"
#include "common/sshclient.h"
#include "common/sshkeyview.h"
#include "super_admin/events/eventsview.h"
#include "common/notifications/notificationsview.h"
#include "common/notifications/notificationcenter.h"
#include "super_admin/assets/InfrastructureManager.h"
#include "super_admin/assets/assetsview.h"
#include "super_admin/assets/installagent.h"
#include "super_admin/access/administratormanager.h"
#include "super_admin/operations/operationsview.h"
#include "super_admin/operations/securitykeysview.h"
#include "super_admin/settings/emailsettingsview.h"
#include "super_admin/updates/centralaccessdialog.h"
#include "super_admin/updates/updatesdialog.h"
#include "super_admin/relay/relayview.h"
#include "super_admin/workspace/auditview.h"
#include "super_admin/workspace/incidentsview.h"
#include "super_admin/workspace/maintenanceview.h"
#include "super_admin/workspace/policiesview.h"
#include "super_admin/workspace/reportsview.h"
#include "super_admin/workspace/rolesview.h"
#include "super_admin/access/administratorwizard.h"
#include "super_admin/window/navigationmanager.h"
#include "super_admin/access/sshsessionsview.h"
#include "super_admin/access/bastionsview.h"
#include "super_admin/access/operationsjournalview.h"
#include "super_admin/access/databasesview.h"
#include "super_admin/access/accessrequestsview.h"
#include "super_admin/assets/serveroperationsdialog.h"
#include "common/ssh/sshsessionmanager.h"
#include "super_admin/access/bindingsview.h"
#include "super_admin/access/customrolesview.h"
#include "super_admin/workspace/workparts.h"


#include <QObject>
#include <QPointer>
#include <QCoreApplication>
#include <QDebug>
#include <QDir>
#include <QEvent>
#include <QFile>
#include <QFileInfo>
#include <QHeaderView>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QJsonDocument>
#include <QEventLoop>
#include <QPushButton>
#include <QScreen>
#include <QTabWidget>
#include <QTimer>
#include <QTreeWidget>
#include <QTreeWidgetItem>
#include <QUrl>
#include <QVariant>

#include <utility>

namespace
{

// The session must not close the window while a server is being changed.
class Busy
{
public:
    explicit Busy(QWidget* window) : window_(window) { window_->setProperty("busy", true); }
    ~Busy() { if (window_) window_->setProperty("busy", false); }
    Busy(const Busy&) = delete;
    Busy& operator=(const Busy&) = delete;

private:
    QPointer<QWidget> window_;
};

}

MainWindow::MainWindow(
    const CentralConfig& config,
    const QString& usernameText,
    const QString& sshHostValue,
    unsigned int sshPortValue,
    const QString& sshUsernameValue,
    QWidget* parent)
    : QMainWindow(parent),
    ui(new Ui::MainWindow),
    username(usernameText),
    apiBaseUrl(config.apiBaseUrl),
    trustedFingerprints(config.trusted()),
    sshHost(sshHostValue),
    sshPort(sshPortValue),
    sshUsername(sshUsernameValue)
{
    setupUi();

    overviewController->start();

    notificationCenter_ = new NotificationCenter(
        apiBaseUrl, trustedFingerprints, this, this);

    connect(notificationCenter_, &NotificationCenter::unreadCountChanged,
            this, &MainWindow::updateNotificationsButton);
    connect(notificationCenter_, &NotificationCenter::openRequested, this, [this](const QString& id)
            {
                showNormal();
                activateWindow();
                openNotifications();
                notificationsDialog_->openNotification(id);
            });

    notificationCenter_->start();
}

MainWindow::~MainWindow()
{
    delete ui;
}

void MainWindow::setupUi()
{
    ui->setupUi(this);
    // Narrower than the design: sections that do not fit go into "More" (NavigationManager).
    setMinimumSize(880, 600);

    infrastructureManager = new InfrastructureManager(this);
    administratorManager = new AdministratorManager(infrastructureManager, this, this);
    notificationsButton_ = ui->notificationsButton;

    auto* assetsView = new AssetsView(infrastructureManager, ui->assetsPage);
    ui->assetsPageLayout->addWidget(assetsView);
    infrastructureTree = assetsView->tree();
    infrastructureTree->viewport()->installEventFilter(this);
    infrastructureManager->onTreeLoaded = [assetsView]() { assetsView->treeChanged(); };
    connect(assetsView, &AssetsView::serverOpenRequested, this, &MainWindow::openServerItem);

    overviewController = new OverviewController(
        apiBaseUrl, trustedFingerprints, username, this);

    dashboard_ = new DashboardView(ui->overviewPage);
    ui->overviewLayout->addWidget(dashboard_, 1);

    connect(overviewController, &OverviewController::mainServerChanged,
            dashboard_, &DashboardView::setMainServer);
    connect(overviewController, &OverviewController::managedServersChanged,
            dashboard_, &DashboardView::setManagedServers);
    connect(overviewController, &OverviewController::connectionChanged,
            dashboard_, &DashboardView::setConnection);
    connect(overviewController, &OverviewController::statusChanged,
            dashboard_, &DashboardView::setStatus);
    connect(overviewController, &OverviewController::errorRaised,
            this, &MainWindow::showError);
    connect(dashboard_, &DashboardView::mainServerRequested,
            this, &MainWindow::openMainServerDetails);
    connect(dashboard_, &DashboardView::managedServerDetailsRequested,
            this, &MainWindow::openManagedServerDetails);
    connect(dashboard_, &DashboardView::refreshRequested,
            overviewController, &OverviewController::refreshNow);

    connect(ui->logoutButton, &QPushButton::clicked, this, &MainWindow::logout);
    connect(ui->updatesButton, &QPushButton::clicked, this, &MainWindow::openUpdates);
    connect(ui->notificationsButton, &QPushButton::clicked, this, &MainWindow::openNotifications);

    ui->accessPageLayout->addWidget(administratorManager->createView(ui->accessPage));

    InfrastructureManager* manager = infrastructureManager;

    eventsView_ = new EventsView(apiBaseUrl, trustedFingerprints, ui->eventsPage);
    ui->eventsPageLayout->addWidget(eventsView_);

    connect(ui->eventsButton, &QPushButton::clicked, eventsView_, &EventsView::reload);

    auto* connectionMap = new ConnectionMapView(
        [manager](const QString& method, const QString& path, const QJsonObject& payload,
                  const ConnectionMapView::Callback& callback)
        {
            manager->apiRequest(method, path,
                                [callback](const InfrastructureManager::ApiResult& result)
                                {
                                    callback({result.ok, result.statusCode, result.object, result.error});
                                },
                                payload);
        },
        QUrl(apiBaseUrl).host(), ui->mapPage);
    ui->mapPageLayout->addWidget(connectionMap, 1);

    auto* operations = new OperationsView(manager->api());
    operations->onExecuted = [this]()
    {
        infrastructureManager->refreshInfrastructureView();
        administratorManager->refreshAdministrators();
    };
    auto* operationTabs = new QTabWidget(ui->operationsPage);
    operationTabs->addTab(operations, QObject::tr("Operations"));
    const int keysTab = operationTabs->addTab(new SecurityKeysView(manager->api()), QObject::tr("Security keys"));
    operationTabs->setTabVisible(keysTab, false);
    // Keys are not required yet. The page appears once Central can register them.
    connect(ui->operationsButton, &QPushButton::clicked, operationTabs, [manager, operationTabs, keysTab]()
            {
                manager->api()->request("GET", "/api/v1/security-keys"_s,
                                        [tabs = QPointer<QTabWidget>(operationTabs), keysTab](const ApiClient::Response& response)
                                        {
                                            if (tabs && response.ok)
                                                tabs->setTabVisible(keysTab, response.object.value("available"_s).toBool());
                                        });
            });
    ui->operationsPageLayout->addWidget(operationTabs);

    setupSettingsPage();

    // The top bar stays readable in every language, if the screen is wide enough.
    for (QWidget *widget : ui->sidebarFrame->findChildren<QWidget*>())
        widget->ensurePolished();
    ui->sidebarLayout->invalidate();
    const QMargins margins = ui->rootLayout->contentsMargins();
    const int needed = ui->sidebarLayout->sizeHint().width() + margins.left() + margins.right();
    setMinimumWidth(qMax(minimumWidth(), qMin(needed, screen()->availableGeometry().width())));

    connectNavigation();
    loadWorkspace();

    QTimer::singleShot(0, this, [manager]() { manager->refreshInfrastructureView(); });

    auto* updates = new QTimer(this);
    connect(updates, &QTimer::timeout, this, &MainWindow::lookForUpdate);
    updates->start(6 * 60 * 60 * 1000);
    QTimer::singleShot(5000, this, &MainWindow::lookForUpdate);
}

void MainWindow::setupSettingsPage()
{
    auto* general = new QWidget;
    auto* generalLayout = new QVBoxLayout(general);
    ui->settingsPageText->setText(
        QObject::tr("Computers that are signed in to your account. If you do not recognize a session, end it and "
                    "change your password."));
    generalLayout->addWidget(ui->settingsPageText);
    generalLayout->addWidget(Language::createButton(general, true), 0, Qt::AlignLeft);
    generalLayout->addWidget(
        new SessionsView(new ApiClient(apiBaseUrl, trustedFingerprints, this),
                         "/api/v1/auth/sessions"_s, general), 1);
    generalLayout->addWidget(new SshKeyView(general));
    delete ui->settingsPageLayout->takeAt(ui->settingsPageLayout->indexOf(ui->settingsPageSpacer));

    // The tab bar appears together with a second tab.
    settingsTabs_ = new QTabWidget(ui->settingsPage);
    settingsTabs_->setObjectName(QStringLiteral("settingsTabs"));
    settingsTabs_->setTabBarAutoHide(true);
    settingsTabs_->addTab(general, QObject::tr("General"));
    ui->settingsPageLayout->addWidget(settingsTabs_, 1);

    mailApi_ = new ApiClient(apiBaseUrl, trustedFingerprints, this);
    // Central waits for the SMTP server before it answers.
    mailApi_->setTransferTimeout(60000);
    connect(ui->settingsButton, &QPushButton::clicked, this, &MainWindow::offerEmailSettings);
}

// The Email tab is for Super Administrators: Central lets nobody else use mail.
// If it cannot serve them, for example before its update, the tab says why.
void MainWindow::offerEmailSettings()
{
    if (askingForEmail_ || (settingsTabs_->count() > 1 && !emailNotice_))
        return;

    askingForEmail_ = true;
    mailApi_->request("GET", "/api/v1/admin/mail/settings"_s, [this](const ApiClient::Response& response)
                      {
                          // No answer or no permission: nothing to say about mail.
                          if (!response.ok && (response.statusCode == 0 || response.statusCode == 401
                                               || response.statusCode == 403))
                          {
                              askingForEmail_ = false;
                              return;
                          }
                          if (!response.ok)
                          {
                              // An unknown address has no message of Central.
                              const bool outdated = response.statusCode == 404
                                                    && !response.object.contains("message"_s);
                              explainMissingEmail(
                                  outdated ? QObject::tr("Central does not support email yet. Update it with the "
                                                         "“Updates” button and open Settings again.")
                                           : response.error);
                              return;
                          }
                          askingForEmail_ = false;
                          delete std::exchange(emailNotice_, nullptr);  // removes its tab
                          auto* email = new EmailSettingsView(mailApi_, response.object);
                          email->onRefused = [this, email]()
                          {
                              settingsTabs_->removeTab(settingsTabs_->indexOf(email));
                              email->deleteLater();
                          };
                          settingsTabs_->addTab(email, QObject::tr("Email"));
                      });
}

void MainWindow::explainMissingEmail(const QString& reason)
{
    // Who may not list the administrators is not a Super Administrator.
    mailApi_->request("GET", "/api/v1/admin/administrators"_s, [this, reason](const ApiClient::Response& response)
                      {
                          askingForEmail_ = false;
                          if (!response.ok)
                              return;
                          if (!emailNotice_)
                          {
                              emailNotice_ = new QLabel;
                              emailNotice_->setWordWrap(true);
                              emailNotice_->setTextFormat(Qt::PlainText);
                              emailNotice_->setAlignment(Qt::AlignTop | Qt::AlignLeft);
                              emailNotice_->setMargin(12);
                              settingsTabs_->addTab(emailNotice_, QObject::tr("Email"));
                          }
                          emailNotice_->setText(reason);
                      });
}

void MainWindow::connectNavigation()
{
    struct Entry { QPushButton* button; QWidget* page; };

    const Entry entries[] = {
                              {ui->dashboardButton, ui->overviewPage},
                              {ui->eventsButton, ui->eventsPage},
                              {ui->assetsButton, ui->assetsPage},
                              {ui->networkButton, ui->networkPage},
                              {ui->mapButton, ui->mapPage},
                              {ui->accessButton, ui->accessPage},
                              {ui->operationsButton, ui->operationsPage},
                              {ui->settingsButton, ui->settingsPage},
                              };

    for (const Entry& entry : entries)
    {
        QWidget* page = entry.page;
        connect(entry.button, &QPushButton::clicked, this,
                [this, page]() { ui->contentStack->setCurrentWidget(page); });
    }
}

void MainWindow::loadWorkspace()
{
    workspaceApi_ = new ApiClient(apiBaseUrl, trustedFingerprints, this);
    accessTime_ = new QLabel(ui->sidebarFrame);
    accessTime_->setObjectName("accessTimeLabel"_s);
    accessTime_->setVisible(false);
    accessTime_->setStyleSheet("color: #7A5418; font-weight: 600;"_s);
    ui->brandLayout->addWidget(accessTime_);
    auto* ticker = new QTimer(this);
    connect(ticker, &QTimer::timeout, this, &MainWindow::showAccessTime);
    ticker->start(60000);

    workspaceApi_->request("GET", "/api/v1/auth/workspace"_s, [this](const ApiClient::Response& response)
                           {
                               // Central before 1.10.0 knows no workspaces: the window stays as it was.
                               if (!response.ok && response.statusCode == 404)
                                   return;
                               if (!response.ok)
                               {
                                   const QString text = refusalText(response.code);
                                   if (response.statusCode == 403 && !text.isEmpty())
                                       showError(text);
                                   return;
                               }
                               applyWorkspace(Workspace::fromJson(response.object));
                           });
}

QPushButton* MainWindow::addSection(const QString& objectName, const QString& text, QWidget* page)
{
    auto* button = new QPushButton(text, ui->sidebarFrame);
    button->setObjectName(objectName);
    button->setMinimumHeight(39);
    button->setCursor(Qt::PointingHandCursor);
    button->setCheckable(true);
    button->setAutoExclusive(true);
    ui->sidebarLayout->insertWidget(ui->sidebarLayout->indexOf(ui->settingsButton), button);
    ui->contentStack->addWidget(page);
    connect(button, &QPushButton::clicked, this, [this, page]() { ui->contentStack->setCurrentWidget(page); });
    return button;
}

void MainWindow::applyWorkspace(const Workspace& workspace)
{
    workspace_ = workspace;
    ApiClient* api = workspaceApi_;

    sectionButtons_ = {{"overview"_s, ui->dashboardButton}, {"events"_s, ui->eventsButton},
                       {"assets"_s, ui->assetsButton},      {"network"_s, ui->networkButton},
                       {"map"_s, ui->mapButton},            {"access"_s, ui->accessButton},
                       {"operations"_s, ui->operationsButton}, {"settings"_s, ui->settingsButton}};

    // Security: incidents and policies of the Security Operations workspace.
    if (workspace.has("incidents"_s) || workspace.has("policies"_s))
    {
        auto* tabs = new QTabWidget;
        IncidentsView* incidents = nullptr;
        PoliciesView* policies = nullptr;
        if (workspace.has("incidents"_s))
            tabs->addTab(incidents = new IncidentsView(api), QObject::tr("Incidents"));
        if (workspace.has("policies"_s))
            tabs->addTab(policies = new PoliciesView(api), QObject::tr("Security policies"));
        QPushButton* button = addSection("securityButton"_s, QObject::tr("Security"), tabs);
        connect(button, &QPushButton::clicked, this, [incidents, policies]()
                {
                    if (incidents)
                        incidents->reload();
                    if (policies)
                        policies->reload();
                });
        sectionButtons_.insert("incidents"_s, button);
        sectionButtons_.insert("policies"_s, button);
    }
    if (workspace.has("maintenance"_s))
    {
        auto* view = new MaintenanceView(api);
        view->setAccessEnd(workspace.accessEndsAt());
        QPushButton* button = addSection("maintenanceButton"_s, QObject::tr("Maintenance"), view);
        connect(button, &QPushButton::clicked, view, &MaintenanceView::reload);
        sectionButtons_.insert("maintenance"_s, button);
    }
    if (workspace.has("reports"_s))
    {
        auto* view = new ReportsView(api, workspace.can("reports.infrastructure.view"_s),
                                     workspace.can("security.reports.view"_s));
        QPushButton* button = addSection("reportsButton"_s, QObject::tr("Reports"), view);
        connect(button, &QPushButton::clicked, view, &ReportsView::reload);
        sectionButtons_.insert("reports"_s, button);
    }
    if (workspace.has("relay"_s))
    {
        RelayView::Rights rights;
        rights.configure = workspace.can("agents.configure"_s);
        rights.enroll = workspace.can("agents.enroll"_s);
        rights.revoke = workspace.can("agents.revoke"_s);
        auto* view = new RelayView(api, rights);
        view->registerOverSsh = [this](const QJsonObject& server, bool newKey) { registerRelayOverSsh(server, newKey); };
        QPushButton* button = addSection("relayButton"_s, QObject::tr("Relay"), view);
        connect(button, &QPushButton::clicked, view, &RelayView::reload);
        sectionButtons_.insert("relay"_s, button);
    }
    if (workspace.has("audit"_s))
    {
        auto* view = new AuditView(api);
        QPushButton* button = addSection("auditButton"_s, QObject::tr("Audit"), view);
        connect(button, &QPushButton::clicked, view, &AuditView::reload);
        sectionButtons_.insert("audit"_s, button);
    }
    // Roles: on the Access page, next to the administrators.
    if (workspace.known && workspace.has("access"_s))
    {
        auto* roles = new RolesView(api, workspace.can("users.roles.manage"_s));
        QWidget* administrators = ui->accessPageLayout->count() > 0
                                      ? ui->accessPageLayout->itemAt(ui->accessPageLayout->count() - 1)->widget()
                                      : nullptr;
        auto* tabs = new QTabWidget(ui->accessPage);
        if (administrators)
        {
            ui->accessPageLayout->removeWidget(administrators);
            tabs->addTab(administrators, QObject::tr("Administrators and access areas"));
        }
        tabs->addTab(roles, QObject::tr("Roles and their history"));
        // Access control of Central 1.13.0: custom roles, access of each role, exceptions.
        auto* customRoles = new CustomRolesView(api, workspace.can("roles.custom.manage"_s));
        tabs->addTab(customRoles, QObject::tr("Roles and permissions"));
        BindingsView* bindings = nullptr;
        if (workspace.can("access.bindings.view"_s))
        {
            BindingsView::Rights rights;
            rights.manage = workspace.can("access.bindings.manage"_s);
            rights.invite = workspace.can("users.invite"_s);
            bindings = new BindingsView(api, rights);
            bindings->openWizard = [this, api, bindings]()
            {
                AdministratorWizard wizard(api, this);
                if (wizard.exec() == QDialog::Accepted && bindings)
                    bindings->reload();
            };
            tabs->addTab(bindings, QObject::tr("Access and exceptions"));
        }
        SshSessionsView* sshJournal = nullptr;
        if (workspace.can("ssh.sessions.view"_s))
        {
            sshJournal = new SshSessionsView(api);
            tabs->addTab(sshJournal, QObject::tr("SSH sessions"));
        }
        OperationsJournalView* operationsJournal = nullptr;
        if (workspace.can("servers.operations.view"_s))
        {
            operationsJournal = new OperationsJournalView(api);
            tabs->addTab(operationsJournal, QObject::tr("Server operations"));
        }
        AccessRequestsView* requests = nullptr;
        if (workspace.can("access.requests.create"_s) || workspace.can("access.requests.approve"_s))
        {
            requests = new AccessRequestsView(api, workspace.can("access.requests.create"_s));
            tabs->addTab(requests, QObject::tr("Temporary access"));
        }
        DatabasesView* databases = nullptr;
        if (workspace.can("databases.view"_s))
        {
            databases = new DatabasesView(api, workspace.can("databases.manage"_s));
            databases->openOperations = [this, api](const QString& serverId, const QString& serverName)
            {
                if (!sshSessions_)
                    sshSessions_ = new SshSessionManager(api, this);
                auto* dialog = new ServerOperationsDialog(api, sshSessions_, serverId, serverName, QString(), this);
                dialog->setAttribute(Qt::WA_DeleteOnClose);
                dialog->show();
            };
            tabs->addTab(databases, QObject::tr("Databases"));
        }
        BastionsView* bastions = nullptr;
        if (workspace.can("ssh.bastions.manage"_s) || workspace.can("ssh.connect"_s))
        {
            bastions = new BastionsView(api, workspace.can("ssh.bastions.manage"_s));
            tabs->addTab(bastions, QObject::tr("Bastions"));
        }
        connect(tabs, &QTabWidget::currentChanged, this,
                [tabs, customRoles, bindings, sshJournal, bastions, operationsJournal, databases, requests](int index)
                {
                    if (requests && tabs->widget(index) == requests)
                        requests->reload();
                    if (databases && tabs->widget(index) == databases)
                        databases->reload();
                    if (operationsJournal && tabs->widget(index) == operationsJournal)
                        operationsJournal->reload();
                    if (bastions && tabs->widget(index) == bastions)
                        bastions->reload();
                    if (tabs->widget(index) == customRoles)
                        customRoles->reload();
                    else if (bindings && tabs->widget(index) == bindings)
                        bindings->reload();
                    else if (sshJournal && tabs->widget(index) == sshJournal)
                        sshJournal->reload();
                });
        ui->accessPageLayout->addWidget(tabs, 1);
        connect(ui->accessButton, &QPushButton::clicked, roles, &RolesView::reload);
        connect(tabs, &QTabWidget::currentChanged, roles, [roles, tabs](int index)
                {
                    if (tabs->widget(index) == roles)
                        roles->reload();
                });
    }

    if (!workspace.known)
    {
        setupNavigation(QString());
        return;
    }

    // Only the sections of the role. Central refuses the rest anyway.
    const QHash<QString, QPushButton*> original = {
        {"overview"_s, ui->dashboardButton}, {"events"_s, ui->eventsButton}, {"assets"_s, ui->assetsButton},
        {"network"_s, ui->networkButton},    {"map"_s, ui->mapButton},       {"access"_s, ui->accessButton},
        {"operations"_s, ui->operationsButton}};
    for (auto it = original.cbegin(); it != original.cend(); ++it)
    {
        it.value()->setVisible(workspace.has(it.key()));
        it.value()->setProperty("sgNavigationOverflow", false);  // the workspace decides, not the width
    }
    ui->updatesButton->setVisible(workspace.superAdmin);
    ui->brandSubLabel->setText(Workspace::workspaceTitle(workspace.code).toUpper());

    QStringList roleNames;
    for (const Workspace::Role& role : workspace.roles)
        roleNames.append(role.name.isEmpty() ? Workspace::roleName(role.code) : role.name);
    ui->brandSubLabel->setToolTip(QObject::tr("Roles: %1").arg(roleNames.join(", "_s)));
    showAccessTime();

    setupNavigation(workspace.home);
}

void MainWindow::setupNavigation(const QString& home)
{
    // At any width: what does not fit goes into "More"; the last section is remembered.
    if (!navigation_)
        navigation_ = new NavigationManager(ui->sidebarFrame, this);
    QHash<QPushButton*, QString> codes;
    for (auto it = sectionButtons_.cbegin(); it != sectionButtons_.cend(); ++it)
        if (!codes.contains(it.value()))
            codes.insert(it.value(), it.key());
    // First the buttons in their order, then add them: adding moves "More" inside this layout.
    QList<QPushButton*> ordered;
    for (int index = 0; index < ui->sidebarLayout->count(); ++index)
        if (auto* button = qobject_cast<QPushButton*>(ui->sidebarLayout->itemAt(index)->widget()))
            if (codes.contains(button))
                ordered.append(button);
    for (QPushButton* button : ordered)
        navigation_->add(codes.value(button), button);
    navigation_->arrange();
    if (!navigation_->openStart(home))
        if (QPushButton* first = sectionButtons_.value("overview"_s); first && !first->isHidden())
            first->click();
}

void MainWindow::showAccessTime()
{
    const QDateTime end = workspace_.accessEndsAt();
    if (!accessTime_ || !end.isValid())
        return;
    accessTime_->setVisible(true);
    accessTime_->setText(end <= QDateTime::currentDateTimeUtc()
                             ? QObject::tr("Access has ended")
                             : QObject::tr("Access: %1 left").arg(timeLeftText(end)));
    accessTime_->setToolTip(QObject::tr("Temporary access until %1. It is not extended automatically.")
                                .arg(end.toLocalTime().toString("dd.MM.yyyy HH:mm"_s)));
}

void MainWindow::showError(const QString& message)
{
    QMessageBox::critical(this, "ServerGuard Dashboard", message);
}

bool MainWindow::eventFilter(QObject* watched, QEvent* event)
{
    if (infrastructureManager && infrastructureManager->handleEventFilter(watched, event))
        return true;
    return QMainWindow::eventFilter(watched, event);
}

void MainWindow::logout()
{
    AuthSession::instance().finish();

    if (notificationCenter_)
        notificationCenter_->stop();

    overviewController->stop();

    if (eventsView_)
        eventsView_->stop();
    if (mainServerDialog_)
        mainServerDialog_->close();
    if (notificationsDialog_)
        notificationsDialog_->close();

    emit logoutRequested();
    close();
}

void MainWindow::updateNotificationsButton(int unreadCount)
{
    if (!notificationsButton_)
        return;

    notificationsButton_->setText(
        unreadCount > 0 ? QObject::tr("🔔 Messages (%1)").arg(unreadCount) : QObject::tr("🔔 Messages"));
}

void MainWindow::openNotifications()
{
    if (notificationsDialog_)
    {
        notificationsDialog_->raise();
        notificationsDialog_->activateWindow();
        notificationsDialog_->reload();
        return;
    }

    auto* dialog = new NotificationsView(apiBaseUrl, trustedFingerprints, this);
    notificationsDialog_ = dialog;
    dialog->setAttribute(Qt::WA_DeleteOnClose);

    connect(dialog, &NotificationsView::notificationsChanged, this, [this]()
            {
                if (notificationCenter_)
                    notificationCenter_->refreshNow();
            });

    connect(dialog, &QObject::destroyed, this, [this]() { notificationsDialog_ = nullptr; });

    dialog->show();
    dialog->raise();
    dialog->activateWindow();
}

void MainWindow::openMainServerDetails()
{
    if (mainServerDialog_)
    {
        mainServerDialog_->raise();
        mainServerDialog_->activateWindow();
        return;
    }

    auto* dialog = new MainServerDialog(overviewController->mainServer(), this);
    mainServerDialog_ = dialog;

    connect(overviewController, &OverviewController::mainServerChanged,
            dialog, &MainServerDialog::setSnapshot);
    connect(overviewController, &OverviewController::networkSampled,
            dialog, &MainServerDialog::addNetworkSample);
    connect(dialog, &QObject::destroyed, this, [this]() { mainServerDialog_ = nullptr; });

    dialog->show();
}

void MainWindow::openManagedServerDetails(const ManagedServer& server)
{
    if (server.publicId.isEmpty())
        return;

    auto* dialog = new ServerDetailDialog(
        server.name, server.hostname, server.publicId, server.managementIp,
        server.publicIp, server.managementUsername, server.managementPort,
        apiBaseUrl, trustedFingerprints, this);

    connect(dialog, &ServerDetailDialog::logMessage, this,
            [](const QString& message) { qDebug() << "ServerDetailDialog:" << message; });

    connect(dialog, &ServerDetailDialog::installAgentRequested,
            this, &MainWindow::onInstallAgentRequested);

    // Operations on the server (stage 9) and its databases (stage 10): Central lists what is allowed there.
    const bool operations = workspace_.known
                            && (workspace_.can("servers.diagnostics.run"_s) || workspace_.can("servers.services.manage"_s)
                                || workspace_.can("servers.reboot"_s) || workspace_.can("servers.packages.update"_s)
                                || workspace_.can("databases.view"_s));
    if (workspaceApi_ && operations)
    {
        if (!sshSessions_)
            sshSessions_ = new SshSessionManager(workspaceApi_, this);
        dialog->setOperationsAction([this, server]()
                                    {
                                        auto* operationsDialog = new ServerOperationsDialog(
                                            workspaceApi_, sshSessions_, server.publicId, server.name,
                                            server.managementUsername, this);
                                        operationsDialog->setAttribute(Qt::WA_DeleteOnClose);
                                        operationsDialog->show();
                                    });
    }

    // SSH terminal (stage 6): shown if a role may connect anywhere; Central decides for this server.
    if (workspaceApi_ && workspace_.can("ssh.connect"_s) && workspace_.known)
    {
        if (!sshSessions_)
            sshSessions_ = new SshSessionManager(workspaceApi_, this);
        const SshSessionManager::Target target{server.publicId, server.name, server.managementUsername};
        dialog->setTerminalAction([this, target]() { sshSessions_->open(target); });
        if (workspace_.can("ssh.connect.privileged"_s))
            dialog->setCertificatesAction([this, target]() { sshSessions_->prepareServer(target); });
    }

    dialog->setAttribute(Qt::WA_DeleteOnClose);
    dialog->show();
    dialog->raise();
    dialog->activateWindow();
}

void MainWindow::openServerItem(QTreeWidgetItem* item)
{
    using Manager = InfrastructureManager;

    if (!item || item->data(0, Manager::KindRole).toInt() != static_cast<int>(Manager::Kind::Server))
        return;

    ManagedServer server;
    server.publicId = item->data(0, Manager::PublicIdRole).toString();
    server.name = item->text(0);
    server.hostname = item->data(0, Manager::HostnameRole).toString();
    server.managementIp = item->data(0, Manager::ManagementIpRole).toString();
    server.managementUsername = item->data(0, Manager::UserNameRole).toString();
    server.managementPort = static_cast<unsigned int>(qMax(1, item->data(0, Manager::PortRole).toInt()));
    server.publicIp = item->data(0, Manager::PublicIpRole).toString();

    openManagedServerDetails(server);
}

void MainWindow::onInstallAgentRequested(
    const QString& publicId,
    const QString& managementIp,
    const QString& publicIp,
    const QString& managementUsername,
    unsigned int managementPort,
    const QString& enrollmentToken)
{
    Q_UNUSED(publicId);

    QString host = managementIp.trimmed();
    if (host.isEmpty())
        host = publicIp.trimmed();

    if (host.isEmpty())
    {
        QMessageBox::warning(this, QObject::tr("Agent installation"),
                             QObject::tr("The selected server has no management address."));
        return;
    }

    QString user = managementUsername.trimmed();
    if (user.isEmpty())
        user = "root";

    // How this server was added: with a key file or with a password.
    SshAccess::Choice access;
    QString accessError;
    if (!SshAccess::load(host, managementPort, user, access, accessError))
    {
        QMessageBox::warning(this, QObject::tr("Agent installation"), accessError);
        return;
    }

    SshPrompts prompts = SshPrompts::dialogs(this);
    prompts.otherKeyFile = otherKeyFile(host, managementPort, user);

    prompts.sudoWithoutPassword = [this](const QString& sudoUser, const QString& target)
    {
        return QMessageBox::question(
                   this, QObject::tr("sudo without a password"),
                   QObject::tr("Use only the SSH key on %1 from now on?\n\nThe server will let %2 run sudo without a "
                               "password, so the agent is installed and updated with the key alone.\n\nThen everyone who "
                               "can sign in as %2 has full rights on this server, so keep the key safe. To take it back, "
                               "delete on the server:\n/etc/sudoers.d/serverguard-%2")
                       .arg(target, sudoUser),
                   QMessageBox::Yes | QMessageBox::No, QMessageBox::No)
               == QMessageBox::Yes;
    };

    const Busy busy(this);
    QPointer<ConsoleWindow> console = new ConsoleWindow(this);
    console->setAttribute(Qt::WA_DeleteOnClose);
    console->setConsoleTitle(QObject::tr("ServerGuard Agent Installation"));
    console->show();
    console->raise();
    console->activateWindow();

    console->appendOutput(QObject::tr("=== ServerGuard Agent Installation ===\n\n"));
    console->appendOutput(QObject::tr("Target: %1@%2:%3\n\n").arg(user, host).arg(managementPort));
    console->appendOutput("[1/5] Connecting via SSH...\n");
    QCoreApplication::processEvents();

    QString output;
    QString error;

    const bool installed = InstallAgent::install(
        host, managementPort, user, prompts, enrollmentToken, apiBaseUrl,
        ServerGuardNet::trustedFingerprints(trustedFingerprints), output, error,
        [console](const QString& message)
        {
            if (console)
                console->appendOutput(message + "\n");
            QCoreApplication::processEvents();
        },
        access);

    if (!console)
        return;

    if (!installed)
    {
        console->appendError(QObject::tr("INSTALLATION FAILED:\n") + error + "\n");
        console->finish(-1);
        return;
    }

    console->appendOutput(output + "\n");
    console->appendOutput(QObject::tr("\nAgent uploaded, configured and started successfully.\n"));
    console->finish(0);
}

void MainWindow::registerRelayOverSsh(const QJsonObject& server, bool newKey)
{
    const QString host = server.value("management_ip"_s).toString();
    const unsigned int port = static_cast<unsigned int>(qMax(1, server.value("management_port"_s).toInt(22)));
    QString user = server.value("management_username"_s).toString().trimmed();
    if (user.isEmpty())
        user = "root"_s;
    const QString title = QObject::tr("Agent Relay registration");

    SshAccess::Choice access;
    QString accessError;
    if (!SshAccess::load(host, port, user, access, accessError))
    {
        QMessageBox::warning(this, title, accessError);
        return;
    }
    SshPrompts prompts = SshPrompts::dialogs(this);
    prompts.otherKeyFile = otherKeyFile(host, port, user);

    // One request to Central, waited for here: the SSH steps around it run in this thread.
    ApiClient* api = workspaceApi_;
    auto call = [api](const QByteArray& method, const QString& path, const QJsonObject& body, ApiClient::Auth auth,
                      ApiClient::Response& answer)
    {
        QEventLoop loop;
        api->request(method, path, [&](const ApiClient::Response& response)
                     {
                         answer = response;
                         loop.quit();
                     },
                     body, auth);
        loop.exec();
        return answer.ok;
    };
    const QString serverId = server.value("public_id"_s).toString();
    auto exchange = [&](const QString& csr, QByteArray& result, QString& error)
    {
        ApiClient::Response answer;
        if (!call("POST", "/api/v1/admin/relay/registrations"_s, {{"server"_s, serverId}}, ApiClient::Auth::Session,
                  answer))
        {
            error = QObject::tr("Central gave no registration token: ") + WorkParts::refusal(answer);
            return false;
        }
        const QString token = answer.object.value("token"_s).toString();
        if (!call("POST", "/api/v1/agents/relay/register"_s, {{"token"_s, token}, {"csr"_s, csr}}, ApiClient::Auth::None,
                  answer))
        {
            error = QObject::tr("Central did not issue the certificate: ") + WorkParts::refusal(answer);
            return false;
        }
        result = QJsonDocument(answer.object).toJson(QJsonDocument::Compact);
        return true;
    };

    const Busy busy(this);
    QPointer<ConsoleWindow> console = new ConsoleWindow(this);
    console->setAttribute(Qt::WA_DeleteOnClose);
    console->setConsoleTitle(title);
    console->show();
    console->raise();
    console->activateWindow();
    console->appendOutput(QObject::tr("=== %1: %2 ===\n\n").arg(title, server.value("name"_s).toString()));
    console->appendOutput(QObject::tr("Target: %1@%2:%3\n\n").arg(user, host).arg(port));
    QCoreApplication::processEvents();

    QString output;
    QString error;
    const bool registered = InstallAgent::registerRelay(
        host, port, user, prompts, exchange, newKey, output, error,
        [console](const QString& message)
        {
            if (console)
                console->appendOutput(message + "\n");
            QCoreApplication::processEvents();
        },
        access);

    if (!console)
        return;
    if (!registered)
    {
        console->appendError(QObject::tr("REGISTRATION FAILED:\n") + error + "\n");
        console->finish(-1);
        return;
    }
    console->appendOutput(output + "\n");
    console->appendOutput(QObject::tr("\nRegistered. Switch the relay of the server on in the Relay section and give "
                                      "it its neighbours.\n"));
    console->finish(0);
}

bool MainWindow::testSshConnection(const QString& host, unsigned int port, const QString& user,
                                   const SshAccess::Choice& access, QString& errorMessage)
{
    SshClient ssh;
    if (!ssh.open(host, port, user, SshPrompts::dialogs(this), errorMessage, access))
        return false;

    QString output;
    int exitCode = 0;
    if (!ssh.exec("echo SSH_OK", output, 15000, &exitCode, errorMessage))
        return false;

    if (exitCode != 0 || !output.contains("SSH_OK"))
    {
        errorMessage = QObject::tr("SSH command test failed (exit code %1). Output: %2")
                           .arg(exitCode).arg(output.trimmed());
        return false;
    }
    return true;
}

void MainWindow::lookForUpdate()
{
    ProgramUpdate::look(this, [this](const ProgramUpdate::Release& release)
                        {
                            release_ = release;
                            const bool newer = !release.version.isEmpty() && ProgramUpdate::isNewer(release.version);
                            ui->updatesButton->setText(newer ? QObject::tr("Updates ●") : QObject::tr("Updates"));
                            ui->updatesButton->setToolTip(newer ? QObject::tr("Version available: ") + release.version
                                                                : QObject::tr("Update the program, Central and agents"));
                        });
}

void MainWindow::openUpdates()
{
    auto* dialog = new UpdatesDialog(infrastructureManager->api(), release_, this);
    dialog->setAttribute(Qt::WA_DeleteOnClose);
    dialog->onUpdateCentral = [this]() { updateCentral(); };
    dialog->onUpdateAgent = [this](const QJsonObject& server)
    {
        // No enrollment token: the agent keeps its configuration and its token.
        onInstallAgentRequested(server.value("public_id"_s).toString(), server.value("management_ip"_s).toString(),
                                server.value("public_ip"_s).toString(), server.value("management_username"_s).toString(),
                                static_cast<unsigned int>(qMax(1, server.value("management_port"_s).toInt(22))), QString());
    };
    dialog->show();
}

// A key file that did not work: another one is chosen and remembered.
std::function<bool(const QString&, QString&)> MainWindow::otherKeyFile(const QString& host, unsigned int port, const QString& user)
{
    return [this, host, port, user](const QString& problem, QString& keyFile)
    {
        if (QMessageBox::question(this, QObject::tr("SSH key"),
                                  problem + QObject::tr("\n\nChoose another key file for this server?"),
                                  QMessageBox::Yes | QMessageBox::No, QMessageBox::Yes)
            != QMessageBox::Yes)
            return false;
        const QString chosen = SshPrompts::chooseKeyFile(this, keyFile);
        if (chosen.isEmpty())
            return false;
        keyFile = chosen;
        QString error;
        if (!SshAccess::save(host, port, user, {SshAccess::Method::KeyFile, chosen}, error))
            QMessageBox::warning(this, QObject::tr("SSH key"), error);
        return true;
    };
}

void MainWindow::updateCentral()
{
    const QString host = sshHost.isEmpty() ? QUrl(apiBaseUrl).host() : sshHost;

    CentralAccessDialog dialog(host, sshPort, sshUsername.trimmed().isEmpty() ? "root"_s : sshUsername.trimmed(), this);
    if (dialog.exec() != QDialog::Accepted)
        return;
    const QString user = dialog.user();
    SshPrompts prompts = SshPrompts::dialogs(this);
    prompts.otherKeyFile = otherKeyFile(host, dialog.port(), user);

    const Busy busy(this);
    QPointer<ConsoleWindow> console = new ConsoleWindow(this);
    console->setAttribute(Qt::WA_DeleteOnClose);
    console->setConsoleTitle("ServerGuard Central");
    console->show();
    console->raise();
    console->activateWindow();
    console->appendOutput(QObject::tr("Connecting and uploading files to %1...\n\n").arg(host));
    QCoreApplication::processEvents();

    QString error;
    const bool updated = InstallAgent::updateCentral(host, dialog.port(), user, prompts, error,
                                                     [console](const QString& text)
                                                     {
                                                         if (console)
                                                             console->appendOutput(text);
                                                     },
                                                     dialog.access());

    if (!console)
        return;
    if (!updated)
        console->appendError("\n" + error + "\n");
    console->finish(updated ? 0 : -1);
}
