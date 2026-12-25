#include "updatesdialog.h"

#include "common/apiclient.h"
#include "common/centralbuild.h"
#include "common/installerpath.h"

#include <QCoreApplication>
#include <QFile>
#include <QGridLayout>
#include <QHeaderView>
#include <QJsonObject>
#include <QLabel>
#include <QMessageBox>
#include <QObject>
#include <QPointer>
#include <QProcess>
#include <QPushButton>
#include <QRegularExpression>
#include <QTimer>
#include <QTreeWidget>
#include <QUrl>
#include <QVBoxLayout>
#include <QVersionNumber>

namespace
{

constexpr int kServerRole = Qt::UserRole;

// The version of what this program would bring to a server.
QString bundledVersion(const QString& file, const QString& pattern)
{
    QFile source(findInstallerRoot() + '/' + file);
    if (!source.open(QIODevice::ReadOnly))
        return {};
    return QRegularExpression(pattern).match(QString::fromUtf8(source.readAll())).captured(1);
}

QString bundledCentral()
{
    return bundledVersion(QStringLiteral("fastapi/auth_api.py"), QStringLiteral("\\n    version=\"([0-9.]+)\""));
}

QString bundledAgent()
{
    return bundledVersion(QStringLiteral("sg_agent/__init__.py"), QStringLiteral("VERSION = \"([0-9.]+)\""));
}

// An unknown version is an old one: it could not name itself yet.
bool isOlder(const QString& installed, const QString& offered)
{
    return !offered.isEmpty() && QVersionNumber::fromString(installed) < QVersionNumber::fromString(offered);
}

QLabel *textLabel(QWidget *parent, const QString& text = QString())
{
    auto *label = new QLabel(text, parent);
    label->setTextFormat(Qt::PlainText);
    label->setWordWrap(true);
    return label;
}

} // namespace

UpdatesDialog::UpdatesDialog(ApiClient *api, const ProgramUpdate::Release& release, QWidget *parent)
    : QDialog(parent), api_(api)
{
    setWindowTitle(QObject::tr("Updates"));
    resize(720, 520);

    auto *layout = new QVBoxLayout(this);
    auto *grid = new QGridLayout;
    grid->setColumnStretch(1, 1);
    grid->setVerticalSpacing(14);

    program_ = textLabel(this);
    programButton_ = new QPushButton(QObject::tr("Update the program"), this);
    grid->addWidget(textLabel(this, QObject::tr("1. Program")), 0, 0, Qt::AlignTop);
    grid->addWidget(program_, 0, 1, Qt::AlignTop);
    grid->addWidget(programButton_, 0, 2, Qt::AlignTop);

    central_ = textLabel(this, QObject::tr("Loading…"));
    centralButton_ = new QPushButton(QObject::tr("Update Central"), this);
    grid->addWidget(textLabel(this, QObject::tr("2. Central")), 1, 0, Qt::AlignTop);
    grid->addWidget(central_, 1, 1, Qt::AlignTop);
    grid->addWidget(centralButton_, 1, 2, Qt::AlignTop);

    agentsButton_ = new QPushButton(QObject::tr("Update selected"), this);
    grid->addWidget(textLabel(this, QObject::tr("3. Agents")), 2, 0, Qt::AlignTop);
    grid->addWidget(textLabel(this, QObject::tr("Together with the modules. The agent settings are kept.")), 2, 1, Qt::AlignTop);
    grid->addWidget(agentsButton_, 2, 2, Qt::AlignTop);
    layout->addLayout(grid);

    agents_ = new QTreeWidget(this);
    agents_->setRootIsDecorated(false);
    agents_->setHeaderLabels({QObject::tr("Server"), QObject::tr("Address"), QObject::tr("Installed"), QObject::tr(
                                        "State")});
    agents_->header()->setSectionResizeMode(QHeaderView::ResizeToContents);
    layout->addWidget(agents_, 1);

    status_ = textLabel(this);
    layout->addWidget(status_);

    centralButton_->setEnabled(false);
    agentsButton_->setEnabled(false);
    connect(programButton_, &QPushButton::clicked, this, &UpdatesDialog::updateProgram);
    connect(centralButton_, &QPushButton::clicked, this, [this]()
            {
                if (onUpdateCentral)
                    onUpdateCentral();
                reload();
            });
    connect(agentsButton_, &QPushButton::clicked, this, &UpdatesDialog::updateAgents);

    showProgram(release);
    ProgramUpdate::look(this, [this](const ProgramUpdate::Release& found) { showProgram(found); });
    reload();
}

// Closing the window ends a still running "gh". It reports while the window is
// being destroyed, when its labels are already gone.
UpdatesDialog::~UpdatesDialog()
{
    for (QProcess *process : findChildren<QProcess *>())
        process->disconnect(this);
}

void UpdatesDialog::showProgram(const ProgramUpdate::Release& release)
{
    release_ = release;
    const bool newer = !release.version.isEmpty() && ProgramUpdate::isNewer(release.version);
    QString text = QObject::tr("Installed: %1. ").arg(ProgramUpdate::currentVersion());
    if (newer)
        text += QObject::tr("Available: %1 (%2 MB).\n%3").arg(release.version).arg(release.size / 1024 / 1024).arg(release.notes);
    else if (!release.error.isEmpty())
        text += release.error;
    else
        text += release.version.isEmpty() ? QObject::tr("Looking for a new version…") : QObject::tr(
                                        "This is the latest version.");
    program_->setText(text);
    programButton_->setEnabled(newer);
}

void UpdatesDialog::reload()
{
    api_->request("GET", QStringLiteral("/api/v1/infrastructure/servers"), [self = QPointer<UpdatesDialog>(this)](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (response.ok)
                          self->showServers(response.object);
                      else
                          self->central_->setText(response.error);
                  });
}

void UpdatesDialog::showServers(const QJsonObject& answer)
{
    const QString central = answer.value(QStringLiteral("central_version")).toString(), offered = bundledCentral();
    const bool older = isOlder(central, offered);
    // The same number with other files, for example a feature not yet released.
    // A newer Central is never replaced by an older program.
    const bool changed = !older && !offered.isEmpty() && !isOlder(offered, central)
                         && answer.value(QStringLiteral("central_build")).toString()
                                != centralBuild(findInstallerRoot() + QStringLiteral("/fastapi"));
    central_->setText(QObject::tr("Installed: %1. %2").arg(central.isEmpty() ? QObject::tr("old version") : central,
                          offered.isEmpty() ? QObject::tr(
                                        "There is no installer folder next to the program, nothing to update from.")
                          : older ? QObject::tr("This program contains %1. The database is copied first.").arg(offered)
                          : changed ? QObject::tr("This program contains other files of this version. "
                                                  "The database is copied first.")
                                    : QObject::tr("No update is needed.")));
    centralButton_->setEnabled(older || changed);

    const QString agent = bundledAgent();
    agents_->clear();
    bool any = false;
    for (const QJsonValue& value : answer.value(QStringLiteral("servers")).toArray())
    {
        QJsonObject server = value.toObject();
        const QString installed = server.value(QStringLiteral("agent_version")).toString();
        QString address = server.value(QStringLiteral("management_ip")).toString();
        if (address.isEmpty())  // "ssh://host:port"
            address = QUrl(server.value(QStringLiteral("management_url")).toString()).host();
        server.insert(QStringLiteral("management_ip"), address);
        // A Central that does not tell the versions yet has to be updated first.
        const bool update = !installed.isEmpty() && isOlder(installed, agent);
        auto *item = new QTreeWidgetItem(agents_, {server.value(QStringLiteral("name")).toString(), address,
            installed.isEmpty() ? QStringLiteral("—") : installed,
            update ? QObject::tr("Available: ") + agent
                   : !installed.isEmpty() ? (agent.isEmpty() ? QString() : QObject::tr("Updated"))
                   : answer.contains(QStringLiteral("central_version")) ? QObject::tr("No agent") : QObject::tr(
                                        "Update Central first")});
        item->setData(0, kServerRole, server);
        if (update)
            item->setCheckState(0, Qt::Checked);
        any = any || update;
    }
    agentsButton_->setEnabled(any);
}

void UpdatesDialog::updateProgram()
{
    if (parentWidget() && parentWidget()->window()->property("busy").toBool())
    {
        QMessageBox::information(this, windowTitle(), QObject::tr(
                                        "Wait for the installation on the server to finish first."));
        return;
    }
    programButton_->setEnabled(false);
    status_->setText(QObject::tr("Downloading %1. The program will close and open again by itself.").arg(release_.version));
    ProgramUpdate::install(release_, this, [this](const QString& error)
                           {
                               if (error.isEmpty())
                               {
                                   QTimer::singleShot(0, qApp, &QCoreApplication::quit);
                                   return;
                               }
                               status_->setText(error);
                               programButton_->setEnabled(true);
                           });
}

void UpdatesDialog::updateAgents()
{
    QList<QJsonObject> chosen;
    for (int i = 0; i < agents_->topLevelItemCount(); ++i)
        if (agents_->topLevelItem(i)->checkState(0) == Qt::Checked)
            chosen.append(agents_->topLevelItem(i)->data(0, kServerRole).toJsonObject());
    const QPointer<UpdatesDialog> self(this);
    for (const QJsonObject& server : std::as_const(chosen))
        if (self && onUpdateAgent)
            onUpdateAgent(server);
    // The agents report their new version with their next heartbeat.
    if (self)
        QTimer::singleShot(8000, this, &UpdatesDialog::reload);
}
