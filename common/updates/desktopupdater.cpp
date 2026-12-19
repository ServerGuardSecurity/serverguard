#include "desktopupdater.h"

#include <QCoreApplication>
#include <QDir>
#include <QEventLoop>
#include <QFile>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QJsonDocument>
#include <QLabel>
#include <QPointer>
#include <QProcess>
#include <QPushButton>
#include <QRegularExpression>
#include <QTemporaryDir>
#include <QTimer>
#include <QVersionNumber>

#include <memory>

namespace
{

constexpr int kFirstLookMs = 15000;
constexpr int kLookAgainMs = 6 * 60 * 60 * 1000;

// <root>/versions/<version>/bin/Server.exe
QString installationRoot()
{
    return QDir::cleanPath(QCoreApplication::applicationDirPath() + QStringLiteral("/../../.."));
}

QStringList policyArguments(const DesktopUpdater::Policy& policy)
{
    QStringList arguments;
    const auto add = [&](const QString& name, const char *key)
    {
        const QString value = policy.value(QLatin1String(key)).toString();
        if (!value.isEmpty())
            arguments << name << value;
    };
    add(QStringLiteral("--channel"), "channel");
    add(QStringLiteral("--pin"), "pinned_version");
    add(QStringLiteral("--central"), "central_version");
    return arguments;
}

} // namespace

QString DesktopUpdater::program()
{
    QFile file(installationRoot() + QStringLiteral("/current.json"));
    if (!file.open(QIODevice::ReadOnly))
        return {};
    const QString version = QJsonDocument::fromJson(file.readAll()).object().value("updater").toString();
    static const QRegularExpression valid(QStringLiteral("^[0-9][0-9a-z.-]{0,40}$"));
    if (!valid.match(version).hasMatch())
        return {};
    const QString path = installationRoot() + QStringLiteral("/updater/") + version + QStringLiteral("/ServerGuardUpdater.exe");
    return QFileInfo(path).isFile() ? path : QString();
}

void DesktopUpdater::check(const Policy& policy, QObject *receiver, const std::function<void(const QJsonObject&)>& callback)
{
    auto *process = new QProcess(receiver);
    QObject::connect(process, &QProcess::finished, receiver, [process, callback]()
                     {
                         callback(QJsonDocument::fromJson(process->readAllStandardOutput()).object());
                         process->deleteLater();
                     });
    QObject::connect(process, &QProcess::errorOccurred, receiver, [process, callback](QProcess::ProcessError error)
                     {
                         if (error != QProcess::FailedToStart)
                             return;  // "finished" follows
                         callback({});
                         process->deleteLater();
                     });
    process->start(program(), QStringList{QStringLiteral("--check"), QStringLiteral("--json")} + policyArguments(policy));
}

bool DesktopUpdater::update(const Policy& policy)
{
    return QProcess::startDetached(program(), QStringList{QStringLiteral("--update")} + policyArguments(policy));
}

bool DesktopUpdater::rollBack()
{
    return QProcess::startDetached(program(), {QStringLiteral("--rollback")});
}

QString DesktopUpdater::serverKit(QString& error)
{
    static std::unique_ptr<QTemporaryDir> directory;
    if (directory)
        return directory->path() + QStringLiteral("/kit");
    if (program().isEmpty())
    {
        error = QStringLiteral("Файлы для установки серверов не найдены. Установите программу с помощью ServerGuardSetup.exe.");
        return {};
    }
    auto fresh = std::make_unique<QTemporaryDir>();
    QProcess process;
    QEventLoop loop;
    QObject::connect(&process, &QProcess::finished, &loop, &QEventLoop::quit);
    QTimer::singleShot(5 * 60 * 1000, &loop, &QEventLoop::quit);
    process.start(program(), {QStringLiteral("--fetch-kit"), QDir::toNativeSeparators(fresh->path() + QStringLiteral("/kit"))});
    if (process.waitForStarted(10000) && process.state() != QProcess::NotRunning)
        loop.exec(QEventLoop::ExcludeUserInputEvents);
    const QJsonObject answer = QJsonDocument::fromJson(process.readAllStandardOutput()).object();
    if (!answer.value("success").toBool())
    {
        error = answer.value("message").toString(QStringLiteral("Программа обновления не ответила."));
        return {};
    }
    directory = std::move(fresh);
    return directory->path() + QStringLiteral("/kit");
}

UpdateBanner::UpdateBanner(ApiClient *api, QWidget *parent)
    : QFrame(parent), api_(api)
{
    setObjectName(QStringLiteral("updateBanner"));
    setStyleSheet(QStringLiteral("#updateBanner { background: #1F3A5F; border-radius: 6px; } #updateBanner QLabel { color: white; }"));
    auto *layout = new QHBoxLayout(this);
    layout->setContentsMargins(14, 8, 10, 8);
    text_ = new QLabel(this);
    text_->setTextFormat(Qt::PlainText);
    text_->setWordWrap(true);
    button_ = new QPushButton(QStringLiteral("Обновить"), this);
    auto *later = new QPushButton(QStringLiteral("Позже"), this);
    layout->addWidget(text_, 1);
    layout->addWidget(later);
    layout->addWidget(button_);
    hide();
    if (DesktopUpdater::program().isEmpty())
        return;

    connect(later, &QPushButton::clicked, this, &QWidget::hide);
    connect(button_, &QPushButton::clicked, this, [this]()
            {
                if (DesktopUpdater::update(policy_))
                    hide();
            });
    auto *timer = new QTimer(this);
    connect(timer, &QTimer::timeout, this, &UpdateBanner::look);
    timer->start(kLookAgainMs);
    QTimer::singleShot(kFirstLookMs, this, &UpdateBanner::look);
}

void UpdateBanner::look()
{
    api_->request("GET", QStringLiteral("/api/v1/updates/desktop-policy"),
                  [self = QPointer<UpdateBanner>(this)](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      self->policy_ = response.ok ? response.object : QJsonObject();  // an older Central has no rules
                      DesktopUpdater::check(self->policy_, self, [self](const QJsonObject& answer) { self->show(answer); });
                  });
}

void UpdateBanner::show(const QJsonObject& answer)
{
    const QString available = answer.value("available").toString(), current = answer.value("current").toString();
    QString text;
    if (answer.value("current_revoked").toBool())
        text = QStringLiteral("Установленная версия %1 отозвана разработчиком. ").arg(current);
    const QString minimum = policy_.value("minimum_version").toString();
    if (!minimum.isEmpty() && QVersionNumber::fromString(current) < QVersionNumber::fromString(minimum))
        text += QStringLiteral("Ваша версия %1 старее разрешённой %2. ").arg(current, minimum);
    if (!available.isEmpty())
        text += answer.value("severity").toString() == QLatin1String("security") || answer.value("mandatory").toBool()
                    ? QStringLiteral("Важное обновление ServerGuard: версия %1.").arg(available)
                    : QStringLiteral("Доступна новая версия ServerGuard: %1.").arg(available);
    text_->setText(text);
    button_->setVisible(!available.isEmpty());
    setVisible(!text.isEmpty());
}
