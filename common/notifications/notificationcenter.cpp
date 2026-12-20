#include "notificationcenter.h"

#include "common/i18n/centraltexts.h"
#include "common/apiclient.h"
#include "common/authsession.h"
#include "notificationtexts.h"

#include <QApplication>
#include <QDebug>
#include <QIcon>
#include <QJsonObject>
#include <QObject>
#include <QStyle>
#include <QSystemTrayIcon>
#include <QTimer>
#include <QWidget>

#include <utility>

namespace
{

constexpr int kPollIntervalMs = 5000;
constexpr int kShowMs = 10000;

} // namespace

NotificationCenter::NotificationCenter(
    QString apiBaseUrl,
    QString trustedFingerprints,
    QWidget* trayParent,
    QObject* parent)
    : QObject(parent),
    api_(new ApiClient(std::move(apiBaseUrl), std::move(trustedFingerprints), this)),
    timer_(new QTimer(this))
{
    timer_->setInterval(kPollIntervalMs);
    connect(timer_, &QTimer::timeout, this, &NotificationCenter::poll);

    if (!QSystemTrayIcon::isSystemTrayAvailable() || !QSystemTrayIcon::supportsMessages())
    {
        qWarning() << "[NotificationCenter] Tray messages are unavailable.";
        return;
    }

    QIcon icon = trayParent ? trayParent->windowIcon() : QIcon();
    if (icon.isNull())
        icon = QApplication::windowIcon();
    if (icon.isNull())
        icon = QApplication::style()->standardIcon(QStyle::SP_ComputerIcon);

    tray_ = new QSystemTrayIcon(icon, this);
    tray_->setToolTip(QStringLiteral("ServerGuard Central"));
    connect(tray_, &QSystemTrayIcon::messageClicked, this,
            [this]() { emit openRequested(shownId_); });
    tray_->show();
}

void NotificationCenter::start()
{
    stopped_ = false;
    timer_->start();
    poll();
}

void NotificationCenter::stop()
{
    stopped_ = true;
    timer_->stop();
    if (tray_)
        tray_->hide();
}

void NotificationCenter::refreshNow()
{
    poll();
}

void NotificationCenter::poll()
{
    if (stopped_ || requestInProgress_)
        return;
    requestInProgress_ = true;

    // Without a tray nothing can be shown, so do not take messages from the
    // queue: another computer of the same user may show them.
    const bool push = tray_ != nullptr;
    api_->request(
        push ? "POST" : "GET",
        push ? QStringLiteral("/api/v1/notifications/push") : QStringLiteral("/api/v1/notifications?limit=1"),
        [this](const ApiClient::Response& response)
        {
            requestInProgress_ = false;
            if (stopped_)
                return;

            if (!response.ok)
            {
                if (response.error != lastError_)
                    qWarning() << "[NotificationCenter]" << response.statusCode << response.error;
                lastError_ = response.error;

                if (!AuthSession::instance().isActive())
                {
                    // Silence would look as if nothing happened on the servers.
                    timer_->stop();
                    shownId_.clear();
                    if (tray_)
                        tray_->showMessage(QStringLiteral("ServerGuard"),
                                           QObject::tr(
                                        "The session has expired, notifications are not arriving. Sign in again."),
                                           QSystemTrayIcon::Warning, kShowMs);
                }
                return;
            }

            lastError_.clear();
            const int unread = response.object.value("unread").toInt();
            if (unread != unread_)
            {
                unread_ = unread;
                emit unreadCountChanged(unread);
            }
            showMessages(response.object.value("messages").toArray());
        });
}

void NotificationCenter::showMessages(const QJsonArray& messages)
{
    if (messages.isEmpty() || !tray_)
        return;

    // Central sends critical messages first. Windows shows one message at a
    // time, so several are announced together.
    const QJsonObject first = messages.first().toObject();
    const QString level = first.value("level").toString();
    const QString title = NotificationTexts::nameOf(NotificationTexts::levels(), level) + QStringLiteral(" — ")
                          + centralText(first.value("title").toString());
    QString text = centralText(first.value("message").toString());
    if (messages.size() > 1)
        text += QObject::tr("\nMore notifications: %1").arg(messages.size() - 1);
    if (text.trimmed().isEmpty())
        text = NotificationTexts::nameOf(NotificationTexts::categories(), first.value("category").toString());

    shownId_ = messages.size() == 1 ? first.value("id").toString() : QString();
    tray_->showMessage(title, text,
                       level == "critical" ? QSystemTrayIcon::Critical
                       : level == "low"    ? QSystemTrayIcon::Information
                                           : QSystemTrayIcon::Warning,
                       kShowMs);

    QJsonArray ids;
    for (const QJsonValue& message : messages)
        ids.append(message.toObject().value("delivery_id"));
    api_->request("POST", QStringLiteral("/api/v1/notifications/push/confirm"),
                  [](const ApiClient::Response& response)
                  {
                      if (!response.ok)  // Central will offer them again
                          qWarning() << "[NotificationCenter] Not confirmed:" << response.error;
                  },
                  QJsonObject{{"ids", ids}});
}
