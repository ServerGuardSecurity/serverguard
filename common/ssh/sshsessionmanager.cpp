#include "sshsessionmanager.h"

#include "common/ssh/sshptychannel.h"
#include "common/sshaccess.h"
#include "common/sshclient.h"
#include "common/terminal/terminalwidget.h"
#include "common/uistrings.h"
#include "common/workspace.h"

#include <QApplication>
#include <QCloseEvent>
#include <QHBoxLayout>
#include <QInputDialog>
#include <QJsonObject>
#include <QLabel>
#include <QMessageBox>
#include <QPushButton>
#include <QRegularExpression>
#include <QTabWidget>
#include <QTimer>
#include <QVBoxLayout>

#include <memory>

// One open session: the SSH connection, its shell, the screen and the talk with Central.
class SshSessionManager::Tab : public QWidget
{
public:
    Tab(ApiClient* api, const QJsonObject& session, std::unique_ptr<SshClient> client, QWidget* parent)
        : QWidget(parent), api_(api), session_(session), client_(std::move(client))
    {
        auto* layout = new QVBoxLayout(this);
        layout->setContentsMargins(0, 0, 0, 0);
        layout->setSpacing(0);
        status_ = new QLabel(this);
        status_->setContentsMargins(8, 4, 8, 4);
        status_->setStyleSheet("background:#292A26;color:#E8E6DF;"_s);
        terminal_ = new TerminalWidget(this);
        layout->addWidget(status_);
        layout->addWidget(terminal_, 1);
        channel_ = new SshPtyChannel(this);
        validUntil_ = QDateTime::fromString(session.value("valid_until"_s).toString(), Qt::ISODate);

        terminal_->send = [this](const QByteArray& bytes) { channel_->write(bytes); };
        terminal_->resized = [this](int columns, int rows) { channel_->resize(columns, rows); };
        channel_->received = [this](const QByteArray& bytes) { terminal_->feed(bytes); };
        channel_->closed = [this](int, const QString& reason)
        {
            finish(reason.isEmpty() ? "closed"_s : "disconnected"_s, reason);
        };

        heartbeat_ = new QTimer(this);
        heartbeat_->setInterval(1000 * qMax(15, session.value("heartbeat_seconds"_s).toInt(60)));
        connect(heartbeat_, &QTimer::timeout, this, [this]() { beat(); });
        clock_ = new QTimer(this);
        clock_->setInterval(1000);
        connect(clock_, &QTimer::timeout, this, [this]() { tick(); });
        showStatus();
    }

    ~Tab() override
    {
        if (!ended_)
            finish("closed"_s, QString());
    }

    bool start(QString& error)
    {
        if (!channel_->start(client_->get(), terminal_->columns(), terminal_->rows(), error))
            return false;
        heartbeat_->start();
        clock_->start();
        terminal_->setFocus();
        return true;
    }

    QString title() const
    {
        return session_.value("login_user"_s).toString() + u'@' + session_.value("server_name"_s).toString();
    }
    bool ended() const { return ended_; }

    // Ends the session: the shell is closed, Central is told once.
    void finish(const QString& reason, const QString& detail)
    {
        if (ended_)
            return;
        ended_ = true;
        heartbeat_->stop();
        clock_->stop();
        channel_->received = nullptr;
        channel_->closed = nullptr;
        channel_->close();
        terminal_->setReadOnly(true);
        terminal_->feed(("\r\n\x1b[33m[ServerGuard] "_s + SshSessionManager::endText(reason)
                         + (detail.isEmpty() ? QString() : " "_s + detail) + "\x1b[0m\r\n"_s)
                            .toUtf8());
        status_->setText(title() + " — "_s + SshSessionManager::endText(reason));
        api_->request("POST", "/api/v1/ssh/sessions/"_s + session_.value("id"_s).toString() + "/end"_s,
                      [](const ApiClient::Response&) {},
                      QJsonObject{{"reason"_s, reason}, {"bytes_in"_s, channel_->bytesIn()},
                                  {"bytes_out"_s, channel_->bytesOut()}});
    }

private:
    void beat()
    {
        QPointer<Tab> self(this);
        api_->request("POST", "/api/v1/ssh/sessions/"_s + session_.value("id"_s).toString() + "/heartbeat"_s,
                      [self](const ApiClient::Response& response)
                      {
                          if (!self || self->ended_)
                              return;
                          if (!response.ok)
                          {
                              // Central not reachable: the session goes on; the access is checked next time.
                              if (response.statusCode == 401 || response.statusCode == 404)
                                  self->finish("access_ended"_s, QString());
                              return;
                          }
                          if (!response.object.value("continue"_s).toBool())
                          {
                              const QString reason = response.object.value("reason"_s).toString();
                              self->finish(reason == "ended"_s ? "closed"_s : reason, QString());
                              return;
                          }
                          self->validUntil_ = QDateTime::fromString(
                              response.object.value("valid_until"_s).toString(), Qt::ISODate);
                          self->showStatus();
                      });
    }

    void tick()
    {
        if (validUntil_.isValid() && QDateTime::currentDateTimeUtc() >= validUntil_)
        {
            finish("expired"_s, QString());
            return;
        }
        showStatus();
    }

    void showStatus()
    {
        QString text = title() + "  ·  "_s + QObject::tr("direct connection");
        if (validUntil_.isValid())
        {
            const qint64 left = QDateTime::currentDateTimeUtc().secsTo(validUntil_);
            text += "  ·  "_s + QObject::tr("access ends in %1").arg(timeLeftText(validUntil_));
            if (left <= SshSessionManager::WarnBeforeEndSeconds && !warned_)
            {
                warned_ = true;
                terminal_->feed(("\r\n\x1b[33m[ServerGuard] "_s
                                 + QObject::tr("Your access to this server ends in %1. Finish your work.")
                                       .arg(timeLeftText(validUntil_))
                                 + "\x1b[0m\r\n"_s)
                                    .toUtf8());
            }
        }
        status_->setText(text);
    }

    ApiClient* api_;
    QJsonObject session_;
    std::unique_ptr<SshClient> client_;
    QLabel* status_ = nullptr;
    TerminalWidget* terminal_ = nullptr;
    SshPtyChannel* channel_ = nullptr;
    QTimer* heartbeat_ = nullptr;
    QTimer* clock_ = nullptr;
    QDateTime validUntil_;
    bool ended_ = false;
    bool warned_ = false;
};

namespace
{
// The window of the terminals: closing it ends every session in it.
class TerminalWindow : public QWidget
{
public:
    explicit TerminalWindow(QWidget* parent) : QWidget(parent, Qt::Window)
    {
        setWindowTitle(QObject::tr("ServerGuard — SSH terminals"));
        resize(980, 620);
        auto* layout = new QVBoxLayout(this);
        layout->setContentsMargins(0, 0, 0, 0);
        tabs = new QTabWidget(this);
        tabs->setTabsClosable(true);
        tabs->setDocumentMode(true);
        layout->addWidget(tabs);
        connect(tabs, &QTabWidget::tabCloseRequested, this, [this](int index)
                {
                    QWidget* tab = tabs->widget(index);
                    tabs->removeTab(index);
                    delete tab;  // ends the session
                    if (tabs->count() == 0)
                        hide();
                });
    }
    QTabWidget* tabs = nullptr;

protected:
    void closeEvent(QCloseEvent* event) override
    {
        if (tabs->count() > 0
            && QMessageBox::question(this, windowTitle(),
                                     QObject::tr("Close all SSH sessions of this window?")) != QMessageBox::Yes)
        {
            event->ignore();
            return;
        }
        while (tabs->count() > 0)
            delete tabs->widget(0);
        event->accept();
    }
};
}

SshSessionManager::SshSessionManager(ApiClient* api, QWidget* window) : QObject(window), api_(api), parentWindow_(window)
{
}

SshSessionManager::~SshSessionManager()
{
    delete window_;
}

QString SshSessionManager::endText(const QString& reason)
{
    if (reason == "access_ended"_s)
        return QObject::tr("The session was closed: your access to this server ended.");
    if (reason == "terminated"_s)
        return QObject::tr("The session was ended by an administrator.");
    if (reason == "expired"_s)
        return QObject::tr("The session was closed: the time of your access is over.");
    if (reason == "disconnected"_s)
        return QObject::tr("The connection to the server was lost.");
    if (reason == "failed"_s)
        return QObject::tr("The session could not be started.");
    return QObject::tr("The session is closed.");
}

void SshSessionManager::ensureWindow()
{
    if (window_)
        return;
    auto* window = new TerminalWindow(parentWindow_);
    window->setAttribute(Qt::WA_DeleteOnClose, false);
    tabs_ = window->tabs;
    window_ = window;
}

QWidget* SshSessionManager::terminalWindow() const
{
    return window_;
}

int SshSessionManager::openSessions() const
{
    int count = 0;
    if (tabs_)
        for (int index = 0; index < tabs_->count(); ++index)
            if (auto* tab = dynamic_cast<Tab*>(tabs_->widget(index)); tab && !tab->ended())
                ++count;
    return count;
}

void SshSessionManager::open(const Target& target)
{
    bool accepted = false;
    const QString login = QInputDialog::getText(
                              parentWindow_, QObject::tr("SSH terminal"),
                              QObject::tr("Sign in to %1 as:").arg(target.name), QLineEdit::Normal,
                              target.defaultUser.isEmpty() ? "root"_s : target.defaultUser, &accepted)
                              .trimmed();
    if (!accepted || login.isEmpty())
        return;
    static const QRegularExpression valid(QStringLiteral("^[A-Za-z_][A-Za-z0-9._-]{0,127}$"));
    if (!valid.match(login).hasMatch())
    {
        QMessageBox::warning(parentWindow_, QObject::tr("SSH terminal"), QObject::tr("This is not a user name."));
        return;
    }
    QPointer<SshSessionManager> self(this);
    api_->request("POST", "/api/v1/ssh/sessions"_s,
                  [self, target, login](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (!response.ok)
                      {
                          const QString known = refusalText(response.code);
                          QMessageBox::warning(self->parentWindow_, QObject::tr("SSH terminal"),
                                               known.isEmpty() ? response.error : known);
                          return;
                      }
                      self->start(target, login, response.object.value("session"_s).toObject());
                  },
                  QJsonObject{{"server"_s, target.serverId}, {"login_user"_s, login}});
}

void SshSessionManager::start(const Target& target, const QString& login, const QJsonObject& session)
{
    const QString host = session.value("host"_s).toString();
    const auto port = static_cast<unsigned int>(session.value("port"_s).toInt(22));
    const QString sessionId = session.value("id"_s).toString();
    auto failed = [this, sessionId](const QString& message)
    {
        api_->request("POST", "/api/v1/ssh/sessions/"_s + sessionId + "/end"_s, [](const ApiClient::Response&) {},
                      QJsonObject{{"reason"_s, "failed"_s}});
        QMessageBox::warning(parentWindow_, QObject::tr("SSH terminal"), message);
    };

    SshAccess::Choice choice;
    QString error;
    SshAccess::load(host, port, login, choice, error);  // Automatic when nothing was chosen
    auto client = std::make_unique<SshClient>();
    QApplication::setOverrideCursor(Qt::WaitCursor);
    const bool connected = client->open(host, port, login, SshPrompts::dialogs(parentWindow_), error, choice);
    QApplication::restoreOverrideCursor();
    if (!connected)
    {
        failed(QObject::tr("Could not sign in to %1 (%2:%3):\n%4").arg(target.name, host).arg(port).arg(error));
        return;
    }
    ensureWindow();
    auto* tab = new Tab(api_, session, std::move(client), tabs_);
    const int index = tabs_->addTab(tab, tab->title());
    tabs_->setCurrentIndex(index);
    window_->show();
    window_->raise();
    window_->activateWindow();
    if (!tab->start(error))
    {
        tab->finish("failed"_s, error);  // reports the end to Central
        QMessageBox::warning(parentWindow_, QObject::tr("SSH terminal"), error);
    }
}
