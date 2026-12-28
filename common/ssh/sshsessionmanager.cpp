#include "sshsessionmanager.h"

#include "common/ssh/rootshell.h"
#include "common/ssh/sshjump.h"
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
#include <QUrl>
#include <QVBoxLayout>

#include <memory>

struct SshSessionManager::SessionKeys
{
    SshCertificate::Key server, bastion;
    QByteArray serverPublic, bastionPublic;
};

struct SshSessionManager::Connection
{
    std::unique_ptr<SshJump> jump;      // through a bastion; destroyed after the client
    std::unique_ptr<SshClient> client;  // signed in on the server
    bool viaBastion = false;
    bool certificate = false;
};

// One open session: the SSH connection, its shell, the screen and the talk with Central.
class SshSessionManager::Tab : public QWidget
{
public:
    Tab(ApiClient* api, const QJsonObject& session, Connection connection, QWidget* parent)
        : QWidget(parent), api_(api), session_(session), jump_(std::move(connection.jump)),
          client_(std::move(connection.client)), certificate_(connection.certificate)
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
        QString text = title() + "  ·  "_s
                       + (jump_ ? QObject::tr("through bastion %1")
                                      .arg(session_.value("bastion"_s).toObject().value("name"_s).toString())
                                : QObject::tr("direct connection"));
        if (certificate_)
            text += "  ·  "_s + QObject::tr("certificate of ServerGuard");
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
    std::unique_ptr<SshJump> jump_;  // declared first: destroyed after the client that uses its socket
    std::unique_ptr<SshClient> client_;
    bool certificate_ = false;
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

QString SshSessionManager::fingerprintOf(ssh_session session)
{
    ssh_key key = nullptr;
    if (ssh_get_server_publickey(session, &key) != SSH_OK)
        return QString();
    unsigned char* hash = nullptr;
    size_t length = 0;
    QString result;
    if (ssh_get_publickey_hash(key, SSH_PUBLICKEY_HASH_SHA256, &hash, &length) == SSH_OK)
    {
        result = "SHA256:"_s + QString::fromLatin1(QByteArray(reinterpret_cast<const char*>(hash),
                                                              static_cast<qsizetype>(length))
                                                       .toBase64(QByteArray::OmitTrailingEquals));
        ssh_clean_pubkey_hash(&hash);
    }
    ssh_key_free(key);
    return result;
}

void SshSessionManager::requestSession(const Target& target, const QString& login, const Ready& ready)
{
    QPointer<SshSessionManager> self(this);
    api_->request("POST", "/api/v1/ssh/sessions"_s,
                  [self, ready](const ApiClient::Response& response)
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
                      const QJsonObject session = response.object.value("session"_s).toObject();
                      if (!session.value("certificates"_s).toBool())
                      {
                          ready(session, QJsonObject(), nullptr);  // Central has no certificate authority: keys as before
                          return;
                      }
                      // A key per hop, made now and only in memory: Central signs the public parts.
                      auto keys = std::make_shared<SessionKeys>();
                      const bool bastion = !session.value("bastion"_s).toObject().isEmpty();
                      if (!SshCertificate::generate(keys->server, keys->serverPublic)
                          || (bastion && !SshCertificate::generate(keys->bastion, keys->bastionPublic)))
                      {
                          ready(session, QJsonObject(), nullptr);
                          return;
                      }
                      QJsonObject body{{"session"_s, session.value("id"_s).toString()},
                                       {"public_key"_s, QString::fromLatin1(keys->serverPublic)}};
                      if (bastion)
                          body.insert("bastion_public_key"_s, QString::fromLatin1(keys->bastionPublic));
                      self->api_->request(
                          "POST", "/api/v1/ssh/certificates"_s,
                          [self, ready, session, keys](const ApiClient::Response& answer)
                          {
                              if (!self)
                                  return;
                              if (!answer.ok && answer.code != "ca_not_configured"_s)
                              {
                                  const QString known = refusalText(answer.code);
                                  QMessageBox::warning(self->parentWindow_, QObject::tr("SSH terminal"),
                                                       known.isEmpty() ? answer.error : known);
                                  return;
                              }
                              ready(session, answer.object.value("certificates"_s).toObject(), keys);
                          },
                          body);
                  },
                  QJsonObject{{"server"_s, target.serverId}, {"login_user"_s, login}});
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
    requestSession(target, login,
                   [self](const QJsonObject& session, const QJsonObject& certificates,
                          const std::shared_ptr<SessionKeys>& keys)
                   {
                       if (self)
                           self->start(session, certificates, keys);
                   });
}

bool SshSessionManager::connect(const QJsonObject& session, const QJsonObject& certificates, SessionKeys* keys,
                                Connection& connection, QString& error)
{
    const QString host = session.value("host"_s).toString();
    const auto port = static_cast<unsigned int>(session.value("port"_s).toInt(22));
    const QString login = session.value("login_user"_s).toString();
    const QJsonObject bastion = session.value("bastion"_s).toObject();
    QApplication::setOverrideCursor(Qt::WaitCursor);
    struct Restore
    {
        ~Restore() { QApplication::restoreOverrideCursor(); }
    } restore;

    auto client = std::make_unique<SshClient>();
    if (keys)
        client->setCertificate(certificates.value("server"_s).toObject().value("certificate"_s).toString().toLatin1(),
                               std::move(keys->server));
    if (!bastion.isEmpty())
    {
        // 1. The bastion: its key (SshHostKey, and the fingerprint Central knows), then sign in.
        const QString bastionHost = bastion.value("host"_s).toString();
        const auto bastionPort = static_cast<unsigned int>(bastion.value("port"_s).toInt(22));
        const QString bastionUser = bastion.value("username"_s).toString();
        auto jumpClient = std::make_shared<SshClient>();
        if (keys)
            jumpClient->setCertificate(
                certificates.value("bastion"_s).toObject().value("certificate"_s).toString().toLatin1(),
                std::move(keys->bastion));
        SshAccess::Choice choice;
        SshAccess::load(bastionHost, bastionPort, bastionUser, choice, error);
        if (!jumpClient->open(bastionHost, bastionPort, bastionUser, SshPrompts::dialogs(parentWindow_), error, choice))
        {
            error = QObject::tr("Could not sign in to the bastion %1:\n%2").arg(bastion.value("name"_s).toString(), error);
            return false;
        }
        const QString expected = bastion.value("host_key_fingerprint"_s).toString();
        if (!expected.isEmpty() && fingerprintOf(jumpClient->get()) != expected)
        {
            error = QObject::tr("The key of the bastion %1 is not the one Central knows (%2). Nothing was sent "
                                "through it.")
                        .arg(bastion.value("name"_s).toString(), expected);
            return false;
        }
        // 2. A channel from the bastion to the server, 3. the server through it.
        connection.jump = std::make_unique<SshJump>();
        connection.jump->keep(jumpClient);
        if (!connection.jump->open(jumpClient->get(), host, port, error))
            return false;
        client->setSocket(connection.jump->targetSocket());
        connection.viaBastion = true;
    }
    SshAccess::Choice choice;
    QString ignored;
    SshAccess::load(host, port, login, choice, ignored);  // Automatic when nothing was chosen
    if (!client->open(host, port, login, SshPrompts::dialogs(parentWindow_), error, choice))
    {
        error = QObject::tr("Could not sign in to %1 (%2:%3):\n%4")
                    .arg(session.value("server_name"_s).toString(), host)
                    .arg(port)
                    .arg(error);
        return false;
    }
    connection.certificate = client->signedInWithCertificate();
    connection.client = std::move(client);
    return true;
}

void SshSessionManager::start(const QJsonObject& session, const QJsonObject& certificates,
                              const std::shared_ptr<SessionKeys>& keys)
{
    const QString sessionId = session.value("id"_s).toString();
    Connection connection;
    QString error;
    if (!connect(session, certificates, keys.get(), connection, error))
    {
        api_->request("POST", "/api/v1/ssh/sessions/"_s + sessionId + "/end"_s, [](const ApiClient::Response&) {},
                      QJsonObject{{"reason"_s, "failed"_s}});
        QMessageBox::warning(parentWindow_, QObject::tr("SSH terminal"), error);
        return;
    }
    ensureWindow();
    auto* tab = new Tab(api_, session, std::move(connection), tabs_);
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

void SshSessionManager::prepareServer(const Target& target)
{
    bool accepted = false;
    const QString users = QInputDialog::getText(
                              parentWindow_, QObject::tr("SSH certificates"),
                              QObject::tr("The server %1 will accept certificates of ServerGuard for these login users "
                                          "(comma-separated). sshd is checked (sshd -t) before it is reloaded.")
                                  .arg(target.name),
                              QLineEdit::Normal, target.defaultUser.isEmpty() ? "root"_s : target.defaultUser, &accepted)
                              .trimmed();
    if (!accepted || users.isEmpty())
        return;
    QPointer<SshSessionManager> self(this);
    const QString login = target.defaultUser.isEmpty() ? "root"_s : target.defaultUser;
    api_->request(
        "GET", "/api/v1/ssh/ca/setup?server="_s + target.serverId + "&users="_s + QString::fromLatin1(QUrl::toPercentEncoding(users)),
        [self, target, login](const ApiClient::Response& setup)
        {
            if (!self)
                return;
            if (!setup.ok)
            {
                const QString known = refusalText(setup.code);
                QMessageBox::warning(self->parentWindow_, QObject::tr("SSH certificates"),
                                     known.isEmpty() ? setup.error : known);
                return;
            }
            const QByteArray script = setup.object.value("script"_s).toString().toUtf8();
            self->requestSession(
                target, login,
                [self, script](const QJsonObject& session, const QJsonObject& certificates,
                               const std::shared_ptr<SessionKeys>& keys)
                {
                    if (!self)
                        return;
                    Connection connection;
                    QString error, output;
                    int exitCode = -1;
                    bool done = self->connect(session, certificates, keys.get(), connection, error);
                    if (done)
                    {
                        RootShell root(*connection.client);
                        // No single quotes may reach "sh -c '...'": the script travels as base64.
                        done = root.init(error)
                               && root.exec("echo " + script.toBase64() + " | base64 -d | sh", output, 120000,
                                            &exitCode, error)
                               && exitCode == 0 && output.contains(QLatin1String("SERVERGUARD_CA_INSTALLED"));
                        if (!done && error.isEmpty())
                            error = output.trimmed().right(2000);
                    }
                    self->api_->request("POST", "/api/v1/ssh/sessions/"_s + session.value("id"_s).toString() + "/end"_s,
                                        [](const ApiClient::Response&) {},
                                        QJsonObject{{"reason"_s, done ? "closed"_s : "failed"_s}});
                    if (done)
                        QMessageBox::information(self->parentWindow_, QObject::tr("SSH certificates"),
                                                 QObject::tr("The server now accepts certificates of ServerGuard. "
                                                             "Keys in authorized_keys still work until you remove "
                                                             "them."));
                    else
                        QMessageBox::warning(self->parentWindow_, QObject::tr("SSH certificates"), error);
                });
        });
}

void SshSessionManager::runOperation(const QJsonObject& run,
                                     const std::function<void(int exitCode, const QString& output)>& done)
{
    const QString runId = run.value("id"_s).toString();
    auto report = [this, runId, done](int exitCode, const QString& output)
    {
        api_->request("POST", "/api/v1/operation-runs/"_s + runId + "/result"_s, [](const ApiClient::Response&) {},
                      QJsonObject{{"exit_code"_s, exitCode}, {"output"_s, output.right(16000)}});
        done(exitCode, output);
    };
    auto execute = [this, run, report](const QJsonObject& certificates, const std::shared_ptr<SessionKeys>& keys)
    {
        // The run looks like a session to connect(): the same route, the same checks of the host keys.
        Connection connection;
        QString error, output;
        if (!connect(run, certificates, keys.get(), connection, error))
        {
            report(-1, error);
            return;
        }
        int exitCode = -1;
        const QByteArray input = run.value("stdin"_s).toString().toUtf8();
        // With a certificate the server runs the forced command whatever is sent here; without one the
        // command of the run is sent as it is.
        if (!connection.client->exec(run.value("command"_s).toString().toUtf8(), output, 600000, &exitCode, error,
                                     input))
            output += "\n"_s + error;
        report(exitCode, output);
    };
    if (!run.value("certificates"_s).toBool())
    {
        execute(QJsonObject(), nullptr);
        return;
    }
    auto keys = std::make_shared<SessionKeys>();
    const bool bastion = !run.value("bastion"_s).toObject().isEmpty();
    if (!SshCertificate::generate(keys->server, keys->serverPublic)
        || (bastion && !SshCertificate::generate(keys->bastion, keys->bastionPublic)))
    {
        execute(QJsonObject(), nullptr);
        return;
    }
    QJsonObject body{{"public_key"_s, QString::fromLatin1(keys->serverPublic)}};
    if (bastion)
        body.insert("bastion_public_key"_s, QString::fromLatin1(keys->bastionPublic));
    QPointer<SshSessionManager> self(this);
    api_->request("POST", "/api/v1/operation-runs/"_s + runId + "/certificate"_s,
                  [self, execute, keys, done](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (!response.ok && response.code != "ca_not_configured"_s)
                      {
                          done(-1, response.error);
                          return;
                      }
                      execute(response.object.value("certificates"_s).toObject(), keys);
                  },
                  body);
}
