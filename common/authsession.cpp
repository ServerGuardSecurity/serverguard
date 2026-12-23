#include "authsession.h"

#include "certificatepinning.h"

#include <QApplication>
#include <QDebug>
#include <QObject>
#include <QSysInfo>
#include <QTimer>
#include <QWidget>

#include <utility>

namespace
{

constexpr int kCheckMs = 15000;

void wipe(QString& secret)
{
    secret.fill(QChar());
    secret.clear();
}

// A window must not disappear under an open question or a running installation.
void closeWhenIdle(const QPointer<QWidget>& window)
{
    if (!window)
        return;
    if (QApplication::activeModalWidget() || window->property("busy").toBool())
        QTimer::singleShot(500, window, [window]() { closeWhenIdle(window); });
    else
        window->close();
}

} // namespace

AuthSession::AuthSession(QObject *parent)
    : QObject(parent),
    timer_(new QTimer(this))
{
    timer_->setInterval(kCheckMs);
    connect(timer_, &QTimer::timeout, this, &AuthSession::renewInTime);
}

AuthSession& AuthSession::instance()
{
    static auto *session = new AuthSession(qApp);
    return *session;
}

QJsonObject AuthSession::device()
{
    return {{"name", QSysInfo::machineHostName().left(100)},
            {"operating_system", QSysInfo::prettyProductName().left(100)},
            {"client_version", QStringLiteral(SERVERGUARD_VERSION)}};
}

void AuthSession::start(const CentralConfig& config, const QJsonObject& loginAnswer)
{
    finish();
    endReason_.clear();
    config_ = config;
    if (api_)
        api_->deleteLater();
    api_ = new ApiClient(config.apiBaseUrl, config.trusted(), this);
    accept(loginAnswer);
    timer_->start();
}

void AuthSession::accept(const QJsonObject& answer)
{
    accessToken_ = answer.value("token").toString();
    refreshToken_ = answer.value("refresh_token").toString();

    // Renew after two thirds of the lifetime. Counted with the clock of this
    // computer from now on, so a different time on Central does not matter.
    const int lifetime = answer.value("expires_in").toInt(900);
    renewAt_ = QDateTime::currentDateTimeUtc().addSecs(lifetime * 2 / 3);
}

QByteArray AuthSession::authorization(const QString& baseUrl) const
{
    if (!isActive() || baseUrl != config_.apiBaseUrl)
        return {};
    return "Bearer " + accessToken_.toUtf8();
}

void AuthSession::renewInTime()
{
    if (isActive() && !refreshToken_.isEmpty() && QDateTime::currentDateTimeUtc() >= renewAt_)
        renew(this, [](const ApiClient::Response&) {});
}

void AuthSession::renew(QObject *context, const ApiClient::Callback& done)
{
    if (!isActive() || refreshToken_.isEmpty())
    {
        expire(QStringLiteral("the token has expired and cannot be renewed"));
        ApiClient::Response response;
        response.state = ConnectionState::AuthFailed;
        response.error = ConnectionStates::text(response.state);
        done(response);
        return;
    }

    // One renewal serves everybody: a second use of the same refresh token
    // would look like theft to Central.
    waiting_.append({context, done});
    if (renewing_)
        return;
    renewing_ = true;

    const int generation = generation_;
    api_->request("POST", QStringLiteral("/api/v1/auth/refresh"),
                  [this, generation](const ApiClient::Response& response)
                  {
                      if (generation != generation_)
                          return;
                      renewing_ = false;
                      const QList<Waiting> waiting = std::exchange(waiting_, {});

                      ApiClient::Response result = response;
                      if (response.ok && !response.object.value("token").toString().isEmpty())
                          accept(response.object);
                      else if (response.statusCode == 401)
                      {
                          result.state = ConnectionState::AuthFailed;
                          expire(response.error);
                      }
                      // Otherwise Central is not reachable now: keep the session.

                      for (const Waiting& item : waiting)
                          if (item.context)
                              item.done(result);
                  },
                  QJsonObject{{"refresh_token", refreshToken_}}, ApiClient::Auth::None);
}

void AuthSession::updateTrustedCertificates()
{
    if (!isActive())
        return;

    const int generation = generation_;
    api_->request("GET", QStringLiteral("/api/v1/server/certificate"),
                  [this, generation](const ApiClient::Response& response)
                  {
                      if (generation != generation_ || !response.ok)
                          return;  // Central before 1.6.0 does not have it

                      const QJsonObject announced = response.object.value("certificate").toObject();
                      CentralConfig config = config_;
                      config.certificate = ServerGuardNet::normalizeFingerprint(announced.value("current").toString());
                      config.nextCertificate = ServerGuardNet::normalizeFingerprint(announced.value("next").toString());

                      // Central may only extend the trust that already exists.
                      if (!ServerGuardNet::trustedFingerprints(config_.trusted()).contains(config.certificate)
                          || ServerGuardNet::trustedFingerprints(config.trusted()).isEmpty()
                          || config.trusted() == config_.trusted())
                          return;

                      CentralConfig stored;
                      QString error;
                      if (SecureConfig::loadCentral(stored, error) != SecureConfig::LoadState::Loaded
                          || stored.apiBaseUrl != config.apiBaseUrl)
                          return;
                      if (SecureConfig::saveCentral(config, error))
                          qInfo() << "[ServerGuard] Trusted certificates of Central updated.";
                      else
                          qWarning().noquote() << "[ServerGuard] Trusted certificates were not saved:" << error;
                  });
}

void AuthSession::forget()
{
    ++generation_;
    timer_->stop();
    renewing_ = false;
    waiting_.clear();
    wipe(accessToken_);
    wipe(refreshToken_);
}

void AuthSession::finish()
{
    if (!isActive())
        return;

    const auto ignore = [](const ApiClient::Response& response)
    {
        if (!response.ok)
            qWarning().noquote() << "[ServerGuard] Central did not confirm the sign-out:" << response.error;
    };
    // The refresh token works even when the access token has expired.
    const QString path = QStringLiteral("/api/v1/auth/logout");
    if (refreshToken_.isEmpty())
        api_->request("POST", path, ignore);
    else
        api_->request("POST", path, ignore, QJsonObject{{"refresh_token", refreshToken_}}, ApiClient::Auth::None);

    // The request is on its way; its client lives until it is answered.
    QTimer::singleShot(20000, api_, &QObject::deleteLater);
    api_ = nullptr;
    forget();
}

void AuthSession::expire(const QString& reason)
{
    if (!isActive())
        return;
    forget();
    endReason_ = QObject::tr("The session has ended. Sign in again.");
    qWarning().noquote() << "[ServerGuard] Session ended:" << reason;
    emit ended(endReason_);
}

void AuthSession::bind(QWidget *window)
{
    connect(this, &AuthSession::ended, window, [window]() { closeWhenIdle(window); });
    connect(window, &QObject::destroyed, this, &AuthSession::finish);
}
