#include "agentcontrolpanel.h"

#include "common/certificatepinning.h"

#include <QAbstractButton>
#include <QDateTime>
#include <QFrame>
#include <QHBoxLayout>
#include <QJsonDocument>
#include <QLabel>
#include <QMessageBox>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QPainter>
#include <QPushButton>
#include <QScrollArea>
#include <QSignalBlocker>
#include <QSpinBox>
#include <QTimer>
#include <QUrl>
#include <QVBoxLayout>

namespace
{

constexpr int kRefreshIntervalMs = 3000;
constexpr int kRequestTimeoutMs = 15000;

const QString kOkColor = QStringLiteral("#35D0BA");
const QString kWaitColor = QStringLiteral("#F0B35A");
const QString kErrorColor = QStringLiteral("#E06C75");
const QString kMutedColor = QStringLiteral("#9FB0C5");

class ToggleSwitch final : public QAbstractButton
{
public:
    explicit ToggleSwitch(QWidget *parent = nullptr)
        : QAbstractButton(parent)
    {
        setCheckable(true);
        setCursor(Qt::PointingHandCursor);
        setFixedSize(sizeHint());
    }

    QSize sizeHint() const override { return {46, 26}; }

protected:
    void paintEvent(QPaintEvent *) override
    {
        QPainter painter(this);
        painter.setRenderHint(QPainter::Antialiasing);
        painter.setOpacity(isEnabled() ? 1.0 : 0.45);

        const QRectF track = QRectF(rect()).adjusted(1.5, 1.5, -1.5, -1.5);
        painter.setPen(hasFocus() ? QPen(QColor("#FFFFFF"), 1.5) : QPen(Qt::NoPen));
        painter.setBrush(QColor(isChecked() ? "#1FA38F" : "#3A4A61"));
        painter.drawRoundedRect(track, track.height() / 2, track.height() / 2);

        const qreal size = track.height() - 6;
        const qreal x = isChecked() ? track.right() - size - 3 : track.left() + 3;
        painter.setPen(Qt::NoPen);
        painter.setBrush(Qt::white);
        painter.drawEllipse(QRectF(x, track.top() + 3, size, size));
    }
};

void setStatus(QLabel *label, const QString& text, const QString& color)
{
    label->setText(text);
    label->setStyleSheet(QStringLiteral("color: %1; font-size: 12px;").arg(color));
}

} // namespace

AgentControlPanel::AgentControlPanel(
    const QString& apiBaseUrl,
    const QString& token,
    const QString& trustedCertificateFingerprint,
    const QString& serverPublicId,
    QWidget *parent)
    : QWidget(parent),
    m_url(apiBaseUrl
          + QStringLiteral("/api/v1/infrastructure/servers/%1/agent").arg(serverPublicId)),
    m_token(token),
    m_fingerprint(trustedCertificateFingerprint)
{
    m_network = new QNetworkAccessManager(this);

    m_timer = new QTimer(this);
    m_timer->setInterval(kRefreshIntervalMs);
    connect(m_timer, &QTimer::timeout, this, &AgentControlPanel::load);

    setupUi();
    updateControls();
}

void AgentControlPanel::setupUi()
{
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 16, 0, 0);
    layout->setSpacing(12);

    auto *header = new QHBoxLayout();
    m_agentStatus = new QLabel(QStringLiteral("Загрузка…"), this);
    m_agentStatus->setObjectName(QStringLiteral("agentStatus"));
    m_agentStatus->setWordWrap(true);
    header->addWidget(m_agentStatus, 1);

    m_restart = new QPushButton(QStringLiteral("Перезапустить агент"), this);
    m_restart->setObjectName(QStringLiteral("restartAgent"));
    connect(m_restart, &QPushButton::clicked, this, [this]() {
        sendChange({{QStringLiteral("restart"), true}});
    });
    header->addWidget(m_restart);
    layout->addLayout(header);

    auto *rows = new QWidget(this);
    rows->setObjectName(QStringLiteral("moduleRows"));
    m_rowsLayout = new QVBoxLayout(rows);
    m_rowsLayout->setContentsMargins(0, 0, 8, 0);
    m_rowsLayout->setSpacing(8);
    m_rowsLayout->addStretch();

    auto *scroll = new QScrollArea(this);
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);
    scroll->setWidget(rows);
    layout->addWidget(scroll, 1);

    auto *intervals = new QHBoxLayout();
    intervals->setSpacing(8);

    const auto addInterval = [this, intervals](const QString& title, int minimum) {
        auto *label = new QLabel(title, this);
        auto *spin = new QSpinBox(this);
        spin->setRange(minimum, 3600);
        spin->setSuffix(QStringLiteral(" с"));
        spin->setMinimumWidth(90);
        label->setBuddy(spin);
        connect(spin, &QSpinBox::valueChanged, this, [this]() {
            m_intervalsEdited = true;
            updateControls();
        });
        intervals->addWidget(label);
        intervals->addWidget(spin);
        return spin;
    };

    m_telemetryInterval = addInterval(QStringLiteral("Телеметрия каждые"), 2);
    intervals->addSpacing(12);
    m_securityInterval = addInterval(QStringLiteral("Проверки безопасности каждые"), 5);
    intervals->addStretch();

    m_saveIntervals = new QPushButton(QStringLiteral("Сохранить"), this);
    m_saveIntervals->setObjectName(QStringLiteral("saveIntervals"));
    connect(m_saveIntervals, &QPushButton::clicked, this, [this]() {
        sendChange({
            {QStringLiteral("interval_seconds"), m_telemetryInterval->value()},
            {QStringLiteral("security_scan_interval"), m_securityInterval->value()}
        });
    });
    intervals->addWidget(m_saveIntervals);
    layout->addLayout(intervals);

    m_message = new QLabel(this);
    m_message->setObjectName(QStringLiteral("agentMessage"));
    m_message->setWordWrap(true);
    m_message->setMinimumHeight(20);
    layout->addWidget(m_message);

    setStyleSheet(QStringLiteral(R"(
        QScrollArea, QWidget#moduleRows { background: transparent; }
        QFrame#moduleRow { background: #18243A; border: 1px solid #26364B; border-radius: 8px; }
        QFrame#moduleRow QLabel { background: transparent; border: none; }
        QSpinBox { background: #18243A; color: #FFFFFF; border: 1px solid #315C88;
                   border-radius: 6px; padding: 6px; }
        QSpinBox:disabled { color: #718096; border-color: #2A3A52; }
    )"));
}

void AgentControlPanel::showEvent(QShowEvent *event)
{
    QWidget::showEvent(event);
    load();
    m_timer->start();
}

void AgentControlPanel::hideEvent(QHideEvent *event)
{
    m_timer->stop();
    QWidget::hideEvent(event);
}

void AgentControlPanel::load()
{
    // While a change is on its way an older state must not flip the switches.
    if (m_sending || m_loadReply)
        return;

    QNetworkRequest request{QUrl(m_url)};
    request.setRawHeader("Authorization", "Bearer " + m_token.toUtf8());
    request.setTransferTimeout(kRequestTimeoutMs);

    m_loadReply = m_network->get(request);
    ServerGuardNet::configureCertificatePinning(m_loadReply, m_fingerprint, this);
    connect(m_loadReply, &QNetworkReply::finished, this,
            [this, reply = m_loadReply]() { handleReply(reply, false); });
}

void AgentControlPanel::sendChange(const QJsonObject& change)
{
    if (m_sending)
        return;

    m_sending = true;

    if (m_loadReply)
        m_loadReply->abort();   // its answer would be out of date

    updateControls();
    showMessage(QStringLiteral("Отправка…"), false);

    QNetworkRequest request{QUrl(m_url)};
    request.setRawHeader("Authorization", "Bearer " + m_token.toUtf8());
    request.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));
    request.setTransferTimeout(kRequestTimeoutMs);

    QNetworkReply *reply =
        m_network->post(request, QJsonDocument(change).toJson(QJsonDocument::Compact));
    ServerGuardNet::configureCertificatePinning(reply, m_fingerprint, this);
    connect(reply, &QNetworkReply::finished, this,
            [this, reply]() { handleReply(reply, true); });
}

void AgentControlPanel::handleReply(QNetworkReply *reply, bool isChange)
{
    reply->deleteLater();

    if (isChange)
        m_sending = false;
    else
        m_loadReply = nullptr;

    if (!isChange && m_sending)
        return;

    const bool trusted = ServerGuardNet::isReplyCertificatePinned(reply, m_fingerprint);
    const int status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
    const QJsonObject root = QJsonDocument::fromJson(reply->readAll()).object();

    if (trusted && reply->error() == QNetworkReply::NoError
        && root.value(QStringLiteral("success")).toBool())
    {
        const QJsonObject agent = root.value(QStringLiteral("agent")).toObject();

        if (isChange && agent.contains(QStringLiteral("interval_seconds")))
            m_intervalsEdited = false;

        applyAgent(agent);
        return;
    }

    QString reason = root.value(QStringLiteral("message")).toString();

    if (status == 404 && reason.isEmpty())
        reason = QStringLiteral("Central API не поддерживает управление агентом, обновите его.");
    else if (reason.isEmpty())
        reason = reply->errorString();

    showMessage((isChange ? QStringLiteral("Изменение не сохранено: ")
                          : QStringLiteral("Не удалось получить состояние агента: ")) + reason,
                true);
    m_canChange = isChange && m_canChange;
    updateControls();

    if (isChange)
        load();   // put the switch back to its real position
}

void AgentControlPanel::applyAgent(const QJsonObject& agent)
{
    const bool online = agent.value(QStringLiteral("online")).toBool();
    const bool controllable = agent.value(QStringLiteral("controllable")).toBool();
    const bool canManage = agent.value(QStringLiteral("can_manage")).toBool();
    const bool pending = agent.value(QStringLiteral("pending")).toBool();
    const QDateTime seen = QDateTime::fromString(
        agent.value(QStringLiteral("last_heartbeat_at")).toString(), Qt::ISODateWithMs);

    m_agentStatus->setText(QStringLiteral("● %1 · версия %2 · последний сигнал: %3").arg(
        online ? QStringLiteral("Агент на связи") : QStringLiteral("Агент не на связи"),
        agent.value(QStringLiteral("version")).toString(QStringLiteral("—")),
        seen.isValid() ? seen.toLocalTime().toString(QStringLiteral("dd.MM.yyyy HH:mm:ss"))
                       : QStringLiteral("не было")));
    m_agentStatus->setStyleSheet(QStringLiteral("color: %1; font-size: 14px; font-weight: 600;")
                                     .arg(online ? kOkColor : kErrorColor));

    const QJsonArray modules = agent.value(QStringLiteral("modules")).toArray();

    QStringList names;
    for (const QJsonValue& value : modules)
        names.append(value.toObject().value(QStringLiteral("name")).toString());

    if (names != m_moduleNames)
    {
        m_moduleNames = names;
        rebuildRows(modules);
    }

    QHash<QString, bool> switches;
    for (const QJsonValue& value : modules)
    {
        const QJsonObject module = value.toObject();
        switches.insert(module.value(QStringLiteral("name")).toString(),
                        module.value(QStringLiteral("enabled")).toBool());
    }

    for (const QJsonValue& value : modules)
    {
        const QJsonObject module = value.toObject();
        const QString name = module.value(QStringLiteral("name")).toString();
        const bool enabled = switches.value(name);
        const ModuleRow row = m_rows.value(name);

        const QSignalBlocker blocker(row.toggle);
        row.toggle->setChecked(enabled);

        // A module works only if every group above it is on.
        bool parentsEnabled = true;
        for (qsizetype dot = name.indexOf('.'); dot >= 0; dot = name.indexOf('.', dot + 1))
            parentsEnabled = parentsEnabled && switches.value(name.left(dot), true);

        const QString error = module.value(QStringLiteral("error")).toString();

        if (module.value(QStringLiteral("pending")).toBool())
            setStatus(row.status, QStringLiteral("Ждёт применения агентом"), kWaitColor);
        else if (!enabled)
            setStatus(row.status, QStringLiteral("Выключен"), kMutedColor);
        else if (!parentsEnabled)
            setStatus(row.status, QStringLiteral("Не работает: выключена группа"), kMutedColor);
        else if (!error.isEmpty())
            setStatus(row.status, QStringLiteral("Ошибка: ") + error, kErrorColor);
        else
            setStatus(row.status, QStringLiteral("Включён"), kOkColor);
    }

    if (controllable && !m_intervalsEdited)
    {
        const QSignalBlocker telemetryBlocker(m_telemetryInterval);
        const QSignalBlocker securityBlocker(m_securityInterval);
        m_telemetryInterval->setValue(agent.value(QStringLiteral("interval_seconds")).toInt());
        m_securityInterval->setValue(agent.value(QStringLiteral("security_scan_interval")).toInt());
    }

    m_canChange = controllable && canManage;
    updateControls();

    if (!controllable)
        showMessage(QStringLiteral("Этот агент не поддерживает управление. Нажмите "
                                   "«Загрузить и запустить новый агент», чтобы обновить его."), true);
    else if (!canManage)
        showMessage(QStringLiteral("Только просмотр: ваша роль не позволяет менять настройки агента."),
                    false);
    else if (pending && !online)
        showMessage(QStringLiteral("Изменения сохранены и применятся, когда агент выйдет на связь."),
                    false);
    else if (pending)
        showMessage(QStringLiteral("Изменения сохранены, агент применит их в течение 30 секунд."), false);
    else
        showMessage(QStringLiteral("Все настройки применены."), false);
}

void AgentControlPanel::rebuildRows(const QJsonArray& modules)
{
    m_rows.clear();

    while (m_rowsLayout->count() > 1)   // keep the stretch at the end
    {
        QLayoutItem *item = m_rowsLayout->takeAt(0);
        delete item->widget();
        delete item;
    }

    for (const QJsonValue& value : modules)
    {
        const QJsonObject module = value.toObject();
        const QString name = module.value(QStringLiteral("name")).toString();
        QString title = module.value(QStringLiteral("title")).toString();

        if (title.isEmpty())
            title = name;

        auto *holder = new QWidget(this);
        auto *holderLayout = new QHBoxLayout(holder);
        holderLayout->setContentsMargins(int(name.count('.')) * 28, 0, 0, 0);

        auto *frame = new QFrame(holder);
        frame->setObjectName(QStringLiteral("moduleRow"));
        holderLayout->addWidget(frame);

        auto *layout = new QHBoxLayout(frame);
        layout->setContentsMargins(14, 8, 14, 8);

        auto *texts = new QVBoxLayout();
        texts->setSpacing(2);
        auto *titleLabel = new QLabel(title, frame);
        titleLabel->setTextFormat(Qt::PlainText);
        titleLabel->setStyleSheet(QStringLiteral("color: #FFFFFF; font-size: 14px; font-weight: 600;"));
        auto *status = new QLabel(frame);
        status->setTextFormat(Qt::PlainText);
        status->setWordWrap(true);
        texts->addWidget(titleLabel);
        texts->addWidget(status);
        layout->addLayout(texts, 1);

        auto *toggle = new ToggleSwitch(frame);
        toggle->setObjectName(name);
        toggle->setAccessibleName(title);
        connect(toggle, &QAbstractButton::toggled, this,
                [this, name, title](bool enabled) { onToggled(name, title, enabled); });
        layout->addWidget(toggle);

        m_rows.insert(name, {toggle, status});
        m_rowsLayout->insertWidget(m_rowsLayout->count() - 1, holder);
    }
}

void AgentControlPanel::onToggled(const QString& name, const QString& title, bool enabled)
{
    if (!enabled && name == QStringLiteral("security")
        && QMessageBox::question(
               this,
               QStringLiteral("Отключение безопасности"),
               QStringLiteral("Выключить «%1» целиком? Входы по SSH, изменения ключей и "
                              "пользователей на этом сервере не будут отслеживаться.").arg(title))
               != QMessageBox::Yes)
    {
        const QSignalBlocker blocker(m_rows.value(name).toggle);
        m_rows.value(name).toggle->setChecked(true);
        return;
    }

    sendChange({{QStringLiteral("modules"), QJsonObject{{name, enabled}}}});
}

void AgentControlPanel::updateControls()
{
    const bool enabled = m_canChange && !m_sending;

    for (const ModuleRow& row : std::as_const(m_rows))
        row.toggle->setEnabled(enabled);

    m_telemetryInterval->setEnabled(enabled);
    m_securityInterval->setEnabled(enabled);
    m_saveIntervals->setEnabled(enabled && m_intervalsEdited);
    m_restart->setEnabled(enabled);
}

void AgentControlPanel::showMessage(const QString& text, bool isError)
{
    m_message->setText(text);
    m_message->setStyleSheet(QStringLiteral("color: %1; font-size: 13px;")
                                 .arg(isError ? kErrorColor : kMutedColor));
}
