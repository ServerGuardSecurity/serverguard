#include "notificationsview.h"

#include "common/apiclient.h"
#include "notificationsettings.h"
#include "notificationtexts.h"

#include <QCheckBox>
#include <QComboBox>
#include <QDateTime>
#include <QHBoxLayout>
#include <QHash>
#include <QJsonDocument>
#include <QLabel>
#include <QListWidget>
#include <QPainter>
#include <QPixmap>
#include <QPushButton>
#include <QSignalBlocker>
#include <QSplitter>
#include <QTextBrowser>
#include <QUrl>
#include <QUrlQuery>
#include <QVBoxLayout>

#include <utility>

namespace
{

constexpr int kPageSize = 50;
const QString kPath = QStringLiteral("/api/v1/notifications");

QString timeText(const QJsonValue& seconds)
{
    if (!seconds.isDouble())
        return {};
    return QDateTime::fromSecsSinceEpoch(static_cast<qint64>(seconds.toDouble()))
        .toString(QStringLiteral("dd.MM.yyyy HH:mm:ss"));
}

QString sourceText(const QString& source)
{
    return source == "agent" ? QStringLiteral("Агент") : source == "central" ? QStringLiteral("Central") : source;
}

// Filled while the notification is unread.
QIcon levelIcon(const QString& level, bool read)
{
    QPixmap pixmap(14, 14);
    pixmap.fill(Qt::transparent);
    QPainter painter(&pixmap);
    painter.setRenderHint(QPainter::Antialiasing);
    const QColor color = NotificationTexts::levelColor(level);
    painter.setPen(QPen(color, 2));
    painter.setBrush(read ? QBrush(Qt::NoBrush) : QBrush(color));
    painter.drawEllipse(2, 2, 10, 10);
    return QIcon(pixmap);
}

QString detailName(const QString& key)
{
    static const QHash<QString, QString> names = {
        {"username", QStringLiteral("Пользователь")}, {"usernames", QStringLiteral("Пользователи")},
        {"administrator", QStringLiteral("Администратор")}, {"role", QStringLiteral("Роль")},
        {"used_percent", QStringLiteral("Занято, %")}, {"modules", QStringLiteral("Модули")},
        {"error", QStringLiteral("Ошибка")}, {"attempts", QStringLiteral("Попыток")},
        {"controller", QStringLiteral("Контроллер")}, {"backup", QStringLiteral("Резервный контроллер")},
        {"controlled_servers", QStringLiteral("Серверов под контролем")},
        {"unavailable_seconds", QStringLiteral("Был недоступен, с")}, {"minutes", QStringLiteral("Минут")},
        {"file", QStringLiteral("Файл")}, {"changes", QStringLiteral("Изменения")},
        {"old", QStringLiteral("Было")}, {"new", QStringLiteral("Стало")},
    };
    return names.value(key, key);
}

QString detailValue(const QJsonValue& value)
{
    if (value.isArray())
        return QString::fromUtf8(QJsonDocument(value.toArray()).toJson(QJsonDocument::Compact));
    if (value.isObject())
        return QString::fromUtf8(QJsonDocument(value.toObject()).toJson(QJsonDocument::Compact));
    return value.toVariant().toString();
}

QString tableRow(const QString& name, const QString& value)
{
    if (value.isEmpty())
        return {};
    return QStringLiteral("<tr><td style='color:#77736C;padding:3px 14px 3px 0'>%1</td>"
                          "<td style='padding:3px 0'>%2</td></tr>")
        .arg(name.toHtmlEscaped(), value.toHtmlEscaped());
}

} // namespace

NotificationsView::NotificationsView(
    QString apiBaseUrl,
    QString token,
    QString trustedCertificateFingerprint,
    QWidget* parent)
    : QDialog(parent),
    api_(new ApiClient(std::move(apiBaseUrl), std::move(token), trustedCertificateFingerprint, this))
{
    setWindowTitle(QStringLiteral("ServerGuard — Центр уведомлений"));
    resize(1080, 680);
    setMinimumSize(860, 500);
    setStyleSheet(QStringLiteral(R"(
        QDialog { background: #F2F1EC; }
        QLabel, QCheckBox { color: #252421; background: transparent; font-size: 10pt; font-weight: normal; }
        QListWidget, QTextBrowser { background: #FFFFFF; color: #252421; border: 1px solid #E5E1D8;
            border-radius: 9px; padding: 6px; outline: none; font-size: 10pt; }
        QListWidget::item { border-bottom: 1px solid #EEEBE3; padding: 8px 6px; color: #252421; }
        QListWidget::item:selected { background: #F8EDE5; color: #252421; }
        QComboBox { background: #FFFFFF; color: #252421; border: 1px solid #DEDAD1; border-radius: 7px;
            padding: 6px 10px; min-height: 18px; font-size: 10pt; }
        QComboBox QAbstractItemView { background: #FFFFFF; color: #252421; selection-background-color: #F8EDE5;
            selection-color: #252421; }
        QPushButton { background: #FFFFFF; color: #252421; border: 1px solid #DEDAD1; border-radius: 7px;
            padding: 8px 14px; min-height: 18px; font-size: 10pt; font-weight: 600; }
        QPushButton:hover { background: #F8EDE5; border-color: #D66C35; }
        QSplitter::handle { background: transparent; }
        QCheckBox::indicator, QGroupBox::indicator, QListWidget::indicator { width: 13px; height: 13px;
            background: #FFFFFF; border: 1px solid #A7A39B; border-radius: 3px; }
        QCheckBox::indicator:checked, QGroupBox::indicator:checked, QListWidget::indicator:checked {
            background: #D66C35; border-color: #D66C35; }
        QCheckBox::indicator:disabled, QListWidget::indicator:disabled { background: #E5E1D8; border-color: #D0CCC2; }
        QPushButton#acknowledgeButton { background: #C62828; color: #FFFFFF; border-color: #C62828; }
        QPushButton#acknowledgeButton:hover { background: #A31F1F; }
        QPushButton:disabled, QPushButton#acknowledgeButton:disabled {
            color: #A7A39B; background: #EEECE6; border-color: #E5E1D8; }
    )"));

    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(16, 16, 16, 16);
    layout->setSpacing(10);

    // Filters

    auto* filters = new QHBoxLayout;
    const auto addFilter = [&](const QString& all, const NotificationTexts::Names& names)
    {
        auto* box = new QComboBox(this);
        box->addItem(all, QString());
        for (const auto& name : names)
            box->addItem(name.second, name.first);
        filters->addWidget(box);
        connect(box, &QComboBox::activated, this, &NotificationsView::reload);
        return box;
    };
    levelFilter_ = addFilter(QStringLiteral("Любая важность"), NotificationTexts::levels());
    categoryFilter_ = addFilter(QStringLiteral("Все категории"), NotificationTexts::categories());
    serverFilter_ = addFilter(QStringLiteral("Все серверы"), {});
    timeFilter_ = addFilter(QStringLiteral("За всё время"),
                            {{"3600", QStringLiteral("За последний час")}, {"86400", QStringLiteral("За сутки")},
                             {"604800", QStringLiteral("За неделю")}, {"2592000", QStringLiteral("За 30 дней")}});
    unreadFilter_ = new QCheckBox(QStringLiteral("Непрочитанные"), this);
    connect(unreadFilter_, &QCheckBox::clicked, this, &NotificationsView::reload);
    filters->addWidget(unreadFilter_);
    filters->addStretch(1);
    layout->addLayout(filters);

    statusLabel_ = new QLabel(QStringLiteral("Загрузка уведомлений..."), this);
    statusLabel_->setWordWrap(true);
    layout->addWidget(statusLabel_);

    // List and details

    auto* splitter = new QSplitter(this);
    auto* left = new QWidget(splitter);
    auto* leftLayout = new QVBoxLayout(left);
    leftLayout->setContentsMargins(0, 0, 0, 0);
    list_ = new QListWidget(left);
    list_->setWordWrap(true);
    list_->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    leftLayout->addWidget(list_, 1);
    moreButton_ = new QPushButton(QStringLiteral("Показать ещё"), left);
    moreButton_->setAutoDefault(false);
    moreButton_->hide();
    leftLayout->addWidget(moreButton_);
    detailsText_ = new QTextBrowser(splitter);
    detailsText_->setOpenLinks(false);
    splitter->setSizes({430, 610});
    layout->addWidget(splitter, 1);

    // Buttons

    auto* buttons = new QHBoxLayout;
    const auto addButton = [&](const QString& text)
    {
        auto* button = new QPushButton(text, this);
        button->setAutoDefault(false);
        button->setCursor(Qt::PointingHandCursor);
        buttons->addWidget(button);
        return button;
    };
    acknowledgeButton_ = addButton(QStringLiteral("Подтвердить"));
    acknowledgeButton_->setObjectName(QStringLiteral("acknowledgeButton"));
    readButton_ = addButton(QStringLiteral("Прочитано"));
    historyButton_ = addButton(QStringLiteral("История доставки"));
    buttons->addStretch(1);
    readAllButton_ = addButton(QStringLiteral("Прочитать все"));
    QPushButton* refresh = addButton(QStringLiteral("Обновить"));
    QPushButton* settings = addButton(QStringLiteral("Настройки"));
    layout->addLayout(buttons);

    connect(moreButton_, &QPushButton::clicked, this, [this]() { load(true); });
    connect(refresh, &QPushButton::clicked, this, &NotificationsView::reload);
    connect(readAllButton_, &QPushButton::clicked, this, [this]() { change(QStringLiteral("read-all")); });
    connect(readButton_, &QPushButton::clicked, this, [this]() { change(QStringLiteral("read"), selectedId()); });
    connect(acknowledgeButton_, &QPushButton::clicked, this, [this]() { change(QStringLiteral("ack"), selectedId()); });
    connect(historyButton_, &QPushButton::clicked, this, &NotificationsView::loadDeliveries);
    connect(settings, &QPushButton::clicked, this, [this]() { NotificationSettings::open(api_, this); });
    connect(list_, &QListWidget::currentRowChanged, this, [this]()
            {
                details_ = {};
                detailsText_->clear();
                updateButtons();
                if (!selectedId().isEmpty())
                    loadDetails(selectedId());
            });

    updateButtons();
    loadServers();
    reload();
}

void NotificationsView::reload()
{
    load(false);
}

void NotificationsView::load(bool append)
{
    QUrlQuery query;
    const auto add = [&query](const QString& name, const QComboBox* box)
    {
        if (!box->currentData().toString().isEmpty())
            query.addQueryItem(name, box->currentData().toString());
    };
    add(QStringLiteral("level"), levelFilter_);
    add(QStringLiteral("category"), categoryFilter_);
    add(QStringLiteral("server"), serverFilter_);
    const qint64 period = timeFilter_->currentData().toString().toLongLong();
    if (period > 0)
        query.addQueryItem(QStringLiteral("since"), QString::number(QDateTime::currentSecsSinceEpoch() - period));
    if (unreadFilter_->isChecked())
        query.addQueryItem(QStringLiteral("unread_only"), QStringLiteral("true"));
    // A refresh must not shorten a list the user has already extended.
    const int limit = append ? kPageSize : qBound(kPageSize, static_cast<int>(items_.size()), 200);
    query.addQueryItem(QStringLiteral("limit"), QString::number(limit));
    query.addQueryItem(QStringLiteral("offset"), QString::number(append ? items_.size() : 0));

    const int generation = ++generation_;  // only the answer to the last request counts
    api_->request("GET", kPath + '?' + query.toString(QUrl::FullyEncoded),
                  [this, append, generation](const ApiClient::Response& response)
                  {
                      if (generation != generation_)
                          return;
                      if (response.ok)
                          showPage(response.object, append);
                      else if (response.statusCode == 404)
                          statusLabel_->setText(QStringLiteral(
                              "Central ещё не поддерживает уведомления. Обновите файлы API."));
                      else
                          statusLabel_->setText(response.error);
                  });
}

void NotificationsView::showPage(const QJsonObject& page, bool append)
{
    const QString selected = wantedId_.isEmpty() ? selectedId() : wantedId_;
    if (!append)
        items_ = {};
    for (const QJsonValue& item : page.value("notifications").toArray())
        items_.append(item);

    int current = -1;
    {
        const QSignalBlocker blocker(list_);
        list_->clear();
        for (const QJsonValue& value : std::as_const(items_))
        {
            const QJsonObject item = value.toObject();
            const bool read = item.value("read").toBool();
            const int count = item.value("count").toInt();
            const QString level = item.value("level").toString();

            QString text = item.value("title").toString();
            if (count > 1)
                text += QStringLiteral("  ×%1").arg(count);
            const QString message = item.value("message").toString();
            if (!message.isEmpty())
                text += '\n' + message;
            text += '\n' + timeText(item.value("last_at")) + QStringLiteral(" · ")
                    + NotificationTexts::nameOf(NotificationTexts::categories(), item.value("category").toString());
            if (level == "critical")
                text += item.value("acknowledged").toBool() ? QStringLiteral(" · подтверждено")
                                                            : QStringLiteral(" · ждёт подтверждения");

            auto* line = new QListWidgetItem(levelIcon(level, read), text, list_);
            QFont font = list_->font();
            font.setBold(!read);
            line->setFont(font);
            line->setToolTip(NotificationTexts::nameOf(NotificationTexts::levels(), level));
            if (item.value("id").toString() == selected)
                current = list_->count() - 1;
        }
        list_->setCurrentRow(current);
    }

    const int total = page.value("total").toInt();
    moreButton_->setVisible(items_.size() < total);
    statusLabel_->setText(total == 0 ? QStringLiteral("Уведомлений по этим условиям нет.")
                                     : QStringLiteral("Найдено: %1. Непрочитанных: %2. Ждут подтверждения: %3.")
                                           .arg(total)
                                           .arg(page.value("unread").toInt())
                                           .arg(page.value("unacknowledged").toInt()));

    if (current >= 0)
        loadDetails(selected);
    else
    {
        details_ = {};
        detailsText_->clear();
        if (!wantedId_.isEmpty())
            loadDetails(wantedId_);  // not on this page: show it without selecting
    }
    wantedId_.clear();
    updateButtons();
}

QString NotificationsView::selectedId() const
{
    const int index = list_->currentRow();
    if (index >= 0 && index < items_.size())
        return items_.at(index).toObject().value("id").toString();
    return details_.value("id").toString();
}

void NotificationsView::openNotification(const QString& id)
{
    if (id.isEmpty())
        return;
    wantedId_ = id;
    reload();
}

void NotificationsView::loadDetails(const QString& id)
{
    api_->request("GET", kPath + '/' + id, [this, id](const ApiClient::Response& response)
                  {
                      if (list_->currentRow() >= 0 && selectedId() != id)
                          return;  // another one was selected in the meantime
                      if (response.ok)
                          showDetails(response.object.value("notification").toObject());
                      else
                          detailsText_->setPlainText(response.error);
                  });
}

void NotificationsView::showDetails(const QJsonObject& notification)
{
    if (details_ == notification)
        return;  // keep the scroll position
    details_ = notification;

    const QString level = notification.value("level").toString();
    QString html = QStringLiteral("<h3 style='margin:4px 0 2px 0'>%1</h3><p style='margin:0 0 10px 0'>"
                                  "<b style='color:%2'>%3</b> · %4</p><table>")
                       .arg(notification.value("title").toString().toHtmlEscaped(),
                            NotificationTexts::levelColor(level).name(),
                            NotificationTexts::nameOf(NotificationTexts::levels(), level),
                            NotificationTexts::nameOf(NotificationTexts::categories(),
                                                      notification.value("category").toString()));

    const int count = notification.value("count").toInt();
    html += tableRow(QStringLiteral("Источник"), sourceText(notification.value("source").toString()));
    if (count > 1)
    {
        html += tableRow(QStringLiteral("Событий"), QString::number(count));
        html += tableRow(QStringLiteral("Первое"), timeText(notification.value("first_at")));
        html += tableRow(QStringLiteral("Последнее"), timeText(notification.value("last_at")));
    }
    else
        html += tableRow(QStringLiteral("Время"), timeText(notification.value("last_at")));

    QStringList servers;
    for (const QJsonValue& server : notification.value("servers").toArray())
        servers.append(server.toString());
    html += tableRow(servers.size() > 1 ? QStringLiteral("Серверы") : QStringLiteral("Сервер"), servers.join(", "));
    if (level == "critical")
        html += tableRow(QStringLiteral("Подтверждение"), notification.value("acknowledged").toBool()
                                                              ? QStringLiteral("подтверждено")
                                                              : QStringLiteral("ожидается"));
    html += tableRow(QStringLiteral("Идентификатор"), notification.value("id").toString());

    if (notification.value("event_type") == "digest")
    {
        const QJsonObject summary = notification.value("details").toObject();
        html += tableRow(QStringLiteral("Период"), timeText(summary.value("from")) + QStringLiteral(" — ")
                                                       + timeText(summary.value("to")));
        html += tableRow(QStringLiteral("Всего"), QString::number(summary.value("total").toInt()));
        html += tableRow(QStringLiteral("Не прочитано"), QString::number(summary.value("unread").toInt()));
        const auto addCounts = [&](const char* key, const NotificationTexts::Names& names)
        {
            const QJsonObject counts = summary.value(QLatin1String(key)).toObject();
            for (const auto& name : names)
                html += tableRow(name.second, QString::number(counts.value(name.first).toInt()));
        };
        addCounts("levels", NotificationTexts::levels());
        addCounts("categories", NotificationTexts::categories());
    }
    html += QStringLiteral("</table>");

    const QJsonArray events = notification.value("events").toArray();
    if (!events.isEmpty())
        html += events.size() < count ? QStringLiteral("<h4>События (последние %1)</h4>").arg(events.size())
                                      : QStringLiteral("<h4>События</h4>");
    for (const QJsonValue& value : events)
    {
        const QJsonObject event = value.toObject();
        QStringList head = {timeText(event.value("occurred_at")), event.value("title").toString()};
        if (!event.value("server").toString().isEmpty())
            head.append(event.value("server").toString());
        html += QStringLiteral("<p style='margin:10px 0 2px 0'><b>%1</b></p><table>")
                    .arg(head.join(QStringLiteral(" · ")).toHtmlEscaped());
        html += tableRow(QStringLiteral("IP-адрес"), event.value("ip").toString());
        const QJsonObject details = event.value("details").toObject();
        for (auto it = details.begin(); it != details.end(); ++it)
            html += tableRow(detailName(it.key()), detailValue(it.value()));
        html += QStringLiteral("</table>");
    }
    detailsText_->setHtml(html);
    updateButtons();
}

void NotificationsView::loadDeliveries()
{
    const QString id = selectedId();
    api_->request(
        "GET", kPath + '/' + id + QStringLiteral("/deliveries"),
        [this, id](const ApiClient::Response& response)
        {
            if (selectedId() != id)
                return;
            if (!response.ok)
            {
                detailsText_->setPlainText(response.error);
                return;
            }
            static const QHash<QString, QString> states = {
                {"pending", QStringLiteral("ожидает показа")},
                {"delivered", QStringLiteral("показано")},
                {"failed", QStringLiteral("не доставлено")},
                {"expired", QStringLiteral("срок истёк, программа не была запущена")},
                {"suppressed", QStringLiteral("не показано: период тишины")}};
            QString html = QStringLiteral("<h3>История доставки</h3>");
            for (const QJsonValue& value : response.object.value("deliveries").toArray())
            {
                const QJsonObject item = value.toObject();
                const QString push = item.value("push").toString();
                html += QStringLiteral("<p style='margin:10px 0 2px 0'><b>%1</b></p><table>")
                            .arg(item.value("username").toString().toHtmlEscaped());
                html += tableRow(QStringLiteral("Push"), push.isEmpty() ? QStringLiteral("не отправлялся")
                                                                        : states.value(push, push));
                if (!push.isEmpty())
                    html += tableRow(QStringLiteral("Попыток"), QString::number(item.value("attempts").toInt()));
                html += tableRow(QStringLiteral("Показано"), timeText(item.value("delivered_at")));
                html += tableRow(QStringLiteral("Прочитано"), timeText(item.value("read_at")));
                html += tableRow(QStringLiteral("Подтверждено"), timeText(item.value("acknowledged_at")));
                html += QStringLiteral("</table>");
            }
            details_.insert("history", true);  // the next refresh shows the details again
            detailsText_->setHtml(html);
        });
}

void NotificationsView::change(const QString& action, const QString& id)
{
    const QString path = id.isEmpty() ? kPath + '/' + action : kPath + '/' + id + '/' + action;
    api_->request("POST", path, [this](const ApiClient::Response& response)
                  {
                      if (!response.ok)
                      {
                          statusLabel_->setText(response.error);
                          return;
                      }
                      emit notificationsChanged();
                      reload();
                  });
}

void NotificationsView::loadServers()
{
    api_->request("GET", kPath + QStringLiteral("/preferences"), [this](const ApiClient::Response& response)
                  {
                      if (!response.ok)
                          return;
                      const QJsonObject available = response.object.value("available").toObject();
                      for (const QJsonValue& value : available.value("servers").toArray())
                          serverFilter_->addItem(value.toObject().value("name").toString(),
                                                 value.toObject().value("id").toString());
                      // Do not offer categories this role never receives.
                      const QJsonArray categories = available.value("categories").toArray();
                      for (int i = categoryFilter_->count() - 1; i > 0; --i)
                          if (!categories.contains(categoryFilter_->itemData(i).toString()))
                              categoryFilter_->removeItem(i);
                  });
}

void NotificationsView::updateButtons()
{
    const int index = list_->currentRow();
    const QJsonObject item = index >= 0 && index < items_.size() ? items_.at(index).toObject() : details_;
    const bool selected = !item.value("id").toString().isEmpty();
    readButton_->setEnabled(selected && !item.value("read").toBool());
    acknowledgeButton_->setEnabled(selected && item.value("level") == "critical"
                                   && !item.value("acknowledged").toBool());
    historyButton_->setEnabled(selected);
    readAllButton_->setEnabled(!items_.isEmpty());
}
