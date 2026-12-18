
#include "notificationsview.h"

#include <QAbstractItemView>
#include <QColor>
#include <QCryptographicHash>
#include <QDateTime>
#include <QFont>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QLabel>
#include <QLayoutItem>
#include <QListWidget>
#include <QListWidgetItem>
#include <QMessageBox>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QPushButton>
#include <QStyle>
#include <QStringList>
#include <QSslCertificate>
#include <QSslConfiguration>
#include <QSslError>
#include <QUrl>
#include <QVBoxLayout>

#include <utility>

namespace
{

constexpr int kRequestTimeoutMs = 15000;

QString normalizedFingerprint(QString fingerprint)
{
    fingerprint.remove(':');
    fingerprint.remove(' ');
    fingerprint.remove('\n');
    fingerprint.remove('\r');

    return fingerprint.toUpper();
}

QString certificateFingerprint(const QSslCertificate& certificate)
{
    return QString::fromLatin1(
               certificate.digest(QCryptographicHash::Sha256).toHex())
        .toUpper();
}

bool replyCertificateMatches(
    QNetworkReply* reply,
    const QString& expectedFingerprint)
{
    if (!reply || expectedFingerprint.isEmpty())
        return false;

    const QSslConfiguration ssl = reply->sslConfiguration();

    const QList<QSslCertificate> chain =
        ssl.peerCertificateChain();

    QSslCertificate leaf;

    if (!chain.isEmpty())
        leaf = chain.first();
    else
        leaf = ssl.peerCertificate();

    return !leaf.isNull() &&
           certificateFingerprint(leaf) == expectedFingerprint;
}

void configureCertificatePinning(
    QNetworkReply* reply,
    const QString& expectedFingerprint,
    QObject* context)
{
    if (!reply || expectedFingerprint.isEmpty())
        return;

    QObject::connect(
        reply,
        &QNetworkReply::encrypted,
        context,
        [reply, expectedFingerprint]()
        {
            if (!replyCertificateMatches(reply, expectedFingerprint))
            {
                qCritical()
                << "[NotificationsView] Certificate fingerprint mismatch.";

                reply->abort();
            }
        });

    QObject::connect(
        reply,
        &QNetworkReply::sslErrors,
        context,
        [reply, expectedFingerprint](const QList<QSslError>& errors)
        {
            if (replyCertificateMatches(reply, expectedFingerprint))
                reply->ignoreSslErrors(errors);
            else
                reply->abort();
        });
}

QString eventTypeLabel(const QString& eventType)
{
    if (eventType == "login_success")
        return QStringLiteral("Успешный вход");

    if (eventType == "login_failed")
        return QStringLiteral("Неудачная попытка входа");

    if (eventType == "user_created")
        return QStringLiteral("Создан новый пользователь");

    if (eventType == "user_deleted")
        return QStringLiteral("Удалён пользователь");

    if (eventType == "user_modified")
        return QStringLiteral("Изменена учётная запись");

    if (eventType == "ssh_key_added")
        return QStringLiteral("Добавлен SSH-ключ");

    if (eventType == "ssh_key_removed")
        return QStringLiteral("Удалён SSH-ключ");

    if (eventType.isEmpty())
        return QStringLiteral("Системное событие");

    QString label = eventType;
    label.replace('_', ' ');

    return label;
}

QString eventDescription(const QString& eventType)
{
    if (eventType == "login_success")
        return QStringLiteral("Пользователь успешно вошёл в систему.");

    if (eventType == "login_failed")
        return QStringLiteral("Система зарегистрировала неудачную попытку входа.");

    if (eventType == "user_created")
        return QStringLiteral("На сервере обнаружена новая учётная запись пользователя.");

    if (eventType == "user_deleted")
        return QStringLiteral("На сервере обнаружено удаление учётной записи пользователя.");

    if (eventType == "user_modified")
        return QStringLiteral("На сервере обнаружено изменение учётной записи пользователя.");

    if (eventType == "ssh_key_added")
        return QStringLiteral("На сервере обнаружено добавление SSH-ключа.");

    if (eventType == "ssh_key_removed")
        return QStringLiteral("На сервере обнаружено удаление SSH-ключа.");

    return QStringLiteral("Получено новое системное событие.");
}

bool isSuccessfulLogin(const QString& eventType)
{
    return eventType == "login_success";
}

bool isFailedLogin(const QString& eventType)
{
    return eventType == "login_failed";
}

QString firstNonEmptyString(
    const QJsonObject& object,
    const QStringList& keys)
{
    for (const QString& key : keys)
    {
        const QJsonValue value = object.value(key);

        if (value.isString() &&
            !value.toString().trimmed().isEmpty())
        {
            return value.toString().trimmed();
        }

        if (value.isDouble())
            return QString::number(value.toDouble());
    }

    return {};
}

QString valueOrMissing(const QString& value)
{
    return value.trimmed().isEmpty()
    ? QStringLiteral("Не указано")
    : value.trimmed();
}

QString usernameFromNotification(const QJsonObject& item)
{
    const QJsonObject details =
        item.value("details").toObject();

    const QJsonObject user =
        details.value("user").toObject();

    QString username = firstNonEmptyString(
        user,
        {"username", "login", "display_name"});

    if (username.isEmpty())
    {
        username = firstNonEmptyString(
            details,
            {
                "username",
                "username_attempted",
                "attempted_username"
            });
    }

    if (username.isEmpty())
        username = item.value("username_attempted").toString();

    return username;
}

QString readableMessage(const QJsonObject& item)
{
    const QString eventType =
        item.value("event_type").toString();

    const QString standardDescription =
        eventDescription(eventType);

    const QString message =
        item.value("message").toString().trimmed();

    // Для известных событий используем короткое описание.
    // Длинное техническое сообщение API отображается отдельно
    // только в том случае, если тип события неизвестен.
    if (eventType == "login_success" ||
        eventType == "login_failed" ||
        eventType == "user_created" ||
        eventType == "user_deleted" ||
        eventType == "user_modified" ||
        eventType == "ssh_key_added" ||
        eventType == "ssh_key_removed")
    {
        return standardDescription;
    }

    if (message.isEmpty())
        return standardDescription;

    QJsonParseError error;

    const QJsonDocument embedded =
        QJsonDocument::fromJson(message.toUtf8(), &error);

    if (error.error == QJsonParseError::NoError &&
        embedded.isObject())
    {
        const QJsonObject object = embedded.object();

        const QString extracted = firstNonEmptyString(
            object,
            {"message", "description", "detail", "reason"});

        if (!extracted.isEmpty())
            return extracted;

        return standardDescription;
    }

    return message;
}

QString notificationTime(const QJsonObject& item)
{
    const QString createdAt =
        item.value("created_at").toString();

    const QDateTime timestamp =
        QDateTime::fromString(createdAt, Qt::ISODate);

    if (timestamp.isValid())
    {
        return timestamp.toLocalTime().toString(
            "dd.MM.yyyy HH:mm:ss");
    }

    return valueOrMissing(createdAt);
}

QString notificationServerName(const QJsonObject& details)
{
    QString serverName = firstNonEmptyString(
        details,
        {
            "server_name",
            "server",
            "hostname"
        });

    if (!serverName.isEmpty())
        return serverName;

    const QJsonObject server =
        details.value("server").toObject();

    return firstNonEmptyString(
        server,
        {
            "name",
            "hostname"
        });
}

QString notificationDataCenter(const QJsonObject& details)
{
    QString value = firstNonEmptyString(
        details,
        {
            "data_center",
            "data_center_name",
            "datacenter",
            "datacenter_name"
        });

    if (!value.isEmpty())
        return value;

    const QJsonObject dataCenter =
        details.value("data_center").toObject();

    return firstNonEmptyString(
        dataCenter,
        {
            "name"
        });
}

QString notificationNetworkZone(const QJsonObject& details)
{
    QString value = firstNonEmptyString(
        details,
        {
            "network_zone",
            "network_zone_name",
            "zone_name"
        });

    if (!value.isEmpty())
        return value;

    const QJsonObject networkZone =
        details.value("network_zone").toObject();

    return firstNonEmptyString(
        networkZone,
        {
            "name"
        });
}

QString notificationServerGroup(const QJsonObject& details)
{
    QString value = firstNonEmptyString(
        details,
        {
            "server_group",
            "server_group_name",
            "group_name"
        });

    if (!value.isEmpty())
        return value;

    const QJsonObject serverGroup =
        details.value("server_group").toObject();

    return firstNonEmptyString(
        serverGroup,
        {
            "name"
        });
}

QString notificationSource(const QJsonObject& item)
{
    const QJsonObject details =
        item.value("details").toObject();

    QString source = firstNonEmptyString(
        details,
        {
            "source",
            "service",
            "application"
        });

    if (source.isEmpty())
    {
        const QString eventType =
            item.value("event_type").toString();

        if (eventType == "user_created" ||
            eventType == "user_deleted" ||
            eventType == "user_modified" ||
            eventType == "ssh_key_added" ||
            eventType == "ssh_key_removed")
        {
            source = QStringLiteral("Agent");
        }
    }

    if (source.compare("agent", Qt::CaseInsensitive) == 0)
        return QStringLiteral("Agent");

    if (source.compare("central", Qt::CaseInsensitive) == 0)
        return QStringLiteral("Central");

    return valueOrMissing(source);
}

} // namespace

// ==================================================
// CONSTRUCTOR
// ==================================================

NotificationsView::NotificationsView(
    QString apiBaseUrl,
    QString token,
    QString trustedCertificateFingerprint,
    QWidget* parent)
    : QDialog(parent),
    apiBaseUrl_(std::move(apiBaseUrl)),
    token_(std::move(token)),
    trustedCertificateFingerprint_(
        normalizedFingerprint(
            std::move(trustedCertificateFingerprint)))
{
    while (apiBaseUrl_.endsWith('/'))
        apiBaseUrl_.chop(1);

    setWindowTitle(
        QStringLiteral("ServerGuard — Уведомления и события"));

    resize(900, 600);
    setMinimumSize(780, 500);

    setObjectName(QStringLiteral("notificationsView"));

    setStyleSheet(QStringLiteral(R"(
        QDialog#notificationsView {
            background: #F2F1EC;
            color: #252421;
        }

        QLabel {
            color: #252421;
        }

        QLabel#notificationsStatus {
            background: #FFFFFF;
            border: 1px solid #E5E1D8;
            border-left: 4px solid #D66C35;
            border-radius: 7px;
            padding: 11px 14px;
            color: #514E48;
            font-weight: 600;
        }

        QListWidget {
            background: #FFFFFF;
            border: 1px solid #E5E1D8;
            border-radius: 9px;
            padding: 7px;
            outline: none;
        }

        QListWidget::item {
            border: 1px solid #E5E1D8;
            border-radius: 7px;
            padding: 10px 9px;
            margin: 3px 1px;
            color: #252421;
        }

        QListWidget::item:selected {
            border: 1px solid #D66C35;
            background: #F8EDE5;
            color: #252421;
        }

        QListWidget::item:hover {
            border-color: #D6A17F;
        }

        QWidget#notificationDetailsPanel {
            background: #FFFFFF;
            border: 1px solid #E5E1D8;
            border-radius: 9px;
        }

        QLabel#notificationDetailsTitle {
            font-size: 16px;
            font-weight: 700;
            padding: 5px 2px;
        }

        QLabel#notificationDetailsSubtitle {
            color: #77736C;
            padding: 2px;
        }

        QWidget#notificationDetailsFields {
            background: #FAF9F6;
            border: 1px solid #E5E1D8;
            border-radius: 8px;
        }

        QLabel#notificationFieldTitle {
            color: #77736C;
            font-size: 10px;
            font-weight: 700;
            padding: 5px 2px;
        }

        QLabel#notificationFieldValue {
            color: #252421;
            font-size: 12px;
            font-weight: 600;
            padding: 5px 2px;
        }

        QPushButton {
            background: #FFFFFF;
            color: #252421;
            border: 1px solid #DEDAD1;
            border-radius: 7px;
            padding: 9px 15px;
            min-height: 18px;
            font-weight: 600;
        }

        QPushButton:hover {
            background: #F8EDE5;
            border-color: #D66C35;
        }

        QPushButton:pressed {
            background: #F0D8C8;
        }

        QPushButton:disabled {
            color: #A7A39B;
            background: #EEECE6;
            border-color: #E5E1D8;
        }

        QPushButton#notificationsRefreshButton {
            background: #242321;
            color: #FFFFFF;
            border-color: #242321;
        }

        QPushButton#notificationsRefreshButton:hover {
            background: #3A3834;
        }

        QPushButton#notificationsMarkButton {
            background: #D66C35;
            color: #FFFFFF;
            border-color: #D66C35;
        }

        QPushButton#notificationsMarkButton:hover {
            background: #BE5B2A;
            border-color: #BE5B2A;
        }
    )"));

    network_ = new QNetworkAccessManager(this);

    auto* mainLayout = new QVBoxLayout(this);
    mainLayout->setContentsMargins(16, 16, 16, 16);
    mainLayout->setSpacing(12);

    // STATUS

    statusLabel_ = new QLabel(
        QStringLiteral("Загрузка уведомлений..."),
        this);

    statusLabel_->setWordWrap(true);
    statusLabel_->setObjectName(
        QStringLiteral("notificationsStatus"));

    mainLayout->addWidget(statusLabel_);

    // CONTENT

    contentLayout_ = new QHBoxLayout();
    contentLayout_->setSpacing(12);

    // NOTIFICATION LIST

    list_ = new QListWidget(this);

    list_->setAlternatingRowColors(false);
    list_->setSpacing(3);
    list_->setUniformItemSizes(false);

    list_->setSelectionMode(
        QAbstractItemView::SingleSelection);

    list_->setWordWrap(true);
    list_->setMinimumWidth(300);

    contentLayout_->addWidget(list_, 2);

    // DETAILS PANEL

    detailsPanel_ = new QWidget(this);
    detailsPanel_->setObjectName(
        QStringLiteral("notificationDetailsPanel"));

    detailsPanel_->setMinimumWidth(350);

    auto* detailsLayout =
        new QVBoxLayout(detailsPanel_);

    detailsLayout->setContentsMargins(16, 16, 16, 16);
    detailsLayout->setSpacing(10);

    detailsTitle_ = new QLabel(
        QStringLiteral("Выберите уведомление"),
        detailsPanel_);

    detailsTitle_->setWordWrap(true);
    detailsTitle_->setObjectName(
        QStringLiteral("notificationDetailsTitle"));

    QFont titleFont = detailsTitle_->font();
    titleFont.setBold(true);
    titleFont.setPointSize(titleFont.pointSize() + 2);
    detailsTitle_->setFont(titleFont);

    detailsSubtitle_ = new QLabel(
        QStringLiteral("Подробная информация появится здесь."),
        detailsPanel_);

    detailsSubtitle_->setWordWrap(true);
    detailsSubtitle_->setObjectName(
        QStringLiteral("notificationDetailsSubtitle"));

    detailsFieldsWidget_ = new QWidget(detailsPanel_);
    detailsFieldsWidget_->setObjectName(
        QStringLiteral("notificationDetailsFields"));

    detailsFormLayout_ = new QFormLayout(detailsFieldsWidget_);
    detailsFormLayout_->setContentsMargins(14, 12, 14, 12);
    detailsFormLayout_->setHorizontalSpacing(12);
    detailsFormLayout_->setVerticalSpacing(8);
    detailsFormLayout_->setLabelAlignment(Qt::AlignLeft);
    detailsFormLayout_->setFormAlignment(Qt::AlignTop);

    detailsFormLayout_->setFieldGrowthPolicy(
        QFormLayout::AllNonFixedFieldsGrow);

    detailsLayout->addWidget(detailsTitle_);
    detailsLayout->addWidget(detailsSubtitle_);
    detailsLayout->addWidget(detailsFieldsWidget_, 1);

    detailsPanel_->setVisible(false);

    contentLayout_->addWidget(detailsPanel_, 3);

    mainLayout->addLayout(contentLayout_, 1);

    // BUTTONS

    auto* buttonRow = new QHBoxLayout();

    refreshButton_ = new QPushButton(
        QStringLiteral("Обновить"),
        this);

    markReadButton_ = new QPushButton(
        QStringLiteral("Отметить прочитанным"),
        this);

    markAllReadButton_ = new QPushButton(
        QStringLiteral("Прочитать все"),
        this);

    closeButton_ = new QPushButton(
        QStringLiteral("Закрыть"),
        this);

    refreshButton_->setObjectName(
        QStringLiteral("notificationsRefreshButton"));

    markReadButton_->setObjectName(
        QStringLiteral("notificationsMarkButton"));

    markAllReadButton_->setObjectName(
        QStringLiteral("notificationsMarkButton"));

    buttonRow->addWidget(refreshButton_);
    buttonRow->addWidget(markReadButton_);
    buttonRow->addWidget(markAllReadButton_);

    buttonRow->addStretch(1);

    buttonRow->addWidget(closeButton_);

    mainLayout->addLayout(buttonRow);

    // CONNECTIONS

    connect(
        refreshButton_,
        &QPushButton::clicked,
        this,
        &NotificationsView::reload);

    connect(
        markReadButton_,
        &QPushButton::clicked,
        this,
        &NotificationsView::markSelectedRead);

    connect(
        markAllReadButton_,
        &QPushButton::clicked,
        this,
        &NotificationsView::markAllRead);

    connect(
        closeButton_,
        &QPushButton::clicked,
        this,
        &QDialog::close);

    connect(
        list_,
        &QListWidget::currentItemChanged,
        this,
        [this](QListWidgetItem* current, QListWidgetItem*)
        {
            markReadButton_->setEnabled(
                current != nullptr);

            if (current)
                showSelectedDetails();
            else
                hideDetails();
        });

    markReadButton_->setEnabled(false);

    reload();
}

// ==================================================
// CLEAR DETAILS
// ==================================================

void NotificationsView::clearDetails()
{
    if (!detailsFormLayout_)
        return;

    while (QLayoutItem* item = detailsFormLayout_->takeAt(0))
    {
        if (QWidget* widget = item->widget())
            delete widget;

        delete item;
    }
}

// ==================================================
// ADD DETAIL ROW
// ==================================================

void NotificationsView::addDetailRow(
    const QString& title,
    const QString& value)
{
    if (!detailsFormLayout_)
        return;

    auto* titleLabel = new QLabel(title, detailsFieldsWidget_);
    titleLabel->setObjectName(
        QStringLiteral("notificationFieldTitle"));

    titleLabel->setWordWrap(true);
    titleLabel->setAlignment(Qt::AlignLeft | Qt::AlignVCenter);

    auto* valueLabel = new QLabel(
        valueOrMissing(value),
        detailsFieldsWidget_);

    valueLabel->setObjectName(
        QStringLiteral("notificationFieldValue"));

    valueLabel->setWordWrap(true);
    valueLabel->setTextInteractionFlags(
        Qt::TextSelectableByMouse);

    valueLabel->setAlignment(
        Qt::AlignLeft | Qt::AlignVCenter);

    detailsFormLayout_->addRow(titleLabel, valueLabel);
}

// ==================================================
// HIDE DETAILS
// ==================================================

void NotificationsView::hideDetails()
{
    if (!expanded_)
    {
        if (detailsPanel_)
            detailsPanel_->setVisible(false);

        return;
    }

    detailsPanel_->setVisible(false);

    expanded_ = false;

    resize(850, 560);
    setMinimumSize(760, 480);
}

// ==================================================
// GET REQUEST
// ==================================================

void NotificationsView::sendGet(
    const QString& path,
    const std::function<void(const QJsonDocument&)>& onDone)
{
    QUrl url(apiBaseUrl_ + path);

    QNetworkRequest request(url);

    request.setRawHeader(
        "Authorization",
        "Bearer " + token_.toUtf8());

    request.setHeader(
        QNetworkRequest::ContentTypeHeader,
        QStringLiteral("application/json"));

    request.setTransferTimeout(kRequestTimeoutMs);

    QNetworkReply* reply = network_->get(request);

    configureCertificatePinning(
        reply,
        trustedCertificateFingerprint_,
        this);

    connect(
        reply,
        &QNetworkReply::finished,
        this,
        [reply, onDone]()
        {
            const QByteArray body = reply->readAll();

            const QNetworkReply::NetworkError error =
                reply->error();

            const QString errorText =
                reply->errorString();

            const int httpStatus =
                reply->attribute(
                         QNetworkRequest::HttpStatusCodeAttribute)
                    .toInt();

            reply->deleteLater();

            if (error != QNetworkReply::NoError)
            {
                qWarning()
                << "[NotificationsView] GET failed:"
                << httpStatus
                << errorText;

                onDone(QJsonDocument());
                return;
            }

            QJsonParseError parseError;

            const QJsonDocument document =
                QJsonDocument::fromJson(
                    body,
                    &parseError);

            if (parseError.error != QJsonParseError::NoError)
            {
                qWarning()
                << "[NotificationsView] Invalid JSON:"
                << parseError.errorString();

                onDone(QJsonDocument());
                return;
            }

            onDone(document);
        });
}

// ==================================================
// POST REQUEST
// ==================================================

void NotificationsView::sendPost(
    const QString& path,
    const std::function<void(bool)>& onDone)
{
    QUrl url(apiBaseUrl_ + path);

    QNetworkRequest request(url);

    request.setRawHeader(
        "Authorization",
        "Bearer " + token_.toUtf8());

    request.setHeader(
        QNetworkRequest::ContentTypeHeader,
        QStringLiteral("application/json"));

    request.setTransferTimeout(kRequestTimeoutMs);

    QNetworkReply* reply =
        network_->post(request, QByteArray());

    configureCertificatePinning(
        reply,
        trustedCertificateFingerprint_,
        this);

    connect(
        reply,
        &QNetworkReply::finished,
        this,
        [reply, onDone]()
        {
            const QByteArray body = reply->readAll();

            const QNetworkReply::NetworkError error =
                reply->error();

            const QString errorText =
                reply->errorString();

            const int httpStatus =
                reply->attribute(
                         QNetworkRequest::HttpStatusCodeAttribute)
                    .toInt();

            reply->deleteLater();

            if (error != QNetworkReply::NoError)
            {
                qWarning()
                << "[NotificationsView] POST failed:"
                << httpStatus
                << errorText
                << "Body:"
                << body;

                onDone(false);
                return;
            }

            QJsonParseError parseError;

            const QJsonDocument document =
                QJsonDocument::fromJson(
                    body,
                    &parseError);

            if (parseError.error != QJsonParseError::NoError ||
                !document.isObject() ||
                !document.object().value("success").toBool())
            {
                qWarning()
                << "[NotificationsView] API did not confirm POST:"
                << body;

                onDone(false);
                return;
            }

            onDone(true);
        });
}

// ==================================================
// RELOAD
// ==================================================

void NotificationsView::reload()
{
    statusLabel_->setText(
        QStringLiteral("Загрузка уведомлений..."));

    refreshButton_->setEnabled(false);

    sendGet(
        "/api/v1/admin/notifications?limit=100",
        [this](const QJsonDocument& document)
        {
            refreshButton_->setEnabled(true);
            populate(document);
        });
}

// ==================================================
// POPULATE
// ==================================================

void NotificationsView::populate(
    const QJsonDocument& document)
{
    list_->clear();

    if (!document.isObject() ||
        !document.object().value(
                              QStringLiteral("success")).toBool())
    {
        statusLabel_->setText(
            QStringLiteral(
                "Не удалось загрузить уведомления. "
                "Проверь подключение и права Super Administrator."));

        markReadButton_->setEnabled(false);
        markAllReadButton_->setEnabled(false);

        hideDetails();
        return;
    }

    const QJsonArray notifications =
        document.object().value(
                             QStringLiteral("notifications")).toArray();

    int unreadCount = 0;

    for (const QJsonValue& value : notifications)
    {
        if (!value.isObject())
            continue;

        const QJsonObject item = value.toObject();

        const bool isRead =
            item.value("is_read").toBool();

        if (!isRead)
            ++unreadCount;

        const QString eventType =
            item.value("event_type").toString();

        const QString createdAt =
            notificationTime(item);

        const QString username =
            usernameFromNotification(item);

        QString label =
            QStringLiteral("%1\n%2")
                .arg(eventTypeLabel(eventType), createdAt);

        if (!username.isEmpty())
        {
            label += QStringLiteral("\nUsername: %1")
            .arg(username);
        }

        auto* widgetItem =
            new QListWidgetItem(label, list_);

        widgetItem->setData(
            Qt::UserRole,
            item.value("public_id").toString());

        widgetItem->setData(
            Qt::UserRole + 1,
            QJsonDocument(item).toJson(
                QJsonDocument::Compact));

        QFont font = widgetItem->font();
        font.setBold(!isRead);
        widgetItem->setFont(font);

        if (isSuccessfulLogin(eventType))
        {
            widgetItem->setIcon(
                style()->standardIcon(
                    QStyle::SP_DialogApplyButton));

            widgetItem->setBackground(
                isRead
                    ? QColor("#F5F8F3")
                    : QColor("#EAF3E7"));

            widgetItem->setForeground(
                QColor("#285B32"));
        }
        else if (isFailedLogin(eventType))
        {
            widgetItem->setIcon(
                style()->standardIcon(
                    QStyle::SP_MessageBoxWarning));

            widgetItem->setBackground(
                isRead
                    ? QColor("#FBF3F1")
                    : QColor("#F8E8E4"));

            widgetItem->setForeground(
                QColor("#9B352B"));
        }
        else
        {
            widgetItem->setIcon(
                style()->standardIcon(
                    QStyle::SP_MessageBoxInformation));

            widgetItem->setBackground(
                isRead
                    ? QColor("#F8F6F0")
                    : QColor("#F5F0E3"));

            widgetItem->setForeground(
                QColor("#76551D"));
        }

        widgetItem->setToolTip(
            QStringLiteral(
                "Выберите уведомление для просмотра подробностей"));
    }

    statusLabel_->setText(
        QStringLiteral(
            "Всего событий: %1     •     Непрочитанных: %2")
            .arg(list_->count())
            .arg(unreadCount));

    markReadButton_->setEnabled(
        list_->currentItem() != nullptr);

    markAllReadButton_->setEnabled(
        unreadCount > 0);

    if (list_->count() == 0)
        hideDetails();
}

// ==================================================
// SHOW SELECTED DETAILS
// ==================================================

void NotificationsView::showSelectedDetails()
{
    QListWidgetItem* current =
        list_->currentItem();

    if (!current)
        return;

    const QByteArray json =
        current->data(Qt::UserRole + 1).toByteArray();

    QJsonParseError parseError;

    const QJsonDocument document =
        QJsonDocument::fromJson(
            json,
            &parseError);

    if (parseError.error != QJsonParseError::NoError ||
        !document.isObject())
    {
        QMessageBox::warning(
            this,
            QStringLiteral("Уведомление"),
            QStringLiteral(
                "Не удалось прочитать подробности уведомления."));

        return;
    }

    const QJsonObject item = document.object();

    const QString selectedEventType =
        item.value("event_type").toString();

    const QString username =
        usernameFromNotification(item);

    const QJsonObject details =
        item.value("details").toObject();

    const QJsonObject user =
        details.value("user").toObject();

    const QString displayName =
        firstNonEmptyString(
            user,
            {
                "display_name",
                "full_name"
            });

    const QString reason =
        firstNonEmptyString(
            details,
            {
                "reason",
                "failure_reason"
            });

    const QString serverName =
        notificationServerName(details);

    const QString dataCenter =
        notificationDataCenter(details);

    const QString networkZone =
        notificationNetworkZone(details);

    const QString serverGroup =
        notificationServerGroup(details);

    const QString ipAddress =
        item.value("ip_address").toString().trimmed();

    const QString source =
        notificationSource(item);

    detailsTitle_->setText(
        eventTypeLabel(selectedEventType));

    if (isSuccessfulLogin(selectedEventType))
    {
        detailsTitle_->setStyleSheet(
            QStringLiteral("color: #28733A;"));
    }
    else if (isFailedLogin(selectedEventType))
    {
        detailsTitle_->setStyleSheet(
            QStringLiteral("color: #B33A30;"));
    }
    else
    {
        detailsTitle_->setStyleSheet(
            QStringLiteral("color: #9A6A20;"));
    }

    detailsSubtitle_->setText(
        readableMessage(item));

    clearDetails();

    // Основная информация о событии.

    addDetailRow(
        QStringLiteral("Username"),
        username);

    addDetailRow(
        QStringLiteral("Server"),
        serverName);

    addDetailRow(
        QStringLiteral("Data Center"),
        dataCenter);

    addDetailRow(
        QStringLiteral("Network Zone"),
        networkZone);

    addDetailRow(
        QStringLiteral("Server Group"),
        serverGroup);

    addDetailRow(
        QStringLiteral("Time"),
        notificationTime(item));

    addDetailRow(
        QStringLiteral("IP Address"),
        ipAddress);

    addDetailRow(
        QStringLiteral("Source"),
        source);

    // Дополнительные поля отображаются только при наличии данных.

    if (!displayName.isEmpty() &&
        displayName != username)
    {
        addDetailRow(
            QStringLiteral("Display Name"),
            displayName);
    }

    if (!reason.isEmpty())
    {
        addDetailRow(
            QStringLiteral("Reason"),
            reason);
    }

    // Expand window on first selection.

    if (!expanded_)
    {
        expanded_ = true;

        detailsPanel_->setVisible(true);

        setMinimumSize(950, 550);
        resize(1250, 720);
    }
}

// ==================================================
// MARK SELECTED READ
// ==================================================

void NotificationsView::markSelectedRead()
{
    QListWidgetItem* current =
        list_->currentItem();

    if (!current)
        return;

    const QString publicId =
        current->data(Qt::UserRole).toString();

    if (publicId.isEmpty())
        return;

    markReadButton_->setEnabled(false);

    sendPost(
        "/api/v1/admin/notifications/" +
            publicId + "/read",
        [this](bool ok)
        {
            if (!ok)
            {
                QMessageBox::warning(
                    this,
                    QStringLiteral("Messages"),
                    QStringLiteral(
                        "Не удалось отметить уведомление прочитанным."));

                markReadButton_->setEnabled(
                    list_->currentItem() != nullptr);

                return;
            }

            emit notificationsChanged();
            reload();
        });
}

// ==================================================
// MARK ALL READ
// ==================================================

void NotificationsView::markAllRead()
{
    markAllReadButton_->setEnabled(false);

    sendPost(
        "/api/v1/admin/notifications/read-all",
        [this](bool ok)
        {
            if (!ok)
            {
                QMessageBox::warning(
                    this,
                    QStringLiteral("Messages"),
                    QStringLiteral(
                        "Не удалось отметить уведомления прочитанными."));

                markAllReadButton_->setEnabled(true);
                return;
            }

            emit notificationsChanged();
            reload();
        });
}
