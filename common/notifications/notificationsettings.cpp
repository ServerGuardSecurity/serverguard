#include "notificationsettings.h"

#include "common/apiclient.h"
#include "notificationtexts.h"

#include <QCheckBox>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QGridLayout>
#include <QGroupBox>
#include <QJsonArray>
#include <QLabel>
#include <QListWidget>
#include <QMessageBox>
#include <QPointer>
#include <QPushButton>
#include <QScrollArea>
#include <QSpinBox>
#include <QTabWidget>
#include <QTimeEdit>
#include <QTimeZone>
#include <QVBoxLayout>

namespace
{

const QString kTime = QStringLiteral("HH:mm");

using Boxes = QList<QPair<QString, QCheckBox*>>;

QJsonArray checkedKeys(const Boxes& boxes)
{
    QJsonArray keys;
    for (const auto& box : boxes)
        if (box.second->isChecked())
            keys.append(box.first);
    return keys;
}

QTimeEdit* timeEdit(const QJsonValue& value)
{
    auto* edit = new QTimeEdit(QTime::fromString(value.toString(), kTime));
    edit->setDisplayFormat(kTime);
    return edit;
}

QSpinBox* spinBox(int minimum, int maximum, const QJsonValue& value, const QString& suffix)
{
    auto* box = new QSpinBox;
    box->setRange(minimum, maximum);
    box->setValue(value.toInt());
    box->setSuffix(suffix);
    return box;
}

QWidget* scrollable(QWidget* page)
{
    page->setObjectName(QStringLiteral("settingsPage"));
    auto* area = new QScrollArea;
    area->setWidget(page);
    area->setWidgetResizable(true);
    area->setFrameShape(QFrame::NoFrame);
    return area;
}

} // namespace

void NotificationSettings::open(ApiClient* api, QWidget* parent)
{
    QPointer<QWidget> window(parent);
    api->request("GET", QStringLiteral("/api/v1/notifications/preferences"),
                 [api, window](const ApiClient::Response& response)
                 {
                     if (!window)
                         return;
                     if (!response.ok)
                     {
                         QMessageBox::warning(window, QStringLiteral("Настройки уведомлений"), response.error);
                         return;
                     }
                     auto* dialog = new NotificationSettings(api, response.object, window);
                     dialog->setAttribute(Qt::WA_DeleteOnClose);
                     dialog->setWindowModality(Qt::WindowModal);
                     dialog->show();
                 });
}

NotificationSettings::NotificationSettings(ApiClient* api, const QJsonObject& settings, QWidget* parent)
    : QDialog(parent),
    api_(api)
{
    setWindowTitle(QStringLiteral("Настройки уведомлений"));
    resize(620, 720);
    auto* layout = new QVBoxLayout(this);
    auto* tabs = new QTabWidget(this);
    tabs->setStyleSheet(QStringLiteral(
        "QTabWidget::pane { background: #F2F1EC; border: 1px solid #DEDAD1; }"
        "QTabBar::tab { color: #252421; background: #E9E6DD; padding: 8px 16px; }"
        "QTabBar::tab:selected { background: #FFFFFF; font-weight: 600; }"
        "QScrollArea, QWidget#settingsPage { background: #F2F1EC; }"
        "QGroupBox { color: #252421; font-weight: 600; border: 1px solid #DEDAD1; border-radius: 7px;"
        " margin-top: 10px; padding-top: 12px; }"
        "QGroupBox::title { subcontrol-origin: margin; left: 10px; }"
        "QSpinBox, QTimeEdit { background: #FFFFFF; color: #252421; padding: 4px; }"
        "QCheckBox:disabled, QLabel:disabled, QSpinBox:disabled, QTimeEdit:disabled { color: #A7A39B; }"));
    layout->addWidget(tabs, 1);

    addPersonalPage(tabs, settings);
    if (settings.value("can_edit_policy").toBool())
        addPolicyPage(tabs, settings.value("policy").toObject());

    auto* buttons = new QDialogButtonBox(this);
    buttons->addButton(QStringLiteral("Сохранить"), QDialogButtonBox::AcceptRole);
    buttons->addButton(QStringLiteral("Отмена"), QDialogButtonBox::RejectRole);
    layout->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::accepted, this, [this]() { save(); });
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::close);
}

void NotificationSettings::addPersonalPage(QTabWidget* tabs, const QJsonObject& settings)
{
    const QJsonObject current = settings.value("preferences").toObject();
    const QJsonObject available = settings.value("available").toObject();

    auto* page = new QWidget;
    auto* layout = new QVBoxLayout(page);

    if (settings.value("policy").toObject().value("mandatory_critical").toBool())
    {
        auto* note = new QLabel(QStringLiteral("Обязательные критические уведомления приходят всегда, "
                                               "даже если они выключены здесь или действует тишина."));
        note->setWordWrap(true);
        layout->addWidget(note);
    }

    // Delivery

    auto* delivery = new QGroupBox(QStringLiteral("Доставка"));
    auto* deliveryLayout = new QVBoxLayout(delivery);
    auto* inApp = new QCheckBox(QStringLiteral("Показывать в центре уведомлений"));
    inApp->setChecked(current.value("in_app").toBool());
    auto* push = new QCheckBox(QStringLiteral("Push: всплывающие сообщения Windows, пока программа запущена"));
    push->setChecked(current.value("push").toBool());
    deliveryLayout->addWidget(inApp);
    deliveryLayout->addWidget(push);
    layout->addWidget(delivery);

    // Categories and levels

    auto* categoriesBox = new QGroupBox(QStringLiteral("Категории"));
    auto* categoriesLayout = new QGridLayout(categoriesBox);
    Boxes categories;
    for (const auto& name : NotificationTexts::categories())
    {
        if (!available.value("categories").toArray().contains(name.first))
            continue;
        auto* box = new QCheckBox(name.second);
        box->setChecked(current.value("categories").toArray().contains(name.first));
        const int index = static_cast<int>(categories.size());
        categoriesLayout->addWidget(box, index / 2, index % 2);
        categories.append({name.first, box});
    }
    layout->addWidget(categoriesBox);

    auto* levelsBox = new QGroupBox(QStringLiteral("Важность"));
    auto* levelsLayout = new QGridLayout(levelsBox);
    Boxes levels;
    Boxes pushLevels;
    for (const auto& name : NotificationTexts::levels())
    {
        const int line = static_cast<int>(levels.size());
        auto* box = new QCheckBox(name.second);
        box->setChecked(current.value("levels").toArray().contains(name.first));
        auto* pushBox = new QCheckBox(QStringLiteral("с Push"));
        pushBox->setChecked(current.value("push_levels").toArray().contains(name.first));
        levelsLayout->addWidget(box, line, 0);
        levelsLayout->addWidget(pushBox, line, 1);
        // Push is possible only for what is received at all.
        const auto update = [box, pushBox, push]()
        {
            pushBox->setEnabled(box->isChecked() && push->isChecked());
        };
        connect(box, &QCheckBox::toggled, pushBox, update);
        connect(push, &QCheckBox::toggled, pushBox, update);
        update();
        levels.append({name.first, box});
        pushLevels.append({name.first, pushBox});
    }
    layout->addWidget(levelsBox);

    // Servers and groups

    auto* serversBox = new QGroupBox(QStringLiteral("Серверы и группы"));
    auto* serversLayout = new QVBoxLayout(serversBox);
    auto* allServers = new QCheckBox(QStringLiteral("Все доступные мне серверы"));
    allServers->setChecked(current.value("all_servers").toBool());
    auto* targets = new QListWidget;
    targets->setMinimumHeight(130);
    const auto addTargets = [&](const QString& key, const QString& prefix)
    {
        const QJsonArray chosen = current.value(key).toArray();
        for (const QJsonValue& value : available.value(key).toArray())
        {
            const QString id = value.toObject().value("id").toString();
            auto* item = new QListWidgetItem(prefix + value.toObject().value("name").toString(), targets);
            item->setFlags(Qt::ItemIsEnabled | Qt::ItemIsUserCheckable);
            item->setCheckState(chosen.contains(id) ? Qt::Checked : Qt::Unchecked);
            item->setData(Qt::UserRole, id);
            item->setData(Qt::UserRole + 1, key);
        }
    };
    addTargets(QStringLiteral("groups"), QStringLiteral("Группа: "));
    addTargets(QStringLiteral("servers"), QString());
    targets->setDisabled(allServers->isChecked());
    connect(allServers, &QCheckBox::toggled, targets, &QWidget::setDisabled);
    serversLayout->addWidget(allServers);
    serversLayout->addWidget(targets);
    layout->addWidget(serversBox);

    // Quiet hours and summaries

    auto* quiet = new QGroupBox(QStringLiteral("Тишина: не показывать Push"));
    quiet->setCheckable(true);
    quiet->setChecked(current.value("quiet").toBool());
    auto* quietLayout = new QFormLayout(quiet);
    QTimeEdit* quietFrom = timeEdit(current.value("quiet_from"));
    QTimeEdit* quietTo = timeEdit(current.value("quiet_to"));
    quietLayout->addRow(QStringLiteral("С"), quietFrom);
    quietLayout->addRow(QStringLiteral("До"), quietTo);
    layout->addWidget(quiet);

    auto* digestBox = new QGroupBox(QStringLiteral("Сводка"));
    auto* digestLayout = new QFormLayout(digestBox);
    auto* digest = new QComboBox;
    digest->addItem(QStringLiteral("Не присылать"), QStringLiteral("off"));
    digest->addItem(QStringLiteral("Каждый день"), QStringLiteral("daily"));
    digest->addItem(QStringLiteral("Через промежуток времени"), QStringLiteral("interval"));
    digest->setCurrentIndex(qMax(0, digest->findData(current.value("digest").toString())));
    QTimeEdit* digestTime = timeEdit(current.value("digest_time"));
    QSpinBox* digestHours = spinBox(1, 24, current.value("digest_hours"), QStringLiteral(" ч"));
    digestLayout->addRow(QStringLiteral("Присылать"), digest);
    digestLayout->addRow(QStringLiteral("Время"), digestTime);
    digestLayout->addRow(QStringLiteral("Промежуток"), digestHours);
    const auto updateDigest = [digest, digestTime, digestHours]()
    {
        digestTime->setEnabled(digest->currentData().toString() == "daily");
        digestHours->setEnabled(digest->currentData().toString() == "interval");
    };
    connect(digest, &QComboBox::currentIndexChanged, digestBox, updateDigest);
    updateDigest();
    layout->addWidget(digestBox);
    layout->addStretch(1);
    tabs->addTab(scrollable(page), QStringLiteral("Мои уведомления"));

    preferences_ = [=]()
    {
        QJsonArray servers;
        QJsonArray groups;
        for (int i = 0; i < targets->count(); ++i)
        {
            const QListWidgetItem* item = targets->item(i);
            if (item->checkState() != Qt::Checked)
                continue;
            QJsonArray& chosen = item->data(Qt::UserRole + 1).toString() == "groups" ? groups : servers;
            chosen.append(item->data(Qt::UserRole).toString());
        }
        return QJsonObject{
            {"in_app", inApp->isChecked()},
            {"push", push->isChecked()},
            {"categories", checkedKeys(categories)},
            {"levels", checkedKeys(levels)},
            {"push_levels", checkedKeys(pushLevels)},
            {"all_servers", allServers->isChecked()},
            {"servers", servers},
            {"groups", groups},
            {"quiet", quiet->isChecked()},
            {"quiet_from", quietFrom->time().toString(kTime)},
            {"quiet_to", quietTo->time().toString(kTime)},
            {"digest", digest->currentData().toString()},
            {"digest_time", digestTime->time().toString(kTime)},
            {"digest_hours", digestHours->value()},
            {"timezone", QString::fromUtf8(QTimeZone::systemTimeZoneId())}};
    };
}

void NotificationSettings::addPolicyPage(QTabWidget* tabs, const QJsonObject& policy)
{
    auto* page = new QWidget;
    auto* layout = new QVBoxLayout(page);

    auto* mandatory = new QGroupBox(QStringLiteral("Обязательные критические уведомления (их нельзя отключить)"));
    mandatory->setCheckable(true);
    mandatory->setChecked(policy.value("mandatory_critical").toBool());
    auto* mandatoryLayout = new QVBoxLayout(mandatory);
    Boxes categories;
    for (const auto& name : NotificationTexts::categories())
    {
        auto* box = new QCheckBox(name.second);
        box->setChecked(policy.value("mandatory_categories").toArray().contains(name.first));
        mandatoryLayout->addWidget(box);
        categories.append({name.first, box});
    }
    layout->addWidget(mandatory);

    struct Field
    {
        QString key;
        QString title;
        int minimum;
        int maximum;
        QString suffix;
    };
    const QString percent = QStringLiteral(" %");
    const QString minutes = QStringLiteral(" мин");
    // The same limits as Policy in notifications.py.
    const QList<Field> fields = {
        {"group_minutes", QStringLiteral("Объединять повторы в течение"), 1, 1440, minutes},
        {"retention_days", QStringLiteral("Хранить уведомления"), 7, 3650, QStringLiteral(" дн.")},
        {"disk_high", QStringLiteral("Диск занят: HIGH от"), 50, 99, percent},
        {"disk_critical", QStringLiteral("Диск занят: CRITICAL от"), 51, 100, percent},
        {"memory_high", QStringLiteral("Память занята: MEDIUM от"), 50, 100, percent},
        {"memory_minutes", QStringLiteral("Если память занята дольше"), 1, 1440, minutes},
    };
    auto* limits = new QGroupBox(QStringLiteral("Группировка, хранение и пороги"));
    auto* form = new QFormLayout(limits);
    QList<QPair<QString, QSpinBox*>> inputs;
    for (const Field& field : fields)
    {
        QSpinBox* input = spinBox(field.minimum, field.maximum, policy.value(field.key), field.suffix);
        form->addRow(field.title, input);
        inputs.append({field.key, input});
    }
    layout->addWidget(limits);
    layout->addStretch(1);
    tabs->addTab(scrollable(page), QStringLiteral("Общие правила"));

    policy_ = [=]()
    {
        QJsonObject result{{"mandatory_critical", mandatory->isChecked()},
                           {"mandatory_categories", checkedKeys(categories)}};
        for (const auto& input : inputs)
            result.insert(input.first, input.second->value());
        return result;
    };
    shownPolicy_ = policy_();
}

void NotificationSettings::save()
{
    setEnabled(false);
    QPointer<NotificationSettings> self(this);

    const auto finish = [self](const ApiClient::Response& response)
    {
        if (!self)
            return;
        self->setEnabled(true);
        if (response.ok)
            self->close();
        else
            QMessageBox::warning(self, QStringLiteral("Настройки уведомлений"), response.error);
    };

    api_->request("PUT", QStringLiteral("/api/v1/notifications/preferences"),
                  [self, finish](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      const QJsonObject policy = self->policy_ ? self->policy_() : QJsonObject();
                      if (response.ok && policy != self->shownPolicy_)
                          self->api_->request("PUT", QStringLiteral("/api/v1/notifications/policy"), finish, policy);
                      else
                          finish(response);
                  },
                  preferences_());
}
