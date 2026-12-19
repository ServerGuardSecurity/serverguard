#include "updatesview.h"

#include "common/updates/desktopupdater.h"
#include "super_admin/operations/protectedoperationdialog.h"
#include "updatetexts.h"

#include <QCheckBox>
#include <QComboBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPointer>
#include <QPushButton>
#include <QScrollArea>
#include <QSignalBlocker>
#include <QSpinBox>
#include <QSplitter>
#include <QTabWidget>
#include <QTimer>
#include <QTreeWidget>
#include <QVBoxLayout>

namespace
{

const QString kUpdates = QStringLiteral("/api/v1/updates");
constexpr int kRefreshMs = 5000;
constexpr int kIdRole = Qt::UserRole;

QLabel *plainLabel(QWidget *parent, bool strong = false)
{
    auto *label = new QLabel(parent);
    label->setTextFormat(Qt::PlainText);
    label->setWordWrap(true);
    label->setTextInteractionFlags(Qt::TextSelectableByMouse);
    if (strong)
        label->setStyleSheet(QStringLiteral("font-weight: 600;"));
    return label;
}

QTreeWidget *table(QWidget *parent, const QStringList& headers)
{
    auto *tree = new QTreeWidget(parent);
    tree->setRootIsDecorated(false);
    tree->setHeaderLabels(headers);
    tree->header()->setSectionResizeMode(QHeaderView::ResizeToContents);
    return tree;
}

QComboBox *channelBox(QWidget *parent)
{
    auto *box = new QComboBox(parent);
    box->addItem(QStringLiteral("Stable"), QStringLiteral("stable"));
    box->addItem(QStringLiteral("Beta (пробные версии)"), QStringLiteral("beta"));
    return box;
}

QString migrationText(const QJsonObject& release)
{
    const QJsonObject migration = release.value("migration").toObject();
    const QString kind = migration.value("class").toString();
    const QString pause = QStringLiteral("Перерыв в работе Central: около %1 мин.").arg(qMax(1, migration.value("expected_minutes").toInt()));
    if (kind == QLatin1String("irreversible"))
        return QStringLiteral("Изменение базы НЕОБРАТИМО. Без согласия root на сервере обновление не начнётся. ") + pause;
    if (kind == QLatin1String("reversible"))
        return QStringLiteral("База данных изменится, при ошибке вернётся прежнее состояние. ") + pause;
    if (kind == QLatin1String("compatible"))
        return QStringLiteral("База данных дополнится, прежняя версия сможет с ней работать. ") + pause;
    return pause;
}

} // namespace

UpdatesView::UpdatesView(ApiClient *api, QWidget *parent)
    : QWidget(parent), api_(api)
{
    auto *layout = new QVBoxLayout(this);
    auto *header = new QHBoxLayout;
    status_ = plainLabel(this);
    check_ = new QPushButton(QStringLiteral("Проверить сейчас"), this);
    header->addWidget(status_, 1);
    header->addWidget(check_);
    layout->addLayout(header);

    tabs_ = new QTabWidget(this);
    tabs_->addTab(createOverview(), QStringLiteral("Обзор"));
    tabs_->addTab(createServers(), QStringLiteral("Серверы"));
    tabs_->addTab(createPlans(), QStringLiteral("Развёртывания"));
    tabs_->addTab(createSettings(), QStringLiteral("Настройки"));
    layout->addWidget(tabs_, 1);

    timer_ = new QTimer(this);
    timer_->setInterval(kRefreshMs);
    connect(timer_, &QTimer::timeout, this, &UpdatesView::reload);
    connect(tabs_, &QTabWidget::currentChanged, this, &UpdatesView::reload);
    connect(check_, &QPushButton::clicked, this, [this]()
            {
                lookAtDesktop();
                api_->request("POST", kUpdates + QStringLiteral("/check"), [self = QPointer<UpdatesView>(this)](const ApiClient::Response& response)
                              {
                                  if (self)
                                      self->showStatus(response.ok ? QStringLiteral("Central ищет новые версии. Это занимает до минуты.")
                                                                   : UpdateTexts::error(response), !response.ok);
                              });
            });
}

void UpdatesView::showEvent(QShowEvent *event)
{
    QWidget::showEvent(event);
    reload();
    lookAtDesktop();
    timer_->start();
}

void UpdatesView::hideEvent(QHideEvent *event)
{
    timer_->stop();
    QWidget::hideEvent(event);
}

void UpdatesView::reload()
{
    loadOverview();
    if (tabs_->currentIndex() == 1)
        loadServers();
    if (tabs_->currentIndex() == 2)
        loadPlans();
}

void UpdatesView::showStatus(const QString& text, bool error)
{
    status_->setText(text);
    status_->setStyleSheet(error ? QStringLiteral("color: #C62828; font-weight: 600;") : QString());
}

// ---------------------------------------------------------------------------
// Overview
// ---------------------------------------------------------------------------

QWidget *UpdatesView::createOverview()
{
    auto *scroll = new QScrollArea(this);
    scroll->setWidgetResizable(true);
    auto *page = new QWidget(scroll);
    auto *grid = new QGridLayout(page);
    grid->setColumnStretch(1, 1);
    grid->setVerticalSpacing(18);
    int row = 0;
    const auto add = [&](const QString& title, QLabel *&text, std::initializer_list<QPushButton*> buttons)
    {
        grid->addWidget(plainLabel(page, true), row, 0, Qt::AlignTop);
        qobject_cast<QLabel*>(grid->itemAtPosition(row, 0)->widget())->setText(title);
        text = plainLabel(page);
        grid->addWidget(text, row, 1, Qt::AlignTop);
        auto *column = new QVBoxLayout;
        for (QPushButton *button : buttons)
        {
            button->hide();
            column->addWidget(button);
        }
        grid->addLayout(column, row++, 2, Qt::AlignTop);
    };
    desktopUpdate_ = new QPushButton(QStringLiteral("Обновить программу"), page);
    desktopRollback_ = new QPushButton(QStringLiteral("Вернуть прежнюю"), page);
    centralUpdate_ = new QPushButton(QStringLiteral("Обновить Central…"), page);
    auto *toServers = new QPushButton(QStringLiteral("Выбрать серверы…"), page);
    add(QStringLiteral("Этот компьютер"), desktop_, {desktopUpdate_, desktopRollback_});
    add(QStringLiteral("Central"), central_, {centralUpdate_});
    add(QStringLiteral("Агенты"), agents_, {toServers});
    toServers->show();
    add(QStringLiteral("Что нового"), news_, {});
    add(QStringLiteral("Сервер обновлений"), source_, {});
    grid->setRowStretch(row, 1);
    scroll->setWidget(page);

    connect(toServers, &QPushButton::clicked, this, [this]() { tabs_->setCurrentIndex(1); });
    connect(desktopUpdate_, &QPushButton::clicked, this, [this]()
            {
                if (!DesktopUpdater::update(policy_))
                    showStatus(QStringLiteral("Программа обновления не запускается."), true);
            });
    connect(desktopRollback_, &QPushButton::clicked, this, []() { DesktopUpdater::rollBack(); });
    connect(centralUpdate_, &QPushButton::clicked, this, [this]() { updateCentral(centralRelease_); });
    return scroll;
}

void UpdatesView::lookAtDesktop()
{
    if (DesktopUpdater::program().isEmpty())
    {
        desktop_->setText(QStringLiteral("Версия %1. Программа установлена без ServerGuardSetup.exe, поэтому сама не обновляется.")
                              .arg(QStringLiteral(SERVERGUARD_VERSION)));
        return;
    }
    desktop_->setText(QStringLiteral("Версия %1. Поиск новой версии…").arg(QStringLiteral(SERVERGUARD_VERSION)));
    api_->request("GET", kUpdates + QStringLiteral("/desktop-policy"), [self = QPointer<UpdatesView>(this)](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      self->policy_ = response.ok ? response.object : QJsonObject();
                      DesktopUpdater::check(self->policy_, self, [self](const QJsonObject& answer) { self->showDesktop(answer); });
                  });
}

void UpdatesView::showDesktop(const QJsonObject& answer)
{
    const QString available = answer.value("available").toString(), reason = answer.value("reason").toString();
    QStringList text{QStringLiteral("Версия ") + answer.value("current").toString(QStringLiteral(SERVERGUARD_VERSION))};
    if (!answer.value("success").toBool())
        text.append(answer.value("message").toString(QStringLiteral("Программа обновления не ответила.")));
    else if (!available.isEmpty())
        text.append(QStringLiteral("Доступна ") + available + QStringLiteral("\n") + UpdateTexts::changelog(answer));
    else if (reason == QLatin1String("pinned"))
        text.append(QStringLiteral("Есть более новая версия, но администратор закрепил %1.").arg(policy_.value("pinned_version").toString()));
    else if (reason == QLatin1String("central"))
        text.append(QStringLiteral("Есть более новая версия, но сначала нужно обновить Central."));
    else
        text.append(QStringLiteral("Это последняя версия."));
    if (answer.value("current_revoked").toBool())
        text.append(QStringLiteral("Внимание: установленная версия отозвана разработчиком."));
    desktop_->setText(text.join('\n'));
    desktopUpdate_->setVisible(!available.isEmpty() || answer.value("updater_update").toBool());
    desktopRollback_->setVisible(answer.value("success").toBool());
}

void UpdatesView::loadOverview()
{
    api_->request("GET", kUpdates + QStringLiteral("/overview"), [self = QPointer<UpdatesView>(this)](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (response.ok)
                          self->showOverview(response.object);
                      else if (response.statusCode == 0 && self->working_)
                          self->showStatus(QStringLiteral("Central обновляется. Связь восстановится сама."), false);
                      else
                          self->showStatus(UpdateTexts::error(response), true);
                  });
}

void UpdatesView::showOverview(const QJsonObject& overview)
{
    canManage_ = overview.value("can_manage").toBool();
    const QJsonObject central = overview.value("central").toObject(), agents = overview.value("agents").toObject();
    const QString problem = overview.value("error").toString();
    const bool fresh = problem.isEmpty() && !overview.value("expires").toString().isEmpty();

    const QJsonObject plan = central.value("last_plan").toObject();
    const bool running = plan.value("status").toString() == QLatin1String("ACTIVE");
    if (working_ && !running)
        showStatus(QString(), false);
    working_ = running;

    // The updater of Central comes first: a new Central may need it.
    const QJsonObject updater = central.value("updater_available").toObject();
    centralRelease_ = updater.isEmpty() ? central.value("available").toObject() : updater;
    QStringList text{QStringLiteral("Версия %1, база данных %2").arg(central.value("version").toString(), central.value("database").toString())};
    if (!central.value("updater_ready").toBool())
        text.append(QStringLiteral("Программа обновления на Central не установлена. Один раз выполните установку по инструкции."));
    else if (running)
        text.append(QStringLiteral("Идёт обновление."));
    else if (plan.value("status").toString() == QLatin1String("RECOVERY_REQUIRED"))
        text.append(QStringLiteral("Последнее обновление не завершено: нужно восстановление на сервере. Подробности на вкладке «Развёртывания»."));
    else if (centralRelease_.isEmpty())
        text.append(QStringLiteral("Это последняя версия."));
    else
        text.append(QStringLiteral("Доступно: %1 %2%3").arg(UpdateTexts::component(centralRelease_.value("component").toString()),
                        centralRelease_.value("version").toString(),
                        centralRelease_.value("severity").toString() == QLatin1String("security") ? QStringLiteral(" (безопасность)") : QString()));
    central_->setText(text.join('\n'));
    centralUpdate_->setVisible(canManage_ && fresh && !running && !centralRelease_.isEmpty() && central.value("updater_ready").toBool());

    agentRelease_ = agents.value("available").toObject();
    QStringList counts;
    const QJsonObject versions = agents.value("versions").toObject();
    for (auto item = versions.begin(); item != versions.end(); ++item)
        counts.append(QStringLiteral("%1: %2").arg(item.key()).arg(item.value().toInt()));
    agents_->setText((counts.isEmpty() ? QStringLiteral("Агентов нет") : QStringLiteral("Установлено: ") + counts.join(QStringLiteral(", ")))
                     + (agentRelease_.isEmpty() ? QString() : QStringLiteral("\nНовейшая версия: ") + agentRelease_.value("version").toString()));

    QStringList news;
    for (const QJsonObject& release : {centralRelease_, agentRelease_})
        if (!release.isEmpty())
            news.append(UpdateTexts::component(release.value("component").toString()) + QLatin1Char(' ') + release.value("version").toString()
                        + QStringLiteral("\n") + UpdateTexts::changelog(release));
    news_->setText(news.isEmpty() ? QStringLiteral("Новых версий нет.") : news.join(QStringLiteral("\n\n")));

    const QString checked = OperationTexts::time(overview.value("checked_at"));
    source_->setText(checked.isEmpty() ? QStringLiteral("Central ещё ни разу не обращался к серверу обновлений.")
                                       : QStringLiteral("Последняя проверка: %1\n%2").arg(checked,
                                             problem.isEmpty() ? QStringLiteral("Подписи верны.") : QStringLiteral("Ошибка: ") + UpdateTexts::reason(problem)));
    check_->setVisible(canManage_);
    tabs_->setTabVisible(3, canManage_);
    serversUpdate_->setVisible(canManage_);
    serversRollback_->setVisible(canManage_);
    component_->setVisible(canManage_);
    if (!settingsShown_)
        showSettings(overview.value("settings").toObject());
}

// ---------------------------------------------------------------------------
// Servers
// ---------------------------------------------------------------------------

QWidget *UpdatesView::createServers()
{
    auto *page = new QWidget(this);
    auto *layout = new QVBoxLayout(page);
    auto *top = new QHBoxLayout;
    place_ = new QComboBox(page);
    place_->setMinimumWidth(260);
    auto *all = new QPushButton(QStringLiteral("Отметить все подходящие"), page);
    auto *none = new QPushButton(QStringLiteral("Снять отметки"), page);
    top->addWidget(new QLabel(QStringLiteral("Показать:"), page));
    top->addWidget(place_);
    top->addWidget(all);
    top->addWidget(none);
    top->addStretch();
    layout->addLayout(top);

    servers_ = table(page, {QStringLiteral("Сервер"), QStringLiteral("Сеть"), QStringLiteral("Группа"), QStringLiteral("Агент"),
                            QStringLiteral("Модули"), QStringLiteral("Связь"), QStringLiteral("Состояние")});
    layout->addWidget(servers_, 1);

    auto *buttons = new QHBoxLayout;
    component_ = new QComboBox(page);
    component_->setMinimumWidth(220);
    serversUpdate_ = new QPushButton(QStringLiteral("Обновить отмеченные…"), page);
    serversUpdate_->setObjectName(QStringLiteral("updateServers"));
    serversRollback_ = new QPushButton(QStringLiteral("Вернуть прежнюю версию…"), page);
    buttons->addWidget(component_);
    buttons->addWidget(serversUpdate_);
    buttons->addWidget(serversRollback_);
    buttons->addStretch();
    layout->addLayout(buttons);

    const auto mark = [this](Qt::CheckState state)
    {
        for (int i = 0; i < servers_->topLevelItemCount(); ++i)
        {
            QTreeWidgetItem *item = servers_->topLevelItem(i);
            if (!item->isHidden() && item->flags().testFlag(Qt::ItemIsUserCheckable))
                item->setCheckState(0, state);
        }
    };
    connect(all, &QPushButton::clicked, this, [mark]() { mark(Qt::Checked); });
    connect(none, &QPushButton::clicked, this, [mark]() { mark(Qt::Unchecked); });
    connect(place_, &QComboBox::currentIndexChanged, this, [this]()
            {
                const QString wanted = place_->currentData().toString();
                for (int i = 0; i < servers_->topLevelItemCount(); ++i)
                {
                    QTreeWidgetItem *item = servers_->topLevelItem(i);
                    item->setHidden(!wanted.isEmpty() && wanted != QLatin1String("n:") + item->text(1) && wanted != QLatin1String("g:") + item->text(2));
                }
            });
    connect(serversUpdate_, &QPushButton::clicked, this, [this]() { updateAgents(QStringLiteral("install")); });
    connect(serversRollback_, &QPushButton::clicked, this, [this]() { updateAgents(QStringLiteral("rollback")); });
    return page;
}

void UpdatesView::loadServers()
{
    api_->request("GET", kUpdates + QStringLiteral("/servers"), [self = QPointer<UpdatesView>(this)](const ApiClient::Response& response)
                  {
                      if (self && response.ok)
                          self->showServers(response.object.value("servers").toArray());
                  });
    if (component_->count() == 0)
        api_->request("GET", kUpdates + QStringLiteral("/releases?product=agent"), [self = QPointer<UpdatesView>(this)](const ApiClient::Response& response)
                      {
                          if (!self || !response.ok || self->component_->count())
                              return;
                          for (const QJsonValue& value : response.object.value("releases").toArray())
                          {
                              const QJsonObject release = value.toObject();
                              if (!release.value("revoked_at").isDouble())
                                  self->component_->addItem(UpdateTexts::component(release.value("component").toString()) + QLatin1Char(' ')
                                                                + release.value("version").toString(), release.value("release_id").toString());
                          }
                          const int core = self->component_->findData(self->agentRelease_.value("release_id").toString());
                          self->component_->setCurrentIndex(qMax(0, core));
                      });
}

void UpdatesView::showServers(const QJsonArray& servers)
{
    QStringList marked;
    for (int i = 0; i < servers_->topLevelItemCount(); ++i)
        if (servers_->topLevelItem(i)->checkState(0) == Qt::Checked)
            marked.append(servers_->topLevelItem(i)->data(0, kIdRole).toString());
    const QString place = place_->currentData().toString();

    servers_->clear();
    QStringList networks, groups;
    for (const QJsonValue& value : servers)
    {
        const QJsonObject server = value.toObject();
        const QString network = server.value("network").toString(), group = server.value("group").toString(), problem = server.value("problem").toString();
        networks.append(network);
        groups.append(group);
        QStringList modules;
        const QJsonObject all = server.value("modules").toObject();
        for (auto item = all.begin(); item != all.end(); ++item)
            modules.append(item.key() + QLatin1Char(' ') + item.value().toString());
        const QJsonObject job = server.value("job").toObject();
        QString state = problem.isEmpty() ? (server.value("problem").isNull() ? QStringLiteral("Можно обновить") : QStringLiteral("Обновлён")) : UpdateTexts::reason(problem);
        const QString status = job.value("status").toString();
        if (QStringList{"QUEUED", "OFFERED", "DOWNLOADING", "VERIFYING", "INSTALLING", "CHECKING"}.contains(status))
            state = UpdateTexts::jobStatus(status);
        else if (status == QLatin1String("FAILED") || status == QLatin1String("ROLLED_BACK"))
            state += QStringLiteral(" · последняя попытка: ") + UpdateTexts::reason(job.value("error").toString());
        auto *item = new QTreeWidgetItem(servers_, {server.value("name").toString(), network, group, server.value("version").toString(),
                                                    modules.join(QStringLiteral(", ")), server.value("online").toBool() ? QStringLiteral("есть") : QStringLiteral("нет"), state});
        const QString id = server.value("id").toString();
        item->setData(0, kIdRole, id);
        if (problem != QLatin1String("agent_too_old") && server.value("status").toString() == QLatin1String("active"))
            item->setCheckState(0, marked.contains(id) ? Qt::Checked : Qt::Unchecked);
        else
            item->setFlags(item->flags() & ~Qt::ItemIsUserCheckable);
    }
    networks.removeDuplicates();
    groups.removeDuplicates();
    {
        const QSignalBlocker blocker(place_);
        place_->clear();
        place_->addItem(QStringLiteral("Все серверы"), QString());
        for (const QString& name : std::as_const(networks))
            if (!name.isEmpty())
                place_->addItem(QStringLiteral("Сеть: ") + name, QStringLiteral("n:") + name);
        for (const QString& name : std::as_const(groups))
            if (!name.isEmpty())
                place_->addItem(QStringLiteral("Группа: ") + name, QStringLiteral("g:") + name);
    }
    place_->setCurrentIndex(qMax(0, place_->findData(place)));
}

// ---------------------------------------------------------------------------
// Starting
// ---------------------------------------------------------------------------

void UpdatesView::updateCentral(const QJsonObject& release)
{
    const bool api = release.value("component").toString() == QLatin1String("api");
    const QString text = QStringLiteral("%1 %2\n\n%3\n\n%4").arg(
        UpdateTexts::component(release.value("component").toString()), release.value("version").toString(), UpdateTexts::changelog(release),
        api ? migrationText(release) + QStringLiteral(" Агенты продолжат работу и передадут данные позже. Перед изменением создаётся резервная копия базы.")
            : QStringLiteral("Работа Central не прерывается."));
    QMessageBox box(QMessageBox::Question, QStringLiteral("Обновление Central"), text, QMessageBox::Cancel, this);
    box.setTextFormat(Qt::PlainText);
    QPushButton *next = box.addButton(QStringLiteral("Продолжить"), QMessageBox::AcceptRole);
    box.exec();
    if (box.clickedButton() == next)
        createPlan({{"product", "central"}, {"release_ids", QJsonArray{release.value("release_id")}}});
}

void UpdatesView::updateAgents(const QString& kind)
{
    QJsonArray ids;
    for (int i = 0; i < servers_->topLevelItemCount(); ++i)
        if (servers_->topLevelItem(i)->checkState(0) == Qt::Checked)
            ids.append(servers_->topLevelItem(i)->data(0, kIdRole).toString());
    const bool install = kind == QLatin1String("install");
    if (ids.isEmpty() || (install && component_->currentIndex() < 0))
    {
        showStatus(ids.isEmpty() ? QStringLiteral("Отметьте серверы.") : QStringLiteral("На сервере обновлений ещё нет версий агента."), true);
        return;
    }

    QDialog dialog(this);
    dialog.setWindowTitle(install ? QStringLiteral("Обновление агентов") : QStringLiteral("Возврат к прежней версии"));
    auto *form = new QFormLayout(&dialog);
    form->addRow(QStringLiteral("Что:"), new QLabel(install ? component_->currentText() : QStringLiteral("Прежняя версия каждого сервера"), &dialog));
    form->addRow(QStringLiteral("Серверов:"), new QLabel(QString::number(ids.size()), &dialog));
    auto *staged = new QCheckBox(QStringLiteral("Поэтапно: сначала 1 сервер, затем 10 %, 50 % и все"), &dialog);
    staged->setChecked(true);
    auto *soak = new QSpinBox(&dialog);
    soak->setRange(0, 1440);
    soak->setValue(10);
    soak->setSuffix(QStringLiteral(" мин"));
    if (ids.size() > 1)
    {
        form->addRow(staged);
        form->addRow(QStringLiteral("Пауза между этапами:"), soak);
        auto *note = plainLabel(&dialog);
        note->setText(QStringLiteral("Если на первом сервере будет ошибка, остальные не начнутся. Неудачное обновление агент отменяет сам."));
        form->addRow(note);
    }
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Cancel, &dialog);
    buttons->addButton(QStringLiteral("Продолжить"), QDialogButtonBox::AcceptRole);
    connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    form->addRow(buttons);
    if (dialog.exec() != QDialog::Accepted)
        return;

    QJsonArray waves;
    if (staged->isChecked() && ids.size() > 1)
        waves = {QJsonObject{{"count", 1}}, QJsonObject{{"percent", 10}}, QJsonObject{{"percent", 50}}, QJsonObject{{"percent", 100}}};
    else
        waves = {QJsonObject{{"percent", 100}}};
    createPlan({{"product", "agent"}, {"kind", kind}, {"release_ids", install ? QJsonArray{component_->currentData().toString()} : QJsonArray()},
                {"target", QJsonObject{{"type", "servers"}, {"ids", ids}}}, {"waves", waves}, {"soak_seconds", soak->value() * 60}});
}

void UpdatesView::createPlan(const QJsonObject& request)
{
    api_->request("POST", kUpdates + QStringLiteral("/plans"), [self = QPointer<UpdatesView>(this)](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (response.ok)
                          self->confirmPlan(response.object);
                      else
                          self->showStatus(UpdateTexts::error(response), true);
                  },
                  request);
}

void UpdatesView::confirmPlan(const QJsonObject& answer)
{
    const QJsonObject plan = answer.value("plan").toObject(), confirmation = answer.value("confirmation").toObject();
    const QString id = plan.value("id").toString();
    QStringList skipped;
    for (const QJsonValue& value : answer.value("skipped").toArray())
        skipped.append(value.toObject().value("server").toString() + QStringLiteral(": ") + UpdateTexts::reason(value.toObject().value("reason").toString()));
    if (!skipped.isEmpty())
        QMessageBox::information(this, QStringLiteral("Обновление агентов"),
                                 QStringLiteral("Эти серверы не войдут в обновление:\n\n") + skipped.mid(0, 30).join('\n')
                                     + (skipped.size() > 30 ? QStringLiteral("\nи ещё %1").arg(skipped.size() - 30) : QString()));

    const QPointer<UpdatesView> self(this);
    if (confirmation.value("type").toString() == QLatin1String("password"))
    {
        api_->request("POST", kUpdates + QStringLiteral("/plans/") + id + QStringLiteral("/start"), [self](const ApiClient::Response& response)
                      {
                          if (!self)
                              return;
                          self->showStatus(response.ok ? QStringLiteral("Обновление начато.") : UpdateTexts::error(response), !response.ok);
                          if (response.ok)
                              self->tabs_->setCurrentIndex(2);
                      });
        return;
    }
    // Several servers or Central: reason, password and a waiting period.
    const bool requested = ProtectedOperationDialog::open(api_, {confirmation.value("action").toString(), confirmation.value("object_type").toString(),
                                                                 id, plan.value("name").toString()}, this);
    if (self && requested)
        showStatus(QStringLiteral("Обновление начнётся после периода ожидания. До этого его можно отменить на странице Operations."), false);
}

// ---------------------------------------------------------------------------
// Rollouts
// ---------------------------------------------------------------------------

QWidget *UpdatesView::createPlans()
{
    auto *page = new QWidget(this);
    auto *layout = new QVBoxLayout(page);
    auto *splitter = new QSplitter(Qt::Vertical, page);
    plans_ = table(splitter, {QStringLiteral("Начато"), QStringLiteral("Что"), QStringLiteral("Состояние"), QStringLiteral("Готово"),
                              QStringLiteral("Ошибок"), QStringLiteral("Кто")});
    auto *bottom = new QWidget(splitter);
    auto *details = new QVBoxLayout(bottom);
    details->setContentsMargins(0, 0, 0, 0);
    plan_ = plainLabel(bottom);
    details->addWidget(plan_);
    jobs_ = table(bottom, {QStringLiteral("Сервер"), QStringLiteral("Этап"), QStringLiteral("Состояние"), QStringLiteral("Причина"), QStringLiteral("Подробности")});
    details->addWidget(jobs_, 1);
    splitter->setSizes({260, 340});
    layout->addWidget(splitter, 1);

    auto *buttons = new QHBoxLayout;
    pause_ = new QPushButton(QStringLiteral("Приостановить"), page);
    resume_ = new QPushButton(QStringLiteral("Продолжить"), page);
    cancel_ = new QPushButton(QStringLiteral("Отменить ожидающие"), page);
    for (QPushButton *button : {pause_, resume_, cancel_})
    {
        button->setEnabled(false);
        buttons->addWidget(button);
    }
    buttons->addStretch();
    layout->addLayout(buttons);

    connect(plans_, &QTreeWidget::itemSelectionChanged, this, [this]()
            {
                const QList<QTreeWidgetItem*> selected = plans_->selectedItems();
                planId_ = selected.isEmpty() ? QString() : selected.first()->data(0, kIdRole).toString();
                loadPlan();
            });
    connect(pause_, &QPushButton::clicked, this, [this]() { control(QStringLiteral("pause"), QStringLiteral("Почему вы приостанавливаете обновление?")); });
    connect(resume_, &QPushButton::clicked, this, [this]() { control(QStringLiteral("resume"), QStringLiteral("Почему можно продолжать?")); });
    connect(cancel_, &QPushButton::clicked, this, [this]() { control(QStringLiteral("cancel"), QStringLiteral("Почему вы отменяете обновление?")); });
    return page;
}

void UpdatesView::loadPlans()
{
    api_->request("GET", kUpdates + QStringLiteral("/plans"), [self = QPointer<UpdatesView>(this)](const ApiClient::Response& response)
                  {
                      if (!self || !response.ok)
                          return;
                      const QSignalBlocker blocker(self->plans_);
                      self->plans_->clear();
                      for (const QJsonValue& value : response.object.value("plans").toArray())
                      {
                          const QJsonObject plan = value.toObject(), counts = plan.value("counts").toObject();
                          int total = 0;
                          for (const QJsonValue& count : counts)
                              total += count.toInt();
                          auto *item = new QTreeWidgetItem(self->plans_, {OperationTexts::time(plan.value("started_at")), plan.value("name").toString(),
                              UpdateTexts::planStatus(plan.value("status").toString()),
                              QStringLiteral("%1 из %2").arg(counts.value("SUCCEEDED").toInt() + counts.value("SKIPPED").toInt()).arg(total),
                              QString::number(counts.value("FAILED").toInt() + counts.value("ROLLED_BACK").toInt()), plan.value("created_by").toString()});
                          item->setData(0, kIdRole, plan.value("id").toString());
                          if (plan.value("id").toString() == self->planId_)
                              self->plans_->setCurrentItem(item);
                      }
                      self->loadPlan();
                  });
}

void UpdatesView::loadPlan()
{
    if (planId_.isEmpty())
    {
        showPlan({});
        return;
    }
    api_->request("GET", kUpdates + QStringLiteral("/plans/") + planId_, [self = QPointer<UpdatesView>(this), id = planId_](const ApiClient::Response& response)
                  {
                      if (self && id == self->planId_)
                          self->showPlan(response.ok ? response.object.value("plan").toObject() : QJsonObject());
                  });
}

void UpdatesView::showPlan(const QJsonObject& plan)
{
    const QString status = plan.value("status").toString();
    const bool agents = plan.value("product").toString() == QLatin1String("agent");
    pause_->setEnabled(canManage_ && agents && status == QLatin1String("ACTIVE"));
    resume_->setEnabled(canManage_ && status == QLatin1String("PAUSED"));
    cancel_->setEnabled(canManage_ && (status == QLatin1String("ACTIVE") || status == QLatin1String("PAUSED") || status == QLatin1String("RECOVERY_REQUIRED")));

    jobs_->clear();
    if (plan.isEmpty())
    {
        plan_->setText(QStringLiteral("Выберите развёртывание."));
        return;
    }
    QString text = plan.value("name").toString() + QStringLiteral(" · ") + UpdateTexts::planStatus(status);
    if (plan.value("waves").toInt() > 1)
        text += QStringLiteral(" · этап %1 из %2").arg(plan.value("current_wave").toInt() + 1).arg(plan.value("waves").toInt());
    if (!plan.value("reason").toString().isEmpty())
        text += QStringLiteral("\nПричина: ") + UpdateTexts::reason(plan.value("reason").toString());
    if (status == QLatin1String("RECOVERY_REQUIRED"))
        text += QStringLiteral("\nНа сервере Central выполните: sudo /opt/serverguard-updater/current/serverguard_central_updater.py status");
    plan_->setText(text);
    for (const QJsonValue& value : plan.value("jobs").toArray())
    {
        const QJsonObject job = value.toObject();
        new QTreeWidgetItem(jobs_, {job.value("server").toString(), QString::number(job.value("wave").toInt() + 1), UpdateTexts::jobStatus(job.value("status").toString()),
                                    UpdateTexts::reason(job.value("error").toString()), job.value("explanation").toString().simplified().left(300)});
    }
}

void UpdatesView::control(const QString& command, const QString& question)
{
    const QString id = planId_;
    bool accepted = false;
    const QPointer<UpdatesView> self(this);
    const QString reason = QInputDialog::getText(this, QStringLiteral("Обновление"), question, QLineEdit::Normal, QString(), &accepted).trimmed();
    if (!self || !accepted)
        return;
    api_->request("POST", kUpdates + QStringLiteral("/plans/") + id + QLatin1Char('/') + command, [self](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      self->loadPlans();
                      if (!response.ok)
                          self->showStatus(UpdateTexts::error(response), true);
                  },
                  {{"reason", reason}});
}

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

QWidget *UpdatesView::createSettings()
{
    auto *page = new QWidget(this);
    auto *form = new QFormLayout(page);
    centralChannel_ = channelBox(page);
    agentChannel_ = channelBox(page);
    desktopChannel_ = channelBox(page);
    pinned_ = new QLineEdit(page);
    pinned_->setPlaceholderText(QStringLiteral("не закреплена"));
    minimum_ = new QLineEdit(page);
    minimum_->setPlaceholderText(QStringLiteral("любая"));
    save_ = new QPushButton(QStringLiteral("Сохранить"), page);
    form->addRow(QStringLiteral("Канал Central:"), centralChannel_);
    form->addRow(QStringLiteral("Канал агентов:"), agentChannel_);
    form->addRow(QStringLiteral("Канал программы у администраторов:"), desktopChannel_);
    form->addRow(QStringLiteral("Не новее версии:"), pinned_);
    form->addRow(QStringLiteral("Предупреждать о версиях старее:"), minimum_);
    form->addRow(save_);
    connect(save_, &QPushButton::clicked, this, &UpdatesView::saveSettings);
    return page;
}

void UpdatesView::showSettings(const QJsonObject& settings)
{
    settingsShown_ = true;  // a refresh must not overwrite what is being entered
    const auto choose = [&](QComboBox *box, const char *key) { box->setCurrentIndex(qMax(0, box->findData(settings.value(QLatin1String(key)).toString()))); };
    choose(centralChannel_, "central_channel");
    choose(agentChannel_, "agent_channel");
    choose(desktopChannel_, "desktop_channel");
    pinned_->setText(settings.value("desktop_pinned_version").toString());
    minimum_->setText(settings.value("desktop_minimum_version").toString());
}

void UpdatesView::saveSettings()
{
    const auto version = [](const QLineEdit *edit) { return edit->text().trimmed().isEmpty() ? QJsonValue() : QJsonValue(edit->text().trimmed()); };
    api_->request("PUT", kUpdates + QStringLiteral("/settings"), [self = QPointer<UpdatesView>(this)](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      self->showStatus(response.ok ? QStringLiteral("Настройки сохранены.") : UpdateTexts::error(response), !response.ok);
                      if (response.ok)
                      {
                          self->component_->clear();  // another channel offers other versions
                          self->lookAtDesktop();
                      }
                  },
                  {{"central_channel", centralChannel_->currentData().toString()}, {"agent_channel", agentChannel_->currentData().toString()},
                   {"desktop_channel", desktopChannel_->currentData().toString()}, {"desktop_pinned_version", version(pinned_)},
                   {"desktop_minimum_version", version(minimum_)}});
}
