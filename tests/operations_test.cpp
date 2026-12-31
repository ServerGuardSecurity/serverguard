// The windows of protected operations against a running test Central
// (installer/tests/desktop_central.py):
//
//     operations_test https://127.0.0.1:58443 <fingerprint> [directory for pictures]
//
// Works with and without required security keys, whatever Central was started
// with. Everything is real except the key: SecurityKey::ask() below asks the test
// Central for the answer of a software key instead of Windows.

#include "auth/invitation/invitationwindow.h"
#include "common/authsession.h"
#include "common/i18n/language.h"
#include "common/keyprotector.h"
#include "common/securitykey.h"
#include "common/theme/theme.h"
#include "super_admin/access/administratorsview.h"
#include "super_admin/assets/agentcontrolpanel.h"
#include "super_admin/assets/portsview.h"
#include "super_admin/assets/serverdetaildialog.h"
#include "super_admin/operations/operationsview.h"
#include "super_admin/operations/protectedoperationdialog.h"
#include "super_admin/operations/securitykeysview.h"
#include "super_admin/window/mainwindow.h"
#include "viewer/viewerwindow.h"

#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QElapsedTimer>
#include <QInputDialog>
#include <QJsonArray>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPointer>
#include <QPushButton>
#include <QStackedWidget>
#include <QTabWidget>
#include <QTemporaryDir>
#include <QTimer>
#include <QTreeWidget>
#include <QUrl>
#include <QUrlQuery>

#include <cstdio>

namespace
{

CentralConfig config;
QString pictures;
QString device = QStringLiteral("boss");  // empty: the user closes the dialog of Windows
bool keys = false;                        // whether Central requires security keys
bool passwordKnown = true;                // false: the user cancels the question about the password
int passwordQuestions = 0;
QString typedText;                        // what is typed into the next question that is not about the password
ApiClient *tools = nullptr;               // for /test/ requests
int failures = 0;

// Dialogs of the main window run their own event loop, so a timer works on them.
QString adminButton;      // pressed in the details of an administrator
QString operationAnswer;  // the last message of a ProtectedOperationDialog that was worked on
QStringList offeredRoles;

void check(bool ok, const char *what)
{
    std::printf("%s %s\n", ok ? "PASS" : "FAIL", what);
    std::fflush(stdout);
    failures += ok ? 0 : 1;
}

template <typename Condition>
bool waitFor(Condition condition, int milliseconds = 10000)
{
    QElapsedTimer timer;
    timer.start();
    while (!condition())
    {
        if (timer.elapsed() > milliseconds)
            return false;
        QApplication::processEvents(QEventLoop::AllEvents, 20);
    }
    return true;
}

ApiClient::Response call(const QString& path, const QJsonObject& body, ApiClient::Auth auth = ApiClient::Auth::None,
                         const QByteArray& method = "POST")
{
    ApiClient::Response result;
    bool finished = false;
    tools->request(method, path, [&](const ApiClient::Response& response) { result = response; finished = true; }, body, auth);
    waitFor([&]() { return finished; });
    return result;
}

bool signIn(const QString& name)
{
    const ApiClient::Response answer = call(QStringLiteral("/api/v1/auth/login"),
                                            {{"username", name}, {"password", "correct horse battery"},
                                             {"device", AuthSession::device()}});
    AuthSession::instance().start(config, answer.object);
    device = name;
    if (!answer.ok)
        std::printf("sign-in: HTTP %d %s\n", answer.statusCode, qPrintable(answer.error));
    return answer.ok;
}

// Answers the questions of the program like a user would.
void answerQuestions()
{
    auto *dialog = QApplication::activeModalWidget();
    if (auto *input = qobject_cast<QInputDialog*>(dialog))
    {
        const bool password = input->textEchoMode() == QLineEdit::Password;
        passwordQuestions += password ? 1 : 0;
        if (password && !passwordKnown)
        {
            input->reject();
            return;
        }
        input->setTextValue(password ? QStringLiteral("correct horse battery") : typedText);
        input->accept();
    }
    else if (auto *box = qobject_cast<QMessageBox*>(dialog))
    {
        if (QAbstractButton *yes = box->button(QMessageBox::Yes))
            yes->click();
        else
        {
            std::printf("message: %s\n", qPrintable(box->text()));
            box->accept();
        }
    }
}

QPushButton *buttonWithText(const QWidget *widget, const QString& text)
{
    for (QPushButton *item : widget->findChildren<QPushButton*>())
        if (item->text() == text)
            return item;
    return nullptr;
}

// Buttons and titles are looked up through tr(): the program is translated.
void workOnDialogs()
{
    static QPointer<QDialog> last;
    static QElapsedTimer open;
    auto *dialog = qobject_cast<QDialog*>(QApplication::activeModalWidget());
    if (dialog != last || !dialog)
    {
        last = dialog;
        open.start();
    }
    if (!dialog)
        return;
    const QString title = dialog->windowTitle();
    // A dialog nobody answers would stop the whole test without a word.
    if (open.elapsed() > 20000)
    {
        check(false, qPrintable(QStringLiteral("the dialog \"%1\" was not answered").arg(title)));
        dialog->reject();
        return;
    }
    if (title == QObject::tr("Administrator details") && !adminButton.isEmpty())
    {
        if (QPushButton *item = buttonWithText(dialog, std::exchange(adminButton, QString())))
            QTimer::singleShot(0, item, &QPushButton::click);
    }
    else if (title == QObject::tr("Edit access"))
    {
        dialog->findChild<QCheckBox*>()->setChecked(true);
        dialog->accept();
    }
    else if (title == QObject::tr("Create administrator"))
    {
        for (const QComboBox *box : dialog->findChildren<QComboBox*>())
            for (int i = 0; i < box->count(); ++i)
                offeredRoles.append(box->itemData(i).toString());
        dialog->reject();
    }
    else if (dynamic_cast<ProtectedOperationDialog*>(dialog) && operationAnswer.isEmpty())
    {
        auto *proceed = dialog->findChild<QPushButton*>(QStringLiteral("proceed"));
        dialog->findChild<QLineEdit*>()->setText(QStringLiteral("Проверка окон"));
        auto *children = dialog->findChild<QCheckBox*>();
        if (children->isVisible() && children->isEnabled())
            children->setChecked(true);
        if (!proceed->isVisible())  // it is approved
        {
            for (const QLabel *label : dialog->findChildren<QLabel*>())
                if (label->text().contains(QStringLiteral("одтвержд")))
                    operationAnswer = label->text();
            dialog->reject();
        }
        else if (proceed->isEnabled())
            proceed->click();
    }
}

void picture(QWidget *widget, const QString& name)
{
    if (!pictures.isEmpty())
        widget->grab().save(pictures + QLatin1Char('/') + name + QStringLiteral(".png"));
}

bool hasText(const QWidget *widget, const QString& text)
{
    const QList<QLabel*> labels = widget->findChildren<QLabel*>();
    return std::any_of(labels.begin(), labels.end(), [&](const QLabel *label) { return label->text().contains(text); });
}

QPushButton *button(const QWidget *widget, const char *name)
{
    return widget->findChild<QPushButton*>(QLatin1String(name));
}

QString newestOperation(const QString& status)
{
    const QJsonArray list = call(QStringLiteral("/api/v1/operations"), {}, ApiClient::Auth::Session, "GET")
                                .object.value("operations").toArray();
    const QJsonObject first = list.isEmpty() ? QJsonObject() : list.first().toObject();
    return first.value("status").toString() == status ? first.value("id").toString() : QString();
}

// Fills the dialog in and requests the operation.
bool requestOperation(ProtectedOperationDialog& dialog, const char *pictureName, const QString& expected)
{
    dialog.show();
    auto *reason = dialog.findChild<QLineEdit*>();
    auto *children = dialog.findChild<QCheckBox*>();
    auto *proceed = button(&dialog, "proceed");
    if (!waitFor([&]() { return hasText(&dialog, QStringLiteral("Нужно:")); }))
        return false;
    check(!proceed->isEnabled(), "nothing can be requested without a reason");
    reason->setText(QStringLiteral("Площадка закрыта"));
    if (children->isVisible())
    {
        check(!proceed->isEnabled(), "objects inside have to be confirmed");
        children->setChecked(true);
    }
    check(proceed->isEnabled(), "the request can be sent");
    picture(&dialog, QLatin1String(pictureName));
    proceed->click();
    const bool ok = waitFor([&]() { return hasText(&dialog, expected); });
    picture(&dialog, QLatin1String(pictureName) + QStringLiteral("_after"));
    return ok;
}

void testKeys()
{
    SecurityKeysView view(new ApiClient(config.apiBaseUrl, config.trusted(), qApp));
    view.resize(1000, 480);
    view.show();
    waitFor([&]() { return view.findChild<QTreeWidget*>()->topLevelItemCount() > 0; });  // the key of anna

    typedText = QStringLiteral("Синий");
    button(&view, "registerPrimary")->click();
    check(waitFor([&]() { return hasText(&view, QStringLiteral("ещё не работает")); }), "a key is registered");
    auto *list = view.findChild<QTreeWidget*>();
    waitFor([&]() { return list->topLevelItemCount() == 2; });
    QString id;
    for (int i = 0; i < list->topLevelItemCount(); ++i)
        if (list->topLevelItem(i)->text(2) == typedText)
            id = list->topLevelItem(i)->data(0, Qt::UserRole).toString();
    check(!id.isEmpty(), "the new key is in the list");
    check(call(QStringLiteral("/test/root-confirms-key"), {{"key", id}}).ok, "root confirms it");

    device = QStringLiteral("boss-backup");
    typedText = QStringLiteral("Красный");
    view.reload();
    waitFor([&]() { return !button(&view, "registerPrimary")->isEnabled(); });
    button(&view, "registerBackup")->click();
    waitFor([&]() { return list->topLevelItemCount() == 3; });
    for (int i = 0; i < list->topLevelItemCount(); ++i)
        if (list->topLevelItem(i)->text(2) == typedText)
            list->setCurrentItem(list->topLevelItem(i));
    check(button(&view, "confirmKey")->isEnabled(), "an unconfirmed key can be confirmed");
    device = QStringLiteral("boss");  // the working key is plugged in
    button(&view, "confirmKey")->click();
    check(waitFor([&]() { return hasText(&view, QStringLiteral("Ключ подтверждён")); }), "the backup key is confirmed with the first");
    waitFor([&]() { return !button(&view, "registerBackup")->isEnabled(); });
    picture(&view, QStringLiteral("keys"));
}

void testDeletion(const QJsonObject& place)
{
    ApiClient api(config.apiBaseUrl, config.trusted());
    ProtectedOperationDialog dialog(&api, {QStringLiteral("infrastructure.archive"), QStringLiteral("data_center"),
                                           place.value("data_center").toString(), QStringLiteral("DC")}, nullptr);
    passwordKnown = false;
    check(requestOperation(dialog, "delete", QStringLiteral("не подтверждена")), "without the password nothing is approved");
    passwordKnown = true;
    check(hasText(&dialog, QStringLiteral("ключ безопасности")) == keys, "a key is mentioned only if it is needed");
    if (keys)
    {
        device.clear();
        button(&dialog, "proceed")->click();
        check(waitFor([&]() { return hasText(&dialog, QStringLiteral("время ожидания ключа")); }), "without the key nothing is approved");
        device = QStringLiteral("boss");
    }
    passwordQuestions = 0;
    button(&dialog, "proceed")->click();
    check(waitFor([&]() { return hasText(&dialog, QStringLiteral("через 5 мин")); }), "approved on the next try");
    check(keys || passwordQuestions == 1, "the password was asked for");

    OperationsView view(new ApiClient(config.apiBaseUrl, config.trusted(), qApp));
    bool executed = false;
    view.onExecuted = [&executed]() { executed = true; };
    view.resize(1200, 620);
    view.show();
    auto *list = view.findChild<QTreeWidget*>();
    waitFor([&]() { return list->topLevelItemCount() == 1; });
    list->setCurrentItem(list->topLevelItem(0));
    check(waitFor([&]() { return hasText(&view, QStringLiteral("Будет выполнена после")); }), "the waiting period is shown");
    check(!button(&view, "approve")->isEnabled(), "nobody approves twice");
    const QString id = newestOperation(QStringLiteral("WAITING"));
    check(call(QStringLiteral("/test/waiting-is-over"), {{"operation", id}}).object.value("result").toObject().value(id).toString()
              == QLatin1String("EXECUTED"), "Central carries the operation out");
    view.reload();
    check(waitFor([&]() { return executed; }), "other pages are told about it");
    check(waitFor([&]() { return hasText(&view, QStringLiteral("Выполнена")); }), "the history shows it");
    picture(&view, QStringLiteral("operations"));
}

void testAgent(const QJsonObject& place)
{
    AgentControlPanel panel(config.apiBaseUrl, config.trusted(), place.value("server").toString());
    panel.resize(800, 500);
    panel.show();
    check(waitFor([&]() { return button(&panel, "revokeAgent")->isEnabled(); }), "the agent is loaded");
    button(&panel, "revokeAgent")->click();
    check(waitFor([&]() { return hasText(&panel, QStringLiteral("Доступ агента отозван")); }), "the agent is revoked");
}

void testPorts(const QJsonObject& place)
{
    const QString server = place.value("server").toString();
    {
        PortsView view(config.apiBaseUrl, config.trusted(), server);
        view.show();
        check(waitFor([&]() { return hasText(&view, QStringLiteral("Агент не подключён")); }), "without an agent the reason is shown");
    }
    const ApiClient::Response seeded = call(QStringLiteral("/test/ports"), {});
    check(seeded.ok, "the agent sends its ports");
    if (!seeded.ok)
        std::printf("%s\n", qPrintable(seeded.error));

    ServerDetailDialog dialog(QStringLiteral("s0"), QStringLiteral("s0"), server, QStringLiteral("127.0.0.1"), QString(),
                              QStringLiteral("root"), 22, config.apiBaseUrl, config.trusted());
    auto *view = dialog.findChild<PortsView*>();
    dialog.findChild<QTabWidget*>()->setCurrentWidget(view);
    auto *list = view->findChild<QTreeWidget*>();
    check(waitFor([&]() { return list->topLevelItemCount() == 6; }), "the ports are listed");
    check(hasText(view, QStringLiteral("Открыто портов: 6")), "the ports are counted");
    if (list->topLevelItemCount() != 6)
        return;
    check(list->topLevelItem(0)->text(0) == QStringLiteral("31337 / TCP"), "the most dangerous port is the first");
    list->setCurrentItem(list->topLevelItem(0));
    check(hasText(view, QStringLiteral("/tmp/.x")), "the details of a port are shown");
    picture(&dialog, QStringLiteral("ports"));
    dialog.resize(dialog.minimumSize());
    picture(&dialog, QStringLiteral("ports_small"));
    dialog.findChild<QTabWidget*>()->setCurrentIndex(0);
    picture(&dialog, QStringLiteral("server_small"));
    dialog.findChild<QTabWidget*>()->setCurrentWidget(view);

    auto *filter = view->findChild<QComboBox*>();
    filter->setCurrentIndex(1);
    check(list->topLevelItemCount() == 3, "only ports that need attention");
    filter->setCurrentIndex(3);
    check(list->topLevelItemCount() == 2, "only ports nobody knows");
    filter->setCurrentIndex(0);
    view->findChild<QLineEdit*>()->setText(QStringLiteral("redis"));
    check(list->topLevelItemCount() == 1, "a port is found by its program");
}

void testSecondPerson(const QJsonObject& place)
{
    ApiClient api(config.apiBaseUrl, config.trusted());
    ProtectedOperationDialog dialog(&api, {QStringLiteral("infrastructure.archive"), QStringLiteral("data_center"),
                                           place.value("data_center").toString(), QStringLiteral("Завод")}, nullptr);
    check(requestOperation(dialog, "critical", QStringLiteral("другой Super Administrator")), "a critical request needs a second person");

    check(signIn(QStringLiteral("anna")), "the second person signs in");
    OperationsView view(new ApiClient(config.apiBaseUrl, config.trusted(), qApp));
    view.resize(1200, 620);
    view.show();
    auto *list = view.findChild<QTreeWidget*>();
    waitFor([&]() { return list->topLevelItemCount() == 2; });
    list->setCurrentItem(list->topLevelItem(0));
    check(waitFor([&]() { return button(&view, "approve")->isEnabled(); }), "the second person can approve");
    button(&view, "approve")->click();
    check(waitFor([&]() { return hasText(&view, QStringLiteral("Подтверждение принято")); }), "the second approval is accepted");
    check(waitFor([&]() { return hasText(&view, QStringLiteral("Период ожидания")); }), "the waiting period begins");
    picture(&view, QStringLiteral("second_person"));
}

void testMainWindow()
{
    auto *window = new MainWindow(config, QStringLiteral("anna"), QString(), 22, QString());
    window->resize(1500, 850);
    window->show();
    button(window, "operationsButton")->click();
    auto *tabs = window->findChild<QWidget*>(QStringLiteral("operationsPage"))->findChild<QTabWidget*>();
    check(tabs && tabs->count() == 2 && tabs->isVisible(), "the page Operations is in the main window");
    if (keys)
        check(waitFor([&]() { return tabs->isTabVisible(1); }), "the page with the keys is shown");
    else
        check(!waitFor([&]() { return tabs->isTabVisible(1); }, 1500), "the page with the keys is hidden");
    waitFor([&]() { return tabs->findChild<QTreeWidget*>()->topLevelItemCount() == 2; });
    picture(window, QStringLiteral("window"));
    delete window;
}

// An ordinary administrator who may manage everything else.
void testOrdinaryAdministrator(const QJsonObject& place)
{
    check(signIn(QStringLiteral("olga")), "an ordinary administrator signs in");
    ApiClient api(config.apiBaseUrl, config.trusted());
    ProtectedOperationDialog dialog(&api, {QStringLiteral("infrastructure.archive"), QStringLiteral("server"),
                                           place.value("server").toString(), QStringLiteral("s0")}, nullptr);
    dialog.show();
    check(waitFor([&]() { return hasText(&dialog, QStringLiteral("только Super Administrator")); }), "... and cannot ask for a deletion");
    dialog.findChild<QLineEdit*>()->setText(QStringLiteral("Площадка закрыта"));
    check(!button(&dialog, "proceed")->isEnabled(), "... the button stays off");

    AgentControlPanel panel(config.apiBaseUrl, config.trusted(), place.value("server").toString());
    panel.show();
    check(waitFor([&]() { return hasText(&panel, QStringLiteral("версия")); }), "... the agent is shown");
    check(!button(&panel, "revokeAgent")->isEnabled(), "... but cannot be revoked");
}

template <typename Window>
Window *openWindow()
{
    for (QWidget *widget : QApplication::topLevelWidgets())
        if (auto *window = dynamic_cast<Window*>(widget); window && window->isVisible())
            return window;
    return nullptr;
}

// Everybody who was invited gets in with the link. Since 1.19.0 the Viewer is the
// only built-in role an invitation gives (it opens the Viewer window); a retired
// role is refused by Central.
void testInvitations(const QJsonObject& place)
{
    check(signIn(QStringLiteral("boss")), "a Super Administrator signs in");
    const ApiClient::Response retired = call(
        QStringLiteral("/api/v1/admin/invitations"),
        {{"first_name", "A"}, {"last_name", "B"}, {"username", "new_operator"}, {"email", "operator@example.com"},
         {"role_code", "operator"},
         {"access_grants", QJsonArray{QJsonObject{{"scope", "server"}, {"target_id", place.value("server").toString()}}}}},
        ApiClient::Auth::Session);
    check(!retired.ok, "a retired role cannot be given");
    for (const QString& role : {QStringLiteral("viewer")})
    {
        check(signIn(QStringLiteral("boss")), "a Super Administrator invites somebody");
        const QJsonObject grant{{"scope", "server"}, {"target_id", place.value("server").toString()}};
        const ApiClient::Response invited = call(
            QStringLiteral("/api/v1/admin/invitations"),
            {{"first_name", "A"}, {"last_name", "B"}, {"username", "new_" + role}, {"email", role + "@example.com"},
             {"role_code", role}, {"access_grants", QJsonArray{grant}}}, ApiClient::Auth::Session);
        const QUrlQuery made(QUrl(invited.object.value("invitation").toObject().value("link").toString()));
        QUrlQuery query;  // the test Central has another port than its configuration says
        query.addQueryItem("api", config.apiBaseUrl);
        query.addQueryItem("token", made.queryItemValue("token"));
        query.addQueryItem("pin", made.queryItemValue("pin"));

        auto *window = new InvitationWindow;
        window->setAttribute(Qt::WA_DeleteOnClose);
        window->show();
        window->findChild<QLineEdit*>(QStringLiteral("m_linkEdit"))->setText("serverguard://invite?" + query.toString());
        window->findChild<QLineEdit*>(QStringLiteral("m_passwordEdit"))->setText(invited.object.value("temporary_password").toString());
        button(window, "m_continueButton")->click();

        QWidget *dialog = nullptr;
        check(waitFor([&]()
                      {
                          for (QWidget *widget : QApplication::topLevelWidgets())
                              if (widget->isVisible() && widget->findChild<QLineEdit*>(QStringLiteral("newPasswordEdit")))
                                  dialog = widget;
                          return dialog != nullptr;
                      }), qPrintable(role + QStringLiteral(" has to choose an own password")));
        if (!dialog)
        {
            std::printf("status: %s\n", qPrintable(window->findChild<QLabel*>(QStringLiteral("m_statusLabel"))->text()));
            delete window;
            continue;
        }
        for (const char *name : {"newPasswordEdit", "confirmPasswordEdit"})
            dialog->findChild<QLineEdit*>(QLatin1String(name))->setText(QStringLiteral("My own password 123!"));
        button(dialog, "changeButton")->click();

        const bool viewer = role == QLatin1String("viewer");
        const auto opened = [viewer]() -> QWidget*
        {
            return viewer ? static_cast<QWidget*>(openWindow<ViewerWindow>()) : openWindow<MainWindow>();
        };
        check(waitFor([&]() { return opened() != nullptr; }), qPrintable(role + QStringLiteral(" gets the right window")));
        check(!(viewer ? static_cast<QWidget*>(openWindow<MainWindow>()) : openWindow<ViewerWindow>()), "... and only that one");
        delete opened();
    }
}

// The second Super Administrator is gone (the last test: it changes the data).
void testNoSecondPerson(const QJsonObject& place)
{
    check(signIn(QStringLiteral("boss")) && call(QStringLiteral("/test/no-second-person"), {}).ok, "one Super Administrator is left");
    ApiClient api(config.apiBaseUrl, config.trusted());
    ProtectedOperationDialog dialog(&api, {QStringLiteral("infrastructure.archive"), QStringLiteral("data_center"),
                                           place.value("data_center").toString(), QStringLiteral("Завод")}, nullptr);
    dialog.show();
    check(waitFor([&]() { return hasText(&dialog, QStringLiteral("Операция заблокирована")); }), "a critical request is blocked");
    dialog.findChild<QLineEdit*>()->setText(QStringLiteral("Площадка закрыта"));
    dialog.findChild<QCheckBox*>()->setChecked(true);
    check(!button(&dialog, "proceed")->isEnabled(), "... and cannot be sent");
    picture(&dialog, QStringLiteral("no_second"));
}

void testAdministrators()
{
    check(signIn(QStringLiteral("boss")), "the first Super Administrator signs in again");
    auto *window = new MainWindow(config, QStringLiteral("boss"), QString(), 22, QString());
    window->show();
    button(window, "accessButton")->click();
    auto *view = window->findChild<AdministratorsView*>();
    waitFor([&]() { return hasText(view, QStringLiteral("Всего: 3")); });

    const QJsonArray people = call(QStringLiteral("/api/v1/admin/administrators"), {}, ApiClient::Auth::Session, "GET")
                                  .object.value("administrators").toArray();
    QString olga;
    for (const QJsonValue& person : people)
        if (person.toObject().value("username").toString() == QLatin1String("olga"))
            olga = person.toObject().value("public_id").toString();
    check(!olga.isEmpty(), "the administrator is found");

    const auto work = [&](const QString& text, const QString& action, const char *what)
    {
        operationAnswer.clear();
        adminButton = text;
        emit view->detailsRequested(olga);
        check(waitFor([]() { return !operationAnswer.isEmpty() && !QApplication::activeModalWidget(); }), what);
        const QJsonArray list = call(QStringLiteral("/api/v1/operations"), {}, ApiClient::Auth::Session, "GET")
                                    .object.value("operations").toArray();
        const QJsonObject first = list.isEmpty() ? QJsonObject() : list.first().toObject();
        check(first.value("action").toString() == action, "... and it is the right operation");
        call(QStringLiteral("/api/v1/operations/%1/cancel").arg(first.value("id").toString()),
             {{"reason", QStringLiteral("next test")}}, ApiClient::Auth::Session);
    };
    work(QObject::tr("Make Super Administrator"), QStringLiteral("administrator.promote_super"), "promotion is requested");
    work(QObject::tr("Edit access"), QStringLiteral("administrator.grant_global"), "full access is requested");
    work(QObject::tr("Delete administrator"), QStringLiteral("administrator.delete"), "deletion of an administrator is requested");

    emit view->createRequested();
    waitFor([]() { return !offeredRoles.isEmpty(); });
    check(offeredRoles.contains(QStringLiteral("viewer")) && !offeredRoles.contains(QStringLiteral("super_admin")),
          "nobody is invited as Super Administrator");

    button(window, "assetsButton")->click();
    auto *tree = window->findChild<QWidget*>(QStringLiteral("assetsPage"))->findChild<QTreeWidget*>();
    // The data center itself has an open operation already.
    waitFor([&]() { return tree->topLevelItemCount() > 0 && tree->topLevelItem(0)->childCount() > 0; });
    QTreeWidgetItem *network = tree->topLevelItemCount() ? tree->topLevelItem(0)->child(0) : nullptr;
    check(network, "the tree is loaded");
    if (network)
    {
        tree->setCurrentItem(network);
        operationAnswer.clear();
        QPushButton *remove = nullptr;
        for (QPushButton *item : window->findChild<QWidget*>(QStringLiteral("assetsPage"))->findChildren<QPushButton*>())
            if (item->property("danger").toBool())
                remove = item;
        check(remove, "the page Assets has a button for deletion");
        if (remove)
            remove->click();
        check(waitFor([]() { return !operationAnswer.isEmpty(); }), "deletion from the tree is requested");
    }
    delete window;
}

} // namespace

void SecurityKey::ask(const QJsonObject& question, Action action, QWidget *window, const std::function<void(const Answer&)>& done)
{
    if (device.isEmpty())
    {
        QTimer::singleShot(0, window, [done]() { done({{}, QStringLiteral("Действие отменено или время ожидания ключа вышло.")}); });
        return;
    }
    tools->request("POST", QStringLiteral("/test/device"), [done](const ApiClient::Response& response)
                   { done({response.object.value("answer").toObject(), response.error}); },
                   {{"device", device}, {"register", action == Action::Register}, {"question", question}}, ApiClient::Auth::None);
}

int main(int argc, char *argv[])
{
    // The invitation saves the address of Central: not into the real configuration.
    QTemporaryDir settings;
    if (!settings.isValid() || !qputenv("APPDATA", settings.path().toLocal8Bit())
        || !qputenv("XDG_CONFIG_HOME", settings.path().toLocal8Bit()))
        return 2;
#ifndef Q_OS_WIN
    KeyProtector::useTestProtector(true);  // no keyring of the user yet, see keyprotector.h
#endif
    QApplication application(argc, argv);
    QApplication::setQuitOnLastWindowClosed(false);
    Theme::install(application);
    qputenv("SERVERGUARD_LANGUAGE", "ru");  // the checks read Russian texts
    Language::install();
    const QStringList arguments = QApplication::arguments();
    if (arguments.size() < 3)
        return 2;
    config.apiBaseUrl = arguments.at(1);
    config.certificate = arguments.at(2);
    pictures = arguments.value(3);

    tools = new ApiClient(config.apiBaseUrl, config.trusted(), qApp);
    QTimer questions;
    QObject::connect(&questions, &QTimer::timeout, answerQuestions);
    QObject::connect(&questions, &QTimer::timeout, workOnDialogs);
    questions.start(50);

    check(signIn(QStringLiteral("boss")), "signed in to the test Central");
    const QJsonObject data = call(QStringLiteral("/test/places"), {}).object;
    const QJsonArray places = data.value("places").toArray();
    keys = data.value("keys").toBool();
    std::printf("security keys are %srequired\n", keys ? "" : "not ");
    if (keys)
        testKeys();
    testPorts(places.at(0).toObject());
    testAgent(places.at(1).toObject());
    testDeletion(places.at(0).toObject());
    testSecondPerson(places.at(1).toObject());
    testMainWindow();
    testAdministrators();
    testOrdinaryAdministrator(places.at(1).toObject());
    testInvitations(places.at(1).toObject());
    testNoSecondPerson(places.at(1).toObject());
    std::printf("%s\n", failures ? "FAILED" : "ALL PASSED");
    return failures ? 1 : 0;
}
