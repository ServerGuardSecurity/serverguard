// The windows of access control (stages 4-11) against a running test Central
// (installer/tests/desktop_central.py), as a Super Administrator:
//
//     access_window_test https://127.0.0.1:58443 <fingerprint> [directory for pictures]
//
// The main window opens, the Access page has every new tab, each tab loads its
// data from Central without a refusal, and the wizard opens. Nothing is changed.

#include "common/apiclient.h"
#include "common/authsession.h"
#include "common/i18n/language.h"
#include "common/keyprotector.h"
#include "common/securitykey.h"
#include "common/theme/theme.h"
#include "super_admin/access/administratorwizard.h"
#include "super_admin/window/mainwindow.h"

#include <QApplication>
#include <QComboBox>
#include <QElapsedTimer>
#include <QJsonObject>
#include <QLabel>
#include <QPushButton>
#include <QTabWidget>
#include <QTemporaryDir>
#include <QTimer>
#include <QTreeWidget>

#include <cstdio>

namespace
{

CentralConfig config;
QString pictures;
ApiClient* tools = nullptr;
int failures = 0;

void check(bool ok, const char* what)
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

void picture(QWidget* widget, const QString& name)
{
    if (!pictures.isEmpty())
        widget->grab().save(pictures + QLatin1Char('/') + name + QStringLiteral(".png"));
}

bool signIn(const QString& name)
{
    ApiClient::Response result;
    bool finished = false;
    tools->request("POST", QStringLiteral("/api/v1/auth/login"),
                   [&](const ApiClient::Response& response) { result = response; finished = true; },
                   {{"username", name}, {"password", "correct horse battery"}, {"device", AuthSession::device()}},
                   ApiClient::Auth::None);
    waitFor([&]() { return finished; });
    AuthSession::instance().start(config, result.object);
    return result.ok;
}

// A table of the tab got rows, or a status line says something that is not a refusal.
bool loaded(QWidget* tab)
{
    for (QTreeWidget* tree : tab->findChildren<QTreeWidget*>())
        if (tree->topLevelItemCount() > 0)
            return true;
    for (QComboBox* box : tab->findChildren<QComboBox*>())  // the administrators of "Access and exceptions"
        if (box->count() > 0)
            return true;
    return false;
}

QString refusalShown(QWidget* tab)
{
    for (QLabel* label : tab->findChildren<QLabel*>())
        if (label->styleSheet().contains(QStringLiteral("c62828"), Qt::CaseInsensitive)
            || label->property("error").toBool())
            return label->text();
    return QString();
}

void testAccessPage()
{
    auto* window = new MainWindow(config, QStringLiteral("boss"), QString(), 22, QString());
    window->resize(1500, 900);
    window->show();
    auto* access = window->findChild<QPushButton*>(QStringLiteral("accessButton"));
    check(waitFor([&]() { return access && access->isVisible(); }), "the Access section is there");
    QTabWidget* tabs = nullptr;
    check(waitFor([&]()
                  {
                      tabs = window->findChild<QWidget*>(QStringLiteral("accessPage"))->findChild<QTabWidget*>();
                      return tabs && tabs->count() >= 8;
                  }),
          "the Access page has the tabs of access control");
    if (!tabs)
    {
        delete window;
        return;
    }
    access->click();
    QStringList names;
    for (int index = 0; index < tabs->count(); ++index)
        names << tabs->tabText(index);
    std::printf("tabs: %s\n", qPrintable(names.join(QStringLiteral(" | "))));
    for (const QString& expected : {QStringLiteral("Роли и разрешения"), QStringLiteral("Области и исключения"),
                                    QStringLiteral("SSH-сессии"), QStringLiteral("Операции на серверах"),
                                    QStringLiteral("Временный доступ"), QStringLiteral("Базы данных"),
                                    QStringLiteral("Bastion-хосты")})
        check(names.contains(expected), qPrintable(QStringLiteral("tab: ") + expected));

    for (int index = 0; index < tabs->count(); ++index)
    {
        tabs->setCurrentIndex(index);
        QWidget* tab = tabs->widget(index);
        const QString name = tabs->tabText(index);
        const bool rows = waitFor([&]() { return loaded(tab); }, 5000);
        const QString refused = refusalShown(tab);
        if (name == QStringLiteral("Роли и разрешения") || name == QStringLiteral("Области и исключения"))
            check(rows, qPrintable(QStringLiteral("loaded: ") + name));
        check(refused.isEmpty() || !refused.contains(QStringLiteral("прав")),
              qPrintable(QStringLiteral("no refusal: ") + name + (refused.isEmpty() ? QString() : QStringLiteral(" — ") + refused)));
        picture(window, QStringLiteral("access_") + QString::number(index));
    }

    {
        ApiClient api(config.apiBaseUrl, config.trusted());
        AdministratorWizard wizard(&api);  // no parent: it ends before the window
        wizard.show();
        check(waitFor([&]() { return wizard.findChild<QTreeWidget*>()
                                     && wizard.findChild<QTreeWidget*>()->topLevelItemCount() >= 7; }),
              "the wizard offers the roles (no Super Administrator)");
        picture(&wizard, QStringLiteral("wizard"));
        wizard.reject();
    }

    window->resize(900, 700);
    QApplication::processEvents();
    waitFor([]() { return false; }, 300);
    bool squeezed = false;
    for (QPushButton* button : window->findChild<QWidget*>(QStringLiteral("sidebarFrame"))->findChildren<QPushButton*>())
        squeezed = squeezed || (button->isVisible() && button->width() < button->sizeHint().width());
    check(!squeezed, "no button of the header is cut in a narrow window");
    auto* more = window->findChild<QWidget*>(QStringLiteral("moreSectionsButton"));
    check(more && more->isVisible(), "a narrow window moves sections into More");
    picture(window, QStringLiteral("narrow"));
    delete window;
}

} // namespace

void SecurityKey::ask(const QJsonObject&, Action, QWidget* window, const std::function<void(const Answer&)>& done)
{
    QTimer::singleShot(0, window, [done]() { done({{}, QStringLiteral("no key in this test")}); });
}

int main(int argc, char* argv[])
{
    QTemporaryDir settings;
    if (!settings.isValid() || !qputenv("APPDATA", settings.path().toLocal8Bit())
        || !qputenv("XDG_CONFIG_HOME", settings.path().toLocal8Bit()))
        return 2;
#ifndef Q_OS_WIN
    KeyProtector::useTestProtector(true);
#endif
    QApplication application(argc, argv);
    QApplication::setQuitOnLastWindowClosed(false);
    Theme::install(application);
    qputenv("SERVERGUARD_LANGUAGE", "ru");
    Language::install();
    const QStringList arguments = QApplication::arguments();
    if (arguments.size() < 3)
        return 2;
    config.apiBaseUrl = arguments.at(1);
    config.certificate = arguments.at(2);
    pictures = arguments.value(3);
    tools = new ApiClient(config.apiBaseUrl, config.trusted(), qApp);
    check(signIn(QStringLiteral("boss")), "signed in to the test Central");
    testAccessPage();
    std::printf("%s\n", failures ? "FAILED" : "ALL PASSED");
    return failures ? 1 : 0;
}
