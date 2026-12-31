// The access control parts of the Desktop (1.13.0) without Central: the
// Permission Registry, the checks of a custom role, and the bodies the
// editors and the wizard send. Central checks all of it again.

#include "common/access/permissionmanager.h"
#include "common/access/scopetree.h"
#include "super_admin/access/administratorwizard.h"
#include "super_admin/access/bindingsview.h"
#include "super_admin/access/customrolesview.h"
#include "super_admin/access/bastionsview.h"
#include "super_admin/access/databasesview.h"
#include "super_admin/workspace/workparts.h"
#include "super_admin/window/navigationmanager.h"
#include "common/access/accesscontext.h"

#include "common/apiclient.h"

#include <QApplication>
#include <QComboBox>
#include <QFrame>
#include <QHBoxLayout>
#include <QLabel>
#include <QPushButton>
#include <QSettings>
#include <QJsonArray>
#include <QJsonDocument>
#include <QTest>

using namespace Qt::StringLiterals;

namespace
{

QJsonObject parse(const char* text)
{
    return QJsonDocument::fromJson(QByteArray(text)).object();
}

const char* Registry = R"({"success": true, "levels": ["global", "server"], "permissions": [
    {"code": "agents.view", "name": "View agents", "category": "agents", "risk": "low", "scoped": true,
     "read_only": true, "dangerous": false, "levels": ["global", "server"]},
    {"code": "ssh.connect", "name": "Open SSH sessions", "category": "ssh", "risk": "high", "scoped": true,
     "read_only": false, "dangerous": true, "levels": ["global", "server"]},
    {"code": "audit.view", "name": "View the audit log", "category": "audit", "risk": "medium", "scoped": false,
     "read_only": true, "dangerous": false, "levels": ["global"]}]})";

}

class AccessTest : public QObject
{
    Q_OBJECT

private slots:
    void registryIsRead()
    {
        PermissionManager registry;
        QVERIFY(!registry.load(QJsonObject()));
        QVERIFY(registry.load(parse(Registry)));
        QCOMPARE(registry.all().size(), 3);
        QCOMPARE(registry.categories(), QStringList({"agents", "ssh", "audit"}));
        QVERIFY(registry.get("ssh.connect").dangerous);
        QVERIFY(!registry.get("audit.view").scoped);
        QCOMPARE(registry.dangerousOf({"agents.view", "ssh.connect"}), QStringList({"ssh.connect"}));
        QCOMPARE(registry.nameOf("nothing.here"), QString("nothing.here"));
    }

    void customRoleIsChecked()
    {
        PermissionManager registry;
        registry.load(parse(Registry));
        CustomRolesView::Definition role;
        role.code = "night_shift";
        role.name = "Night shift";
        role.domain = "ot";
        role.maxDays = 14;
        role.permissions = {"agents.view", "ssh.connect"};
        QVERIFY(role.problems(registry).isEmpty());
        const QJsonObject body = role.toJson();
        QCOMPARE(body.value("max_days").toInt(), 14);
        QCOMPARE(body.value("domain").toString(), QString("ot"));
        QCOMPARE(body.value("permissions").toArray().size(), 2);
        QVERIFY(!body.contains("description"));

        CustomRolesView::Definition broken = role;
        broken.code = "Night";
        broken.permissions = {"agents.fly"};
        QCOMPARE(broken.problems(registry).size(), 2);
        broken.permissions.clear();
        broken.code = "night";
        QCOMPARE(broken.problems(registry).size(), 1);
        role.maxDays = 0;
        QVERIFY(!role.toJson().contains("max_days"));
    }

    void bindingBody()
    {
        BindingsView::Choice choice;
        choice.scope = "server";
        choice.targetId = "5e7f0000-0000-4000-8000-000000000001";
        choice.effect = "deny";
        choice.permissions = {"agents.enroll"};
        choice.clientNetworks = {"10.0.0.0/8"};
        choice.windowFrom = "08:00";
        choice.windowTo = "20:00";
        choice.windowDays = {1, 2, 3, 4, 5};
        choice.timeZone = "Europe/Kyiv";
        choice.reason = "  contractor  ";
        const QJsonObject body = choice.toJson();
        QCOMPARE(body.value("effect").toString(), QString("deny"));
        QCOMPARE(body.value("reason").toString(), QString("contractor"));
        QVERIFY(!body.contains("assignment"));
        const QJsonObject conditions = body.value("conditions").toObject();
        QCOMPARE(conditions.value("client_networks").toArray().first().toString(), QString("10.0.0.0/8"));
        QCOMPARE(conditions.value("time_window").toObject().value("tz").toString(), QString("Europe/Kyiv"));
        QCOMPARE(conditions.value("time_window").toObject().value("days").toArray().size(), 5);

        BindingsView::Choice plain;
        plain.scope = "global";
        plain.reason = "x";
        QVERIFY(!plain.toJson().contains("conditions"));
        QVERIFY(!plain.toJson().contains("target_id"));
    }

    void wizardBody()
    {
        AdministratorWizard::Data data;
        data.firstName = "Anna";
        data.lastName = "K";
        data.username = "anna.k";
        data.email = "anna@example.com";
        data.reason = "new team";
        QVERIFY(data.problems().contains(QObject::tr("Choose at least one role.")));
        // The Viewer and a custom role of the company (the built-in roles since 1.19.0
        // are only Super Administrator and Viewer).
        AdministratorWizard::RoleChoice viewerRole{"viewer", QDateTime(), {{"data_center", "dc-1", "Plant"}}};
        AdministratorWizard::RoleChoice support{"night_support", QDateTime::currentDateTime().addDays(10),
                                                {{"server", "s-1", "srv"}}};
        data.roles = {viewerRole, support};
        data.denies = {{"server", "s-2", "db"}};
        QVERIFY(data.problems().isEmpty());
        const QJsonObject body = data.toJson();
        QCOMPARE(body.value("role_code").toString(), QString("viewer"));
        QCOMPARE(body.value("access_grants").toArray().first().toObject().value("scope").toString(),
                 QString("data_center"));
        QVERIFY(!body.contains("role_expires_at"));
        const QJsonArray more = body.value("additional_roles").toArray();
        QCOMPARE(more.size(), 1);
        QCOMPARE(more.first().toObject().value("role_code").toString(), QString("night_support"));
        QVERIFY(more.first().toObject().contains("expires_at"));
        QCOMPARE(body.value("denies").toArray().first().toObject().value("target_id").toString(), QString("s-2"));
        QCOMPARE(body.value("expires_in_minutes").toInt(), 15);

        data.roles[1].access.clear();
        QCOMPARE(data.problems().size(), 1);  // a role without access
    }

    void scopeTreeGivesTheHighestCheckedNodes()
    {
        const QJsonObject catalog = parse(R"({
            "data_centers": [{"id": 1, "public_id": "dc-1", "name": "Plant"}],
            "networks": [{"id": 10, "public_id": "z-10", "data_center_id": 1, "name": "IT"},
                         {"id": 20, "public_id": "z-20", "data_center_id": 1, "name": "OT"}],
            "server_groups": [{"id": 100, "public_id": "g-100", "network_zone_id": 10, "name": "Web"}]})");
        const QJsonArray servers = QJsonDocument::fromJson(R"([
            {"public_id": "s-1", "name": "web-1", "server_group_id": 100, "network_zone_id": 10, "data_center_id": 1},
            {"public_id": "s-2", "name": "plc", "server_group_id": null, "network_zone_id": 20, "data_center_id": 1}])")
                                       .array();
        ScopeTree tree;
        tree.fill(catalog, servers);
        QCOMPARE(tree.topLevelItemCount(), 1);
        tree.setChecked({{"network_zone", "z-20", ""}, {"server", "s-1", ""}});
        QList<ScopeTree::Node> nodes = tree.checkedNodes();
        QCOMPARE(nodes.size(), 2);  // web-1 alone (not its group or zone) and the OT zone with its server
        QCOMPARE(nodes.at(0).publicId, QString("s-1"));
        QCOMPARE(nodes.at(1).scope, QString("network_zone"));
        // Checking the only server of a zone does not check the zone: later servers stay outside.
        tree.setChecked({{"server", "s-2", ""}});
        nodes = tree.checkedNodes();
        QCOMPARE(nodes.size(), 1);
        QCOMPARE(nodes.first().scope, QString("server"));
        tree.setChecked({{"data_center", "dc-1", ""}});
        nodes = tree.checkedNodes();
        QCOMPARE(nodes.size(), 1);
        QCOMPARE(nodes.first().scope, QString("data_center"));
        tree.clearChecks();
        QVERIFY(tree.checkedNodes().isEmpty());
    }

    void navigationFitsTheWidth()
    {
        QCOMPARE(NavigationManager::fitting({100, 100, 100}, 400, 60, 5), QList<bool>({true, true, true}));
        QCOMPARE(NavigationManager::fitting({100, 100, 100}, 250, 60, 5), QList<bool>({true, false, false}));
        QCOMPARE(NavigationManager::fitting({100, 100, 100}, 100, 60, 5), QList<bool>({false, false, false}));
        QCOMPARE(NavigationManager::fitting({}, 10, 60, 5), QList<bool>());
    }

    void navigationMovesWhatDoesNotFitIntoMore()
    {
        QCoreApplication::setOrganizationName("ServerGuardTest"_L1);
        QSettings().remove("navigation"_L1);
        QWidget window;
        auto* header = new QFrame(&window);
        auto* layout = new QHBoxLayout(header);
        layout->addWidget(new QLabel("SERVERGUARD."_L1, header));
        QList<QPushButton*> buttons;
        const QStringList codes = {"overview"_L1, "events"_L1, "assets"_L1, "map"_L1, "access"_L1, "audit"_L1};
        for (const QString& code : codes)
        {
            auto* button = new QPushButton(code + " section"_L1, header);
            button->setCheckable(true);
            layout->addWidget(button);
            buttons << button;
        }
        buttons.at(3)->hide();  // the workspace has no map
        NavigationManager navigation(header, &window);
        for (qsizetype index = 0; index < codes.size(); ++index)
            navigation.add(codes.at(index), buttons.at(index));
        QCOMPARE(navigation.allowed(), QStringList({"overview"_L1, "events"_L1, "assets"_L1, "access"_L1, "audit"_L1}));

        header->resize(2000, 50);
        navigation.arrange();
        QVERIFY(navigation.overflowing().isEmpty());
        header->resize(420, 50);
        navigation.arrange();
        QVERIFY(!navigation.overflowing().isEmpty());
        QVERIFY(!navigation.overflowing().contains("map"_L1));  // never allowed, never offered
        QVERIFY(!buttons.at(0)->isHidden());

        QVERIFY(navigation.open("audit"_L1));  // works from the menu as well
        QCOMPARE(navigation.current(), QString("audit"));
        QVERIFY(navigation.open("events"_L1));
        QVERIFY(!navigation.open("map"_L1));
        QVERIFY(navigation.back());
        QCOMPARE(navigation.current(), QString("audit"));
        QCOMPARE(NavigationManager::rememberedSection(), QString("audit"));
        QVERIFY(navigation.openStart("overview"_L1));
        QCOMPARE(navigation.current(), QString("audit"));
        // The workspace is loaded again: what arrange() hid is still allowed, the map still is not.
        const QStringList before = navigation.allowed();
        for (qsizetype index = 0; index < codes.size(); ++index)
            navigation.add(codes.at(index), buttons.at(index));
        QCOMPARE(navigation.allowed(), before);
        header->resize(2000, 50);
        navigation.arrange();
        QVERIFY(navigation.overflowing().isEmpty());
        QVERIFY(buttons.at(3)->isHidden());
        QSettings().remove("navigation"_L1);
    }

    void accessContextAnswersWithoutAsking()
    {
        AccessContext context;
        Workspace workspace;
        workspace.known = true;
        workspace.permissions = {"agents.view"_L1};
        context.setWorkspace(workspace);
        ApiClient api("https://127.0.0.1:9"_L1, QString());
        AccessContext::Answer answer;
        context.check(&api, "agents.configure"_L1, "server"_L1, "x"_L1,
                      [&answer](const AccessContext::Answer& found) { answer = found; });
        QCOMPARE(answer.code, QString("permission_denied"));  // no role has it: Central is not asked
        QVERIFY(!answer.text().isEmpty());
        workspace.superAdmin = true;
        context.setWorkspace(workspace);
        context.check(&api, "agents.configure"_L1, "server"_L1, "x"_L1,
                      [&answer](const AccessContext::Answer& found) { answer = found; });
        QVERIFY(answer.allowed);
        QVERIFY(answer.text().isEmpty());
    }

    void bastionIsChecked()
    {
        BastionsView::Bastion bastion;
        bastion.name = "jump"_L1;
        bastion.host = "10.0.0.5"_L1;
        bastion.username = "jump"_L1;
        bastion.placeScope = "network_zone"_L1;
        bastion.placeId = "z-1"_L1;
        QVERIFY(bastion.problems().isEmpty());
        QCOMPARE(bastion.toJson().value("network_zone"_L1).toString(), QString("z-1"));
        QVERIFY(!bastion.toJson().contains("host_key_fingerprint"_L1));
        bastion.host = "10.0.0.5; reboot"_L1;
        bastion.username = "root user"_L1;
        bastion.fingerprint = "MD5:aa"_L1;
        QCOMPARE(bastion.problems().size(), 3);
    }

    void windowsOpenWithoutCentral()
    {
        // Nothing listens there: every request fails, the windows stay usable.
        ApiClient api("https://127.0.0.1:9"_L1, QString());
        AdministratorWizard wizard(&api);
        wizard.show();
        CustomRolesView roles(&api, true);
        roles.reload();
        BindingsView bindings(&api, BindingsView::Rights{true, true});
        bindings.reload();
        QTest::qWait(200);
        QVERIFY(wizard.isVisible());
        const QString pictures = qEnvironmentVariable("SERVERGUARD_TEST_PICTURES");
        if (!pictures.isEmpty())
        {
            wizard.grab().save(pictures + "/wizard.png"_L1);
            roles.resize(900, 500);
            roles.grab().save(pictures + "/roles.png"_L1);
            bindings.resize(1100, 500);
            bindings.grab().save(pictures + "/bindings.png"_L1);
        }
    }

    void databasesViewAsksCentralOnce()
    {
        // The list of servers was filled with currentIndexChanged on, and the
        // view reloads on that signal: every answer started the next request,
        // thousands a second, until nginx logs filled the disk of Central.
        // Here every request fails at once, the fastest such loop.
        ApiClient api("https://127.0.0.1:9"_L1, QString());
        DatabasesView view(&api, true);
        auto* servers = static_cast<ServerChoice*>(view.findChild<QComboBox*>());
        QVERIFY(servers);
        int changes = 0;
        connect(servers, &QComboBox::currentIndexChanged, this, [&changes]() { ++changes; });
        view.reload();
        QVERIFY(servers->loading());
        view.reload(); // while loading: no second request
        QTest::qWait(300);
        QCOMPARE(changes, 0);
        QVERIFY(!servers->loading());
        QVERIFY(!servers->loaded());
        QCOMPARE(servers->count(), 1); // the refusal, in place of the servers
        // Refresh asks once more and stops again.
        view.reload();
        QVERIFY(servers->loading());
        QTest::qWait(200);
        QCOMPARE(changes, 0);
        QVERIFY(!servers->loading());
    }
};

QTEST_MAIN(AccessTest)
#include "access_test.moc"
