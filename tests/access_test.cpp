// The access control parts of the Desktop (1.13.0) without Central: the
// Permission Registry, the checks of a custom role, and the bodies the
// editors and the wizard send. Central checks all of it again.

#include "common/access/permissionmanager.h"
#include "common/access/scopetree.h"
#include "super_admin/access/administratorwizard.h"
#include "super_admin/access/bindingsview.h"
#include "super_admin/access/customrolesview.h"

#include "common/apiclient.h"

#include <QApplication>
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
        AdministratorWizard::RoleChoice operatorRole{"operator", QDateTime(), {{"data_center", "dc-1", "Plant"}}};
        AdministratorWizard::RoleChoice support{"maintenance_support", QDateTime::currentDateTime().addDays(10),
                                                {{"server", "s-1", "srv"}}};
        data.roles = {operatorRole, support};
        data.denies = {{"server", "s-2", "db"}};
        QVERIFY(data.problems().isEmpty());
        const QJsonObject body = data.toJson();
        QCOMPARE(body.value("role_code").toString(), QString("operator"));
        QCOMPARE(body.value("access_grants").toArray().first().toObject().value("scope").toString(),
                 QString("data_center"));
        QVERIFY(!body.contains("role_expires_at"));
        const QJsonArray more = body.value("additional_roles").toArray();
        QCOMPARE(more.size(), 1);
        QCOMPARE(more.first().toObject().value("role_code").toString(), QString("maintenance_support"));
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
};

QTEST_MAIN(AccessTest)
#include "access_test.moc"
