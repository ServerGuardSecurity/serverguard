// The pages of the Viewer window without Central: the filters of the events
// become the query Central expects, and a chart draws only what was measured.
#include "viewer/eventspage.h"
#include "viewer/monitoringpage.h"
#include "common/apiclient.h"

#include <QApplication>
#include <QComboBox>
#include <QJsonArray>
#include <QJsonObject>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QTableWidget>
#include <QUrlQuery>
#include <QtTest>

class ViewerTest : public QObject
{
    Q_OBJECT

private slots:
    void eventFiltersBecomeTheQuery()
    {
        ApiClient api(QStringLiteral("https://127.0.0.1:1"), QString());
        EventsPage page(&api);
        QUrlQuery query(page.query());
        QCOMPARE(query.queryItemValue(QStringLiteral("days")), QStringLiteral("7"));
        QCOMPARE(query.queryItemValue(QStringLiteral("page")), QStringLiteral("1"));
        QVERIFY(!query.hasQueryItem(QStringLiteral("server")));

        auto combos = page.findChildren<QComboBox *>();
        QComboBox *category = nullptr, *severity = nullptr;
        for (QComboBox *combo : combos)
        {
            if (combo->findData(QStringLiteral("connections")) >= 0)
                category = combo;
            if (combo->findData(QStringLiteral("critical")) >= 0)
                severity = combo;
        }
        QVERIFY(category && severity);
        // Administration is not offered: a Viewer is not told about administrators.
        QCOMPARE(category->findData(QStringLiteral("administration")), -1);
        category->setCurrentIndex(category->findData(QStringLiteral("security")));
        severity->setCurrentIndex(severity->findData(QStringLiteral("critical")));
        page.findChild<QLineEdit *>()->setText(QStringLiteral("ssh key"));
        query = QUrlQuery(page.query());
        QCOMPARE(query.queryItemValue(QStringLiteral("category")), QStringLiteral("security"));
        QCOMPARE(query.queryItemValue(QStringLiteral("severity")), QStringLiteral("critical"));
        QCOMPARE(query.queryItemValue(QStringLiteral("search"), QUrl::FullyDecoded), QStringLiteral("ssh key"));
    }

    void eventsAreShownReadOnly()
    {
        ApiClient api(QStringLiteral("https://127.0.0.1:1"), QString());
        EventsPage page(&api);
        QJsonObject event{{"public_id", ""}, {"severity", "high"}, {"category", "security"},
                          {"created_at", "2026-12-31T10:00:00+00:00"}, {"description", "key on mine (mine)"},
                          {"source", "agent"}, {"details", QJsonObject{{"server", "mine"}}}};
        page.showEvents({{"events", QJsonArray{event}},
                         {"pagination", QJsonObject{{"total", 1}, {"total_pages", 1}}}});
        auto *table = page.findChild<QTableWidget *>();
        QCOMPARE(table->rowCount(), 1);
        QCOMPARE(table->item(0, 3)->text(), QStringLiteral("mine"));
        QVERIFY(table->editTriggers() == QAbstractItemView::NoEditTriggers);
        page.showEvent(event);
        auto *details = page.findChild<QPlainTextEdit *>();
        QVERIFY(details->isReadOnly());
        QVERIFY(details->toPlainText().contains(QStringLiteral("key on mine")));
    }

    void chartDrawsOnlyMeasuredValues()
    {
        MetricChart chart(QStringLiteral("CPU"), QStringLiteral("%"), 100);
        chart.setPoints(QJsonArray{QJsonObject{{"at", "2026-12-31T10:00:00+00:00"}, {"value", 12.5}},
                                   QJsonObject{{"at", "not a time"}, {"value", 50}},
                                   QJsonObject{{"at", "2026-12-31T10:05:00+00:00"}}},
                        true);
        QCOMPARE(chart.pointCount(), 1);
        chart.setPoints({}, false);
        QCOMPARE(chart.pointCount(), 0);
        chart.resize(300, 160);
        chart.grab();  // paints "not collected" without crashing
    }
};

QTEST_MAIN(ViewerTest)
#include "viewer_test.moc"
