#include "reportsview.h"

#include "workparts.h"

#include "common/uistrings.h"

#include <QComboBox>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QJsonObject>
#include <QLabel>
#include <QPointer>
#include <QPushButton>
#include <QSpinBox>
#include <QTabWidget>
#include <QTreeWidget>
#include <QTreeWidgetItem>
#include <QVBoxLayout>

using namespace WorkParts;

namespace
{

QString violationText(const QJsonObject& item)
{
    const QString kind = item.value("kind"_s).toString();
    const QString detail = item.value("detail"_s).toString();
    if (kind == "port_not_allowed"_s)
        return QObject::tr("Port %1 is open (%2), the policy does not allow it")
            .arg(detail, item.value("exposure"_s).toString());
    if (kind == "module_missing"_s)
        return QObject::tr("Module %1 does not run").arg(detail);
    if (kind == "module_disabled"_s)
        return QObject::tr("Module %1 is turned off").arg(detail);
    if (kind == "module_failing"_s)
        return QObject::tr("Module %1 fails: %2").arg(detail, item.value("error"_s).toString());
    return kind;
}

}

ReportsView::ReportsView(ApiClient* api, bool infrastructure, bool security, QWidget* parent)
    : QWidget(parent), api_(api), infrastructure_(infrastructure), security_(security)
{
    auto* layout = new QVBoxLayout(this);
    tabs_ = new QTabWidget(this);
    tabs_->setTabBarAutoHide(true);

    if (infrastructure_)
    {
        auto* page = new QWidget;
        auto* pageLayout = new QVBoxLayout(page);
        auto* bar = new QHBoxLayout;
        domain_ = new QComboBox(page);
        domain_->addItem(QObject::tr("Whole infrastructure"), "all"_s);
        domain_->addItem(QObject::tr("IT only"), "it"_s);
        domain_->addItem(QObject::tr("OT only"), "ot"_s);
        days_ = new QSpinBox(page);
        days_->setRange(1, 365);
        days_->setValue(7);
        days_->setSuffix(QObject::tr(" days of events"));
        auto* refresh = new QPushButton(QObject::tr("Build"), page);
        bar->addWidget(domain_);
        bar->addWidget(days_);
        bar->addStretch(1);
        bar->addWidget(refresh);
        totals_ = statusLine(page);
        networks_ = table({QObject::tr("Data center / network"), QObject::tr("Type"), QObject::tr("Servers"),
                           QObject::tr("Reporting"), QObject::tr("Silent"), QObject::tr("Never reported"),
                           QObject::tr("Open maintenance"), QObject::tr("Events"), QObject::tr("High and critical")},
                          page);
        networks_->setRootIsDecorated(true);
        silent_ = table({QObject::tr("Silent server"), QObject::tr("Network"), QObject::tr("Data center"),
                         QObject::tr("Criticality"), QObject::tr("Last heartbeat")}, page);
        pageLayout->addLayout(bar);
        pageLayout->addWidget(totals_);
        pageLayout->addWidget(networks_, 3);
        pageLayout->addWidget(silent_, 2);
        tabs_->addTab(page, QObject::tr("Infrastructure"));
        connect(refresh, &QPushButton::clicked, this, &ReportsView::loadInfrastructure);
    }
    if (security_)
    {
        auto* page = new QWidget;
        auto* pageLayout = new QVBoxLayout(page);
        auto* bar = new QHBoxLayout;
        securityDays_ = new QSpinBox(page);
        securityDays_->setRange(1, 365);
        securityDays_->setValue(30);
        securityDays_->setSuffix(QObject::tr(" days"));
        auto* refresh = new QPushButton(QObject::tr("Build"), page);
        bar->addWidget(securityDays_);
        bar->addStretch(1);
        bar->addWidget(refresh);
        securitySummary_ = statusLine(page);
        securitySummary_->setStyleSheet(QString());
        violations_ = table({QObject::tr("Server"), QObject::tr("Policy"), QObject::tr("Violation")}, page);
        pageLayout->addLayout(bar);
        pageLayout->addWidget(securitySummary_);
        pageLayout->addWidget(new QLabel(QObject::tr("Current policy violations"), page));
        pageLayout->addWidget(violations_, 1);
        tabs_->addTab(page, QObject::tr("Security"));
        connect(refresh, &QPushButton::clicked, this, &ReportsView::loadSecurity);
    }
    layout->addWidget(tabs_, 1);
    status_ = statusLine(this);
    layout->addWidget(status_);
}

void ReportsView::reload()
{
    if (infrastructure_)
        loadInfrastructure();
    if (security_)
        loadSecurity();
}

void ReportsView::loadInfrastructure()
{
    const QString path = "/api/v1/reports/infrastructure?domain=%1&days=%2"_s.arg(domain_->currentData().toString())
                             .arg(days_->value());
    api_->request("GET", path, [self = QPointer<ReportsView>(this)](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (!response.ok)
                          return showRefusal(self->status_, response);
                      const QJsonObject totals = response.object.value("totals"_s).toObject();
                      showStatus(self->totals_,
                                 QObject::tr("Servers: %1, reporting: %2, silent: %3, never reported: %4, open "
                                             "maintenance: %5, events: %6 (high and critical: %7).")
                                     .arg(totals.value("servers"_s).toInt())
                                     .arg(totals.value("reporting"_s).toInt())
                                     .arg(totals.value("silent"_s).toInt())
                                     .arg(totals.value("never"_s).toInt())
                                     .arg(totals.value("maintenance"_s).toInt())
                                     .arg(totals.value("events"_s).toInt())
                                     .arg(totals.value("serious_events"_s).toInt()));
                      self->networks_->clear();
                      for (const QJsonValue& siteValue : response.object.value("sites"_s).toArray())
                      {
                          const QJsonObject site = siteValue.toObject();
                          auto* siteItem = new QTreeWidgetItem(self->networks_, {site.value("name"_s).toString()});
                          for (const QJsonValue& value : site.value("networks"_s).toArray())
                          {
                              const QJsonObject network = value.toObject();
                              auto* item = new QTreeWidgetItem(siteItem);
                              item->setText(0, network.value("name"_s).toString());
                              item->setText(1, network.value("domain"_s).toString().toUpper());
                              int column = 2;
                              for (const char* key : {"servers", "reporting", "silent", "never", "maintenance",
                                                      "events", "serious_events"})
                                  item->setText(column++, QString::number(network.value(QString::fromLatin1(key)).toInt()));
                              if (network.value("silent"_s).toInt() > 0)
                                  item->setForeground(4, QColor("#B64236"_s));
                          }
                          siteItem->setExpanded(true);
                      }
                      self->silent_->clear();
                      for (const QJsonValue& value : response.object.value("silent"_s).toArray())
                      {
                          const QJsonObject server = value.toObject();
                          new QTreeWidgetItem(self->silent_, {server.value("server"_s).toString(),
                                                              server.value("network"_s).toString(),
                                                              server.value("site"_s).toString(),
                                                              server.value("criticality"_s).toString(),
                                                              when(server.value("last_heartbeat_at"_s).toString())});
                      }
                      showStatus(self->status_, QObject::tr("Built %1.").arg(when(response.object.value("generated_at"_s).toString())));
                  });
}

void ReportsView::loadSecurity()
{
    api_->request("GET", "/api/v1/reports/security?days=%1"_s.arg(securityDays_->value()),
                  [self = QPointer<ReportsView>(this)](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      if (!response.ok)
                          return showRefusal(self->status_, response);
                      const QJsonObject events = response.object.value("events"_s).toObject();
                      const QJsonObject incidents = response.object.value("incidents"_s).toObject();
                      QStringList lines;
                      QStringList severities;
                      const QJsonObject bySeverity = events.value("by_severity"_s).toObject();
                      for (const QString& key : bySeverity.keys())
                          severities.append("%1 %2"_s.arg(severityText(key)).arg(bySeverity.value(key).toInt()));
                      lines << QObject::tr("Security events: %1 (%2)")
                                   .arg(events.value("total"_s).toInt())
                                   .arg(severities.join(", "_s));
                      QStringList statuses;
                      const QJsonObject byStatus = incidents.value("by_status"_s).toObject();
                      for (const QString& key : byStatus.keys())
                          statuses.append("%1 %2"_s.arg(incidentStatusText(key)).arg(byStatus.value(key).toInt()));
                      lines << QObject::tr("Incidents: opened %1, closed %2, without responsible %3; %4")
                                   .arg(incidents.value("opened"_s).toInt())
                                   .arg(incidents.value("closed"_s).toInt())
                                   .arg(incidents.value("unassigned_open"_s).toInt())
                                   .arg(statuses.join(", "_s));
                      if (!incidents.value("mean_hours_to_resolve"_s).isNull())
                          lines << QObject::tr("Average time to resolve: %1 h")
                                       .arg(incidents.value("mean_hours_to_resolve"_s).toDouble());
                      QStringList top;
                      for (const QJsonValue& pair : events.value("top_types"_s).toArray())
                          top.append("%1 (%2)"_s.arg(pair.toArray().at(0).toString()).arg(pair.toArray().at(1).toInt()));
                      if (!top.isEmpty())
                          lines << QObject::tr("Most frequent events: %1").arg(top.mid(0, 8).join(", "_s));
                      self->securitySummary_->setText(lines.join('\n'));
                      self->violations_->clear();
                      const QJsonObject violations = response.object.value("violations"_s).toObject();
                      for (const QJsonValue& value : violations.value("items"_s).toArray())
                      {
                          const QJsonObject item = value.toObject();
                          new QTreeWidgetItem(self->violations_,
                                              {item.value("server"_s).toObject().value("name"_s).toString(),
                                               item.value("policy"_s).toObject().value("name"_s).toString(),
                                               violationText(item)});
                      }
                  });
}
