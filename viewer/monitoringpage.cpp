#include "monitoringpage.h"
#include "viewerformat.h"

#include <QComboBox>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QJsonValue>
#include <QLabel>
#include <QPainter>
#include <QPainterPath>
#include <QPointer>

#include <algorithm>

using ViewerFormat::lastSeen;
using ViewerFormat::orDash;

namespace
{

const QColor kLine(0x2F, 0x6F, 0xB3);
const QColor kGrid(0xE2, 0xE0, 0xD8);
const QColor kText(0x69, 0x67, 0x5F);

QString percentOf(const QJsonObject &part)
{
    const double total = part.value(QStringLiteral("total_bytes")).toDouble();
    const double used = part.value(QStringLiteral("used_bytes")).toDouble();
    if (total <= 0)
        return QObject::tr("not collected");
    return QStringLiteral("%1 % (%2 of %3 GiB)")
        .arg(100.0 * used / total, 0, 'f', 1)
        .arg(used / (1024.0 * 1024 * 1024), 0, 'f', 1)
        .arg(total / (1024.0 * 1024 * 1024), 0, 'f', 1);
}

QString collected(const QJsonObject &metrics, const char *name, const QString &value)
{
    return metrics.value(QLatin1String(name)).toString() == QLatin1String("collected")
               ? value : QObject::tr("not collected by this agent");
}

}  // namespace

// ============================================================================ chart

MetricChart::MetricChart(const QString &title, const QString &unit, double maximum, QWidget *parent)
    : QWidget(parent), title_(title), unit_(unit), maximum_(maximum)
{
    setMinimumHeight(150);
}

void MetricChart::setPoints(const QJsonArray &points, bool collected)
{
    collected_ = collected;
    points_.clear();
    for (const QJsonValue &value : points)
    {
        const QJsonObject point = value.toObject();
        const QDateTime at = QDateTime::fromString(point.value(QStringLiteral("at")).toString(), Qt::ISODate);
        if (at.isValid() && point.value(QStringLiteral("value")).isDouble())
            points_.append({at.toLocalTime(), point.value(QStringLiteral("value")).toDouble()});
    }
    update();
}

void MetricChart::paintEvent(QPaintEvent *)
{
    QPainter painter(this);
    painter.setRenderHint(QPainter::Antialiasing);
    painter.fillRect(rect(), Qt::white);
    painter.setPen(kGrid);
    painter.drawRect(rect().adjusted(0, 0, -1, -1));

    const QRectF area = QRectF(rect()).adjusted(48, 26, -12, -22);
    painter.setPen(kText);
    painter.drawText(QRectF(8, 4, width() - 16, 20), Qt::AlignLeft | Qt::AlignVCenter, title_);

    if (!collected_ || points_.isEmpty())
    {
        painter.drawText(area, Qt::AlignCenter,
                         collected_ ? QObject::tr("No values in this period")
                                    : QObject::tr("Not collected by the agent of this server"));
        return;
    }

    double top = maximum_;
    if (top <= 0)
    {
        for (const auto &point : points_)
            top = std::max(top, point.second);
        top = top <= 0 ? 1 : top * 1.1;
    }
    const qint64 first = points_.first().first.toMSecsSinceEpoch();
    const qint64 last = points_.last().first.toMSecsSinceEpoch();
    const double span = std::max<qint64>(1, last - first);

    painter.setPen(QPen(kGrid, 1, Qt::DotLine));
    for (int step = 0; step <= 4; ++step)
    {
        const double y = area.bottom() - area.height() * step / 4.0;
        painter.drawLine(QPointF(area.left(), y), QPointF(area.right(), y));
        painter.setPen(kText);
        painter.drawText(QRectF(0, y - 8, area.left() - 4, 16), Qt::AlignRight | Qt::AlignVCenter,
                         QStringLiteral("%1%2").arg(top * step / 4.0, 0, 'f', top >= 10 ? 0 : 1).arg(unit_));
        painter.setPen(QPen(kGrid, 1, Qt::DotLine));
    }
    painter.setPen(kText);
    painter.drawText(QRectF(area.left(), area.bottom() + 2, area.width(), 18), Qt::AlignLeft,
                     points_.first().first.toString(QStringLiteral("dd.MM HH:mm")));
    painter.drawText(QRectF(area.left(), area.bottom() + 2, area.width(), 18), Qt::AlignRight,
                     points_.last().first.toString(QStringLiteral("dd.MM HH:mm")));

    QPainterPath path;
    for (int index = 0; index < points_.size(); ++index)
    {
        const auto &[at, value] = points_.at(index);
        const QPointF point(area.left() + area.width() * double(at.toMSecsSinceEpoch() - first) / span,
                            area.bottom() - area.height() * std::clamp(value / top, 0.0, 1.0));
        if (index == 0)
            path.moveTo(point);
        else
            path.lineTo(point);
    }
    painter.setPen(QPen(kLine, 2));
    painter.drawPath(path);
    if (points_.size() == 1)
        painter.drawEllipse(path.currentPosition(), 3, 3);
}

// ============================================================================ page

MonitoringPage::MonitoringPage(ApiClient *api, QWidget *parent)
    : ViewerPage(api, QObject::tr("Monitoring"), parent)
{
    auto *top = new QHBoxLayout();
    choice_ = new QComboBox(this);
    choice_->setMinimumWidth(280);
    connect(choice_, &QComboBox::activated, this, [this](int index) { showServer(choice_->itemData(index).toString()); });
    period_ = new QComboBox(this);
    period_->addItem(QObject::tr("Last hour"), 1);
    period_->addItem(QObject::tr("Last 6 hours"), 6);
    period_->addItem(QObject::tr("Last 24 hours"), 24);
    period_->addItem(QObject::tr("Last 7 days"), 24 * 7);
    period_->setCurrentIndex(2);
    connect(period_, &QComboBox::activated, this, [this]() { loadServer(); });
    top->addWidget(new QLabel(QObject::tr("Server:"), this));
    top->addWidget(choice_, 1);
    top->addWidget(new QLabel(QObject::tr("Period:"), this));
    top->addWidget(period_);
    body()->addLayout(top);

    values_ = new QLabel(this);
    values_->setObjectName(QStringLiteral("tile"));
    values_->setWordWrap(true);
    values_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    body()->addWidget(values_);

    auto *charts = new QGridLayout();
    cpu_ = new MetricChart(QObject::tr("Processor load"), QStringLiteral("%"), 100, this);
    memory_ = new MetricChart(QObject::tr("Memory used"), QStringLiteral("%"), 100, this);
    disk_ = new MetricChart(QObject::tr("Disk used"), QStringLiteral("%"), 100, this);
    processes_ = new MetricChart(QObject::tr("Processes"), QString(), 0, this);
    charts->addWidget(cpu_, 0, 0);
    charts->addWidget(memory_, 0, 1);
    charts->addWidget(disk_, 1, 0);
    charts->addWidget(processes_, 1, 1);
    body()->addLayout(charts, 1);
}

void MonitoringPage::reload()
{
    loadList();
}

void MonitoringPage::loadList()
{
    get(QStringLiteral("/api/v1/viewer/servers"), [this](const QJsonObject &answer)
        {
            choice_->clear();
            for (const QJsonValue &value : answer.value(QStringLiteral("servers")).toArray())
            {
                const QJsonObject server = value.toObject();
                choice_->addItem(server.value(QStringLiteral("name")).toString(),
                                 server.value(QStringLiteral("public_id")).toString());
            }
            if (choice_->findData(current_) < 0)
                current_ = choice_->count() > 0 ? choice_->itemData(0).toString() : QString();
            if (current_.isEmpty())
            {
                values_->setText(QObject::tr("No servers are available for your account."));
                return;
            }
            choice_->setCurrentIndex(choice_->findData(current_));
            loadServer();
        });
}

void MonitoringPage::showServer(const QString &publicId)
{
    current_ = publicId;
    const int index = choice_->findData(publicId);
    if (index >= 0)
    {
        choice_->setCurrentIndex(index);
        loadServer();
    }
}

void MonitoringPage::loadServer()
{
    if (current_.isEmpty())
        return;
    const QString id = current_;
    api_->request("GET", QStringLiteral("/api/v1/viewer/servers/%1").arg(id),
                  [self = QPointer<MonitoringPage>(this), id](const ApiClient::Response &response)
                  {
                      if (self && response.ok && self->current_ == id)
                          self->showCurrent(response.object.value(QStringLiteral("server")).toObject());
                      else if (self && !response.ok)
                          self->setStatus(response.error, true);
                  });
    get(QStringLiteral("/api/v1/viewer/servers/%1/metrics?hours=%2").arg(id).arg(period_->currentData().toInt()),
        [this, id](const QJsonObject &answer)
        {
            if (current_ == id)
                showHistory(answer);
        });
}

void MonitoringPage::showCurrent(const QJsonObject &server)
{
    const QJsonObject system = server.value(QStringLiteral("system")).toObject();
    const QJsonObject metrics = server.value(QStringLiteral("metrics")).toObject();
    const QJsonObject agent = server.value(QStringLiteral("agent")).toObject();
    const QJsonValue services = server.value(QStringLiteral("services"));
    QStringList lines;
    lines << QObject::tr("Measured: %1").arg(lastSeen(system.value(QStringLiteral("collected_at"))));
    lines << QObject::tr("Memory: %1").arg(collected(metrics, "memory",
                                                     percentOf(system.value(QStringLiteral("memory")).toObject())));
    lines << QObject::tr("Disk %1: %2").arg(orDash(system.value(QStringLiteral("storage")).toObject()
                                                       .value(QStringLiteral("path")).toString()),
                                            collected(metrics, "disk",
                                                      percentOf(system.value(QStringLiteral("storage")).toObject())));
    lines << QObject::tr("Processor load: %1").arg(collected(metrics, "cpu", QObject::tr("see the chart")));
    lines << QObject::tr("Network activity: %1").arg(collected(metrics, "network", QObject::tr("collected")));
    lines << QObject::tr("Processes: %1").arg(collected(metrics, "processes", QObject::tr("see the chart")));
    lines << QObject::tr("File systems: %1").arg(collected(metrics, "filesystems", QObject::tr("collected")));
    lines << QObject::tr("System services: %1")
                 .arg(collected(metrics, "services",
                                services.isArray() ? QString::number(services.toArray().size()) : QString()));
    lines << QObject::tr("ServerGuard agent: %1, version %2, last heartbeat %3")
                 .arg(agent.value(QStringLiteral("online")).toBool() ? QObject::tr("connected")
                                                                     : QObject::tr("no connection"),
                      orDash(agent.value(QStringLiteral("version")).toString()),
                      lastSeen(agent.value(QStringLiteral("last_heartbeat_at"))));
    values_->setText(lines.join(QLatin1Char('\n')));
}

void MonitoringPage::showHistory(const QJsonObject &answer)
{
    const QJsonObject series = answer.value(QStringLiteral("series")).toObject();
    const QJsonObject metrics = answer.value(QStringLiteral("metrics")).toObject();
    auto isCollected = [&metrics](const char *name)
    { return metrics.value(QLatin1String(name)).toString() == QLatin1String("collected"); };
    cpu_->setPoints(series.value(QStringLiteral("cpu")).toArray(), isCollected("cpu"));
    memory_->setPoints(series.value(QStringLiteral("memory")).toArray(), isCollected("memory"));
    disk_->setPoints(series.value(QStringLiteral("disk")).toArray(), isCollected("disk"));
    processes_->setPoints(series.value(QStringLiteral("processes")).toArray(), isCollected("processes"));
}
