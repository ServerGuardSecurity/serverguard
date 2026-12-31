#ifndef MONITORINGPAGE_H
#define MONITORINGPAGE_H

#include "viewerpage.h"

#include <QDateTime>
#include <QJsonArray>
#include <QJsonObject>
#include <QList>
#include <QPointF>

class QComboBox;
class QLabel;

// A line of measured values over time, drawn without any chart library. An
// empty series says that the agent does not collect the value: nothing is
// invented in its place.
class MetricChart final : public QWidget
{
    Q_OBJECT

public:
    MetricChart(const QString &title, const QString &unit, double maximum, QWidget *parent = nullptr);

    // points: [{"at": ISO time, "value": number}]
    void setPoints(const QJsonArray &points, bool collected);
    int pointCount() const { return int(points_.size()); }

protected:
    void paintEvent(QPaintEvent *event) override;

private:
    QString title_;
    QString unit_;
    double maximum_ = 0;  // 0: from the values
    bool collected_ = true;
    QList<std::pair<QDateTime, double>> points_;
};

// Monitoring: the present values of one server and their history.
class MonitoringPage final : public ViewerPage
{
    Q_OBJECT

public:
    explicit MonitoringPage(ApiClient *api, QWidget *parent = nullptr);

    void reload() override;
    void showServer(const QString &publicId);
    void showCurrent(const QJsonObject &server);
    void showHistory(const QJsonObject &answer);

private:
    void loadList();
    void loadServer();

    QString current_;
    QComboBox *choice_ = nullptr;
    QComboBox *period_ = nullptr;
    QLabel *values_ = nullptr;
    MetricChart *cpu_ = nullptr;
    MetricChart *memory_ = nullptr;
    MetricChart *disk_ = nullptr;
    MetricChart *processes_ = nullptr;
};

#endif // MONITORINGPAGE_H
