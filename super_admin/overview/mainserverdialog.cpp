#include "mainserverdialog.h"

#include "servergaugewidgets.h"

#include <QColor>
#include <QGridLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QPushButton>
#include <QVBoxLayout>

namespace
{

QString bytesSummary(qint64 used, qint64 free, qint64 total)
{
    if (total <= 0)
        return QStringLiteral("No data");

    return QStringLiteral("%1 used / %2 free / %3 total")
        .arg(formatByteSize(used))
        .arg(formatByteSize(free))
        .arg(formatByteSize(total));
}

void updateGauge(CircularGaugeWidget *gauge, qint64 used, qint64 total)
{
    if (total <= 0)
    {
        gauge->setValue(0, "No data");
        return;
    }
    gauge->setValue(usagePercent(used, total),
                    formatByteSize(used) + " / " + formatByteSize(total));
}

} // namespace

// ==================================================================== construction

MainServerDialog::MainServerDialog(const MainServerSnapshot& snapshot, QWidget *parent)
    : QDialog(parent)
{
    setAttribute(Qt::WA_DeleteOnClose);
    setWindowTitle("Central server - Details");
    setMinimumSize(720, 640);

    auto *root = new QVBoxLayout(this);
    root->setSpacing(12);

    auto *title = new QLabel("Central server", this);
    title->setObjectName("titleLabel");
    root->addWidget(title);

    // ---- system information
    auto *infoBox = new QGroupBox("System information", this);
    auto *grid = new QGridLayout(infoBox);
    grid->setHorizontalSpacing(16);
    grid->setVerticalSpacing(8);

    int row = 0;
    auto addRow = [&](const QString& caption) -> QLabel *
    {
        auto *captionLabel = new QLabel(caption, infoBox);
        captionLabel->setObjectName("captionLabel");

        auto *valueLabel = new QLabel(infoBox);
        valueLabel->setWordWrap(true);
        valueLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);

        grid->addWidget(captionLabel, row, 0);
        grid->addWidget(valueLabel, row, 1);
        ++row;
        return valueLabel;
    };

    usernameValue_ = addRow("User:");
    emailValue_ = addRow("Email:");
    roleValue_ = addRow("Role:");
    osValue_ = addRow("OS:");
    hostnameValue_ = addRow("Hostname:");
    kernelValue_ = addRow("Kernel:");
    cpuValue_ = addRow("CPU cores:");
    memoryValue_ = addRow("Memory:");
    storageValue_ = addRow("Storage:");
    grid->setColumnStretch(1, 1);
    root->addWidget(infoBox);

    // ---- gauges
    auto *gaugeRow = new QHBoxLayout();
    gaugeRow->setSpacing(12);
    ramGauge_ = new CircularGaugeWidget("Memory", QColor("#35D0BA"), this);
    diskGauge_ = new CircularGaugeWidget("Storage", QColor("#5B8CFF"), this);
    gaugeRow->addWidget(ramGauge_, 1);
    gaugeRow->addWidget(diskGauge_, 1);
    root->addLayout(gaugeRow);

    // ---- live network graph
    auto *networkBox = new QGroupBox("Live network traffic", this);
    auto *networkLayout = new QVBoxLayout(networkBox);
    networkLayout->setContentsMargins(12, 18, 12, 10);
    networkGraph_ = new NetworkGraphWidget(networkBox);
    networkLayout->addWidget(networkGraph_);
    root->addWidget(networkBox, 1);

    // ---- footer
    auto *footer = new QHBoxLayout();
    footer->addStretch();
    auto *closeButton = new QPushButton("Close", this);
    closeButton->setCursor(Qt::PointingHandCursor);
    connect(closeButton, &QPushButton::clicked, this, &QWidget::close);
    footer->addWidget(closeButton);
    root->addLayout(footer);

    setSnapshot(snapshot);
}

// ==================================================================== slots

void MainServerDialog::setSnapshot(const MainServerSnapshot& s)
{
    usernameValue_->setText(s.username);
    emailValue_->setText(s.email);
    roleValue_->setText(s.role);
    osValue_->setText(s.osVersion);
    hostnameValue_->setText(s.hostname);
    kernelValue_->setText(s.kernel);
    cpuValue_->setText(QString::number(s.cpuCount));
    memoryValue_->setText(bytesSummary(s.ramUsed, s.ramFree, s.ramTotal));
    storageValue_->setText(bytesSummary(s.diskUsed, s.diskFree, s.diskTotal));

    updateGauge(ramGauge_, s.ramUsed, s.ramTotal);
    updateGauge(diskGauge_, s.diskUsed, s.diskTotal);
}

void MainServerDialog::addNetworkSample(double rxBytesPerSecond, double txBytesPerSecond)
{
    networkGraph_->addSample(rxBytesPerSecond, txBytesPerSecond);
}