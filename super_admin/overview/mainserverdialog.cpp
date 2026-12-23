#include "mainserverdialog.h"

#include "servergaugewidgets.h"

#include <QColor>
#include <QGridLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QObject>
#include <QPushButton>
#include <QVBoxLayout>

namespace
{

QString bytesSummary(qint64 used, qint64 free, qint64 total)
{
    if (total <= 0)
        return QObject::tr("No data");

    return QObject::tr("%1 used / %2 free / %3 total")
        .arg(formatByteSize(used))
        .arg(formatByteSize(free))
        .arg(formatByteSize(total));
}

void updateGauge(CircularGaugeWidget *gauge, qint64 used, qint64 total)
{
    if (total <= 0)
    {
        gauge->setValue(0, QObject::tr("No data"));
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
    setWindowTitle(QObject::tr("Central server - Details"));
    setMinimumSize(720, 640);

    auto *root = new QVBoxLayout(this);
    root->setSpacing(12);

    auto *title = new QLabel(QObject::tr("Central server"), this);
    title->setObjectName("titleLabel");
    title->setStyleSheet(QStringLiteral("font-size: 16pt; font-weight: 700;"));
    root->addWidget(title);

    // ---- system information
    auto *infoBox = new QGroupBox(QObject::tr("System information"), this);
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

    usernameValue_ = addRow(QObject::tr("User:"));
    emailValue_ = addRow(QObject::tr("Email:"));
    roleValue_ = addRow(QObject::tr("Role:"));
    osValue_ = addRow(QObject::tr("OS:"));
    hostnameValue_ = addRow(QObject::tr("Hostname:"));
    kernelValue_ = addRow(QObject::tr("Kernel:"));
    cpuValue_ = addRow(QObject::tr("CPU cores:"));
    memoryValue_ = addRow(QObject::tr("Memory:"));
    storageValue_ = addRow(QObject::tr("Storage:"));
    grid->setColumnStretch(1, 1);
    root->addWidget(infoBox);

    // ---- gauges
    auto *gaugeRow = new QHBoxLayout();
    gaugeRow->setSpacing(12);
    ramGauge_ = new CircularGaugeWidget(QObject::tr("Memory"), QColor("#2E9E5B"), this);
    diskGauge_ = new CircularGaugeWidget(QObject::tr("Storage"), QColor("#3D6FB0"), this);
    gaugeRow->addWidget(ramGauge_, 1);
    gaugeRow->addWidget(diskGauge_, 1);
    root->addLayout(gaugeRow);

    // ---- live network graph
    auto *networkBox = new QGroupBox(QObject::tr("Live network traffic"), this);
    auto *networkLayout = new QVBoxLayout(networkBox);
    networkLayout->setContentsMargins(12, 18, 12, 10);
    networkGraph_ = new NetworkGraphWidget(networkBox);
    networkLayout->addWidget(networkGraph_);
    root->addWidget(networkBox, 1);

    // ---- footer
    auto *footer = new QHBoxLayout();
    footer->addStretch();
    auto *closeButton = new QPushButton(QObject::tr("Close"), this);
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