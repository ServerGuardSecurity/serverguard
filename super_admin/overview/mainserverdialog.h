#ifndef MAINSERVERDIALOG_H
#define MAINSERVERDIALOG_H

#include "common/serverdata.h"

#include <QDialog>

class CircularGaugeWidget;
class NetworkGraphWidget;
class QLabel;

// Full information about the central server.
// Opened by clicking the main card. The owner connects the controller
// signals to the slots below, so the dialog stays live while it is open.
class MainServerDialog : public QDialog
{
    Q_OBJECT

public:
    explicit MainServerDialog(const MainServerSnapshot& snapshot, QWidget *parent = nullptr);

public slots:
    void setSnapshot(const MainServerSnapshot& snapshot);
    void addNetworkSample(double rxBytesPerSecond, double txBytesPerSecond);

private:
    QLabel *usernameValue_ = nullptr;
    QLabel *emailValue_ = nullptr;
    QLabel *roleValue_ = nullptr;
    QLabel *osValue_ = nullptr;
    QLabel *hostnameValue_ = nullptr;
    QLabel *kernelValue_ = nullptr;
    QLabel *cpuValue_ = nullptr;
    QLabel *memoryValue_ = nullptr;
    QLabel *storageValue_ = nullptr;

    CircularGaugeWidget *ramGauge_ = nullptr;
    CircularGaugeWidget *diskGauge_ = nullptr;
    NetworkGraphWidget *networkGraph_ = nullptr;
};

#endif // MAINSERVERDIALOG_H