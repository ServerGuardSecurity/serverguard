#ifndef REPORTSVIEW_H
#define REPORTSVIEW_H

#include "common/apiclient.h"

#include <QWidget>

class QComboBox;
class QLabel;
class QSpinBox;
class QTabWidget;
class QTreeWidget;

// Reports of Central over one's own access: the state of the infrastructure
// (IT, OT or both) and, for those who may see it, of security.
class ReportsView : public QWidget
{
public:
    ReportsView(ApiClient* api, bool infrastructure, bool security, QWidget* parent = nullptr);

    void reload();

private:
    void loadInfrastructure();
    void loadSecurity();

    ApiClient* api_;
    QTabWidget* tabs_ = nullptr;
    QComboBox* domain_ = nullptr;
    QSpinBox* days_ = nullptr;
    QLabel* totals_ = nullptr;
    QTreeWidget* networks_ = nullptr;
    QTreeWidget* silent_ = nullptr;
    QSpinBox* securityDays_ = nullptr;
    QLabel* securitySummary_ = nullptr;
    QTreeWidget* violations_ = nullptr;
    QLabel* status_ = nullptr;
    bool infrastructure_;
    bool security_;
};

#endif // REPORTSVIEW_H
