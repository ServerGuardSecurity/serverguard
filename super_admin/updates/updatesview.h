#ifndef UPDATESVIEW_H
#define UPDATESVIEW_H

#include "common/apiclient.h"

#include <QJsonArray>
#include <QJsonObject>
#include <QWidget>

#include <functional>

class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QTabWidget;
class QTimer;
class QTreeWidget;

// Updates of this program, Central and the agents: what is there, who gets it,
// how it goes. Central decides what is allowed; the installers decide by
// signatures what is genuine.
class UpdatesView final : public QWidget
{
public:
    explicit UpdatesView(ApiClient *api, QWidget *parent = nullptr);

    void reload();

protected:
    void showEvent(QShowEvent *event) override;
    void hideEvent(QHideEvent *event) override;

private:
    QWidget *createOverview();
    QWidget *createServers();
    QWidget *createPlans();
    QWidget *createSettings();

    void loadOverview();
    void showOverview(const QJsonObject& overview);
    void lookAtDesktop();
    void showDesktop(const QJsonObject& answer);
    void loadServers();
    void showServers(const QJsonArray& servers);
    void loadPlans();
    void loadPlan();
    void showPlan(const QJsonObject& plan);
    void showSettings(const QJsonObject& settings);
    void saveSettings();

    void updateCentral(const QJsonObject& release);
    void updateAgents(const QString& kind);
    void createPlan(const QJsonObject& request);
    void confirmPlan(const QJsonObject& answer);
    void control(const QString& command, const QString& question);
    void showStatus(const QString& text, bool error);

    ApiClient *api_;
    QTimer *timer_ = nullptr;
    QTabWidget *tabs_ = nullptr;
    QLabel *status_ = nullptr;
    bool canManage_ = false;
    bool working_ = false;

    QLabel *desktop_ = nullptr;
    QPushButton *desktopUpdate_ = nullptr;
    QPushButton *desktopRollback_ = nullptr;
    QLabel *central_ = nullptr;
    QPushButton *centralUpdate_ = nullptr;
    QLabel *agents_ = nullptr;
    QLabel *news_ = nullptr;
    QLabel *source_ = nullptr;
    QPushButton *check_ = nullptr;
    QJsonObject policy_;
    QJsonObject centralRelease_;
    QJsonObject agentRelease_;

    QTreeWidget *servers_ = nullptr;
    QComboBox *place_ = nullptr;
    QPushButton *serversUpdate_ = nullptr;
    QPushButton *serversRollback_ = nullptr;
    QComboBox *component_ = nullptr;

    QTreeWidget *plans_ = nullptr;
    QTreeWidget *jobs_ = nullptr;
    QLabel *plan_ = nullptr;
    QPushButton *pause_ = nullptr;
    QPushButton *resume_ = nullptr;
    QPushButton *cancel_ = nullptr;
    QString planId_;

    QComboBox *centralChannel_ = nullptr;
    QComboBox *agentChannel_ = nullptr;
    QComboBox *desktopChannel_ = nullptr;
    QLineEdit *pinned_ = nullptr;
    QLineEdit *minimum_ = nullptr;
    QPushButton *save_ = nullptr;
    bool settingsShown_ = false;
};

#endif // UPDATESVIEW_H
