#ifndef AGENTCONTROLPANEL_H
#define AGENTCONTROLPANEL_H

#include <QHash>
#include <QJsonArray>
#include <QJsonObject>
#include <QString>
#include <QStringList>
#include <QWidget>

class QAbstractButton;
class QLabel;
class QNetworkAccessManager;
class QNetworkReply;
class QPushButton;
class QSpinBox;
class QTimer;
class QVBoxLayout;

// Remote control of one server's agent: module switches, check intervals and
// restart. Changes go to Central; the agent picks them up with its next
// heartbeat, until then they are shown as "being applied".
class AgentControlPanel : public QWidget
{
    Q_OBJECT

public:
    AgentControlPanel(
        const QString& apiBaseUrl,
        const QString& token,
        const QString& trustedCertificateFingerprint,
        const QString& serverPublicId,
        QWidget *parent = nullptr);

    // Shows the "agent" object returned by Central.
    void applyAgent(const QJsonObject& agent);

protected:
    void showEvent(QShowEvent *event) override;
    void hideEvent(QHideEvent *event) override;

private:
    struct ModuleRow
    {
        QAbstractButton *toggle = nullptr;
        QLabel *status = nullptr;
    };

    void setupUi();
    void rebuildRows(const QJsonArray& modules);
    void updateControls();
    void showMessage(const QString& text, bool isError);

    void load();
    void sendChange(const QJsonObject& change);
    void handleReply(QNetworkReply *reply, bool isChange);
    void onToggled(const QString& name, const QString& title, bool enabled);

    QString m_url;
    QString m_token;
    QString m_fingerprint;

    QNetworkAccessManager *m_network = nullptr;
    QTimer *m_timer = nullptr;
    QNetworkReply *m_loadReply = nullptr;
    bool m_sending = false;
    bool m_canChange = false;
    bool m_intervalsEdited = false;

    QLabel *m_agentStatus = nullptr;
    QLabel *m_message = nullptr;
    QVBoxLayout *m_rowsLayout = nullptr;
    QStringList m_moduleNames;
    QHash<QString, ModuleRow> m_rows;
    QSpinBox *m_telemetryInterval = nullptr;
    QSpinBox *m_securityInterval = nullptr;
    QPushButton *m_saveIntervals = nullptr;
    QPushButton *m_restart = nullptr;
};

#endif // AGENTCONTROLPANEL_H
