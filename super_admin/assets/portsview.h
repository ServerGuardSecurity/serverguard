#ifndef PORTSVIEW_H
#define PORTSVIEW_H

#include "common/apiclient.h"

#include <QJsonArray>
#include <QJsonObject>
#include <QString>
#include <QWidget>

class QComboBox;
class QLabel;
class QLineEdit;
class QTimer;
class QTreeWidget;

// Open ports of one server as its agent sees them. Only shows: nothing on the
// server can be changed here.
class PortsView : public QWidget
{
    Q_OBJECT

public:
    PortsView(
        const QString& apiBaseUrl,
        const QString& trustedFingerprints,
        const QString& serverPublicId,
        QWidget *parent = nullptr);

    // Shows an answer of Central.
    void apply(const QJsonObject& answer);

protected:
    void showEvent(QShowEvent *event) override;
    void hideEvent(QHideEvent *event) override;

private:
    void setupUi();
    void load();
    void showStatus(const QString& text, const QString& color);
    void fillList();
    void showDetails();

    QString m_path;
    ApiClient *m_api = nullptr;
    QTimer *m_timer = nullptr;
    bool m_loading = false;
    QJsonArray m_ports;

    QLabel *m_status = nullptr;
    QLabel *m_summary = nullptr;
    QLabel *m_connections = nullptr;
    QComboBox *m_filter = nullptr;
    QLineEdit *m_search = nullptr;
    QTreeWidget *m_list = nullptr;
    QLabel *m_details = nullptr;
};

#endif // PORTSVIEW_H
