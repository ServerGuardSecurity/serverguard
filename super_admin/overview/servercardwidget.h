#ifndef SERVERCARDWIDGET_H
#define SERVERCARDWIDGET_H

#include <QFrame>
#include <QString>
#include <QJsonObject>

class QLabel;
class QVBoxLayout;

class ServerCardWidget : public QFrame
{
    Q_OBJECT

public:
    enum class CardStyle { Normal, Central };

    explicit ServerCardWidget(const QJsonObject& serverData,
                              const QString& dataCenterName,
                              const QString& networkName,
                              const QString& groupName,
                              CardStyle style = CardStyle::Normal,
                              QWidget *parent = nullptr);

    QString publicId() const { return m_publicId; }
    QString serverName() const { return m_serverName; }

signals:
    void clicked(const QString& publicId);

protected:
    void mousePressEvent(QMouseEvent *event) override;
    void enterEvent(QEnterEvent *event) override;
    void leaveEvent(QEvent *event) override;

private:
    void setupUi();
    QString formatStatus(const QString& status) const;
    QColor statusColor(const QString& status) const;

    QString m_publicId;
    QString m_serverName;
    QString m_hostname;
    QString m_managementIp;
    QString m_publicIp;
    QString m_status;
    QString m_agentVersion;
    QString m_dataCenterName;
    QString m_networkName;
    QString m_groupName;
    CardStyle m_style;

    QLabel *m_nameLabel = nullptr;
    QLabel *m_hostnameLabel = nullptr;
    QLabel *m_ipLabel = nullptr;
    QLabel *m_locationLabel = nullptr;
    QLabel *m_statusLabel = nullptr;
    QLabel *m_agentLabel = nullptr;
    QLabel *m_centralBadge = nullptr;
};

#endif // SERVERCARDWIDGET_H