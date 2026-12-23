#ifndef SECURITYKEYSVIEW_H
#define SECURITYKEYSVIEW_H

#include "common/apiclient.h"

#include <QHash>
#include <QJsonObject>
#include <QWidget>

class QLabel;
class QPushButton;
class QTreeWidget;

// Security keys: the own ones, and those of everybody for a Super Administrator.
class SecurityKeysView final : public QWidget
{
public:
    explicit SecurityKeysView(ApiClient *api, QWidget *parent = nullptr);

    void reload();

protected:
    void showEvent(QShowEvent *event) override;

private:
    QJsonObject selected() const;
    void registerKey(const QString& kind);
    void confirmKey();
    void revokeKey();
    void updateButtons();
    void showStatus(const QString& text, bool error);

    ApiClient *api_;
    QTreeWidget *list_ = nullptr;
    QLabel *details_ = nullptr;
    QLabel *status_ = nullptr;
    QPushButton *primary_ = nullptr;
    QPushButton *backup_ = nullptr;
    QPushButton *confirm_ = nullptr;
    QPushButton *revoke_ = nullptr;
    QHash<QString, QJsonObject> keys_;
    bool working_ = false;
};

#endif // SECURITYKEYSVIEW_H
