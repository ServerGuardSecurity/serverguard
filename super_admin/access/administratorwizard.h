#ifndef ADMINISTRATORWIZARD_H
#define ADMINISTRATORWIZARD_H

#include "common/access/scopetree.h"
#include "common/apiclient.h"

#include <QDateTime>
#include <QHash>
#include <QJsonObject>
#include <QList>
#include <QString>
#include <QStringList>
#include <QWizard>

class QComboBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QTreeWidget;

// Creating an administrator step by step (1.13.0): the person, one or more
// roles with their periods, the access of every role on its own, exceptions,
// and a last look before the invitation is made. Central checks everything
// again: a creator who is not a Super Administrator gives nothing beyond
// their own permissions and access (delegation_denied).
class AdministratorWizard : public QWizard
{
public:
    struct RoleChoice
    {
        QString code;
        QDateTime expiresAt;  // invalid: no end
        QList<ScopeTree::Node> access;
    };

    struct Data
    {
        QString firstName, lastName, username, email;
        QString reason;
        QList<RoleChoice> roles;  // the first is the main role
        QList<ScopeTree::Node> denies;
        int invitationMinutes = 15;  // 0: no end

        QJsonObject toJson() const;
        QStringList problems() const;
    };

    AdministratorWizard(ApiClient* api, QWidget* parent = nullptr);

    const Data& data() const { return data_; }

protected:
    bool validateCurrentPage() override;

private:
    void loadRoles();
    void saveAccessOfCurrentRole();
    void showAccessOf(const QString& code);
    void collectRoles();
    void showReview();
    bool submit();
    void showResult(const QJsonObject& answer);

    ApiClient* api_;
    Data data_;
    QHash<QString, QJsonObject> catalog_;  // role code -> role of Central

    QLineEdit* firstName_ = nullptr;
    QLineEdit* lastName_ = nullptr;
    QLineEdit* username_ = nullptr;
    QLineEdit* email_ = nullptr;
    QTreeWidget* roles_ = nullptr;
    QLineEdit* reason_ = nullptr;
    QComboBox* accessRole_ = nullptr;
    ScopeTree* access_ = nullptr;
    QString accessShown_;
    QHash<QString, QList<ScopeTree::Node>> accessByRole_;
    ScopeTree* denies_ = nullptr;
    QComboBox* invitation_ = nullptr;
    QPlainTextEdit* review_ = nullptr;
    QLabel* status_ = nullptr;
    bool submitted_ = false;
};

#endif // ADMINISTRATORWIZARD_H
