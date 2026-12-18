#ifndef PROTECTEDOPERATIONDIALOG_H
#define PROTECTEDOPERATIONDIALOG_H

#include "common/apiclient.h"

#include <QDialog>

class QCheckBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QTreeWidget;

// Asks for a protected operation: shows the consequences Central has found,
// takes the reason and approves the request with the password, and with the
// security key if Central requires one. The operation itself is carried out by Central after the waiting period.
class ProtectedOperationDialog final : public QDialog
{
public:
    struct Target
    {
        QString action;
        QString objectType;
        QString objectId;
        QString name;
    };

    ProtectedOperationDialog(ApiClient *api, const Target& target, QWidget *parent);

    // True when an operation was requested, approved or not.
    static bool open(ApiClient *api, const Target& target, QWidget *parent);

    void reject() override;

private:
    void loadPreview();
    void showPreview(const QJsonObject& preview);
    void request();
    void approve();
    void cancelOperation();
    void setBusy(bool busy);
    void updateButtons();
    void showMessage(const QString& text, bool error);

    ApiClient *api_;
    Target target_;
    QJsonObject preview_;
    QString operationId_;  // set as soon as Central has stored the request
    bool busy_ = false;
    bool finished_ = false;

    QLabel *level_ = nullptr;
    QLabel *consequences_ = nullptr;
    QTreeWidget *objects_ = nullptr;
    QCheckBox *children_ = nullptr;
    QLineEdit *reason_ = nullptr;
    QLabel *message_ = nullptr;
    QPushButton *withdraw_ = nullptr;
    QPushButton *close_ = nullptr;
    QPushButton *proceed_ = nullptr;
};

#endif // PROTECTEDOPERATIONDIALOG_H
