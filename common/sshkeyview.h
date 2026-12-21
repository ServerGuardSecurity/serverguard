#ifndef SSHKEYVIEW_H
#define SSHKEYVIEW_H

#include <QWidget>

class QLabel;
class QLineEdit;
class QPushButton;

// Settings > SSH key: the key of this computer (SshIdentity), its fingerprint
// and public key, and removing it from this computer or from a server.
class SshKeyView final : public QWidget
{
    Q_OBJECT

public:
    explicit SshKeyView(QWidget* parent = nullptr);

private:
    void reload();
    void create();
    void replace();
    void deleteLocal();
    void revokeOnServer();

    QLabel* status_ = nullptr;
    QLineEdit* publicKey_ = nullptr;
    QPushButton* copy_ = nullptr;
    QPushButton* create_ = nullptr;
    QPushButton* replace_ = nullptr;
    QPushButton* delete_ = nullptr;
    QPushButton* revoke_ = nullptr;
};

#endif // SSHKEYVIEW_H
