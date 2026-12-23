#ifndef ADMINISTRATORSVIEW_H
#define ADMINISTRATORSVIEW_H

#include <QHash>
#include <QJsonArray>
#include <QJsonObject>
#include <QWidget>

class AdministratorNodeItem;
class MapCanvas;
class QFrame;
class QGraphicsScene;
class QLabel;
class QPushButton;
class QTimer;

// The Access page: administrators as a chart. Super Administrators are at the
// top, the other roles are columns below them.
class AdministratorsView final : public QWidget
{
    Q_OBJECT

public:
    explicit AdministratorsView(QWidget *parent = nullptr);

    void showAdministrators(const QJsonArray& administrators);
    void showStatus(const QString& text, bool error = false);
    // For users who may not manage administrators.
    void showDenied(const QString& text);
    bool isLoaded() const { return loaded_; }
    void selectAdministrator(const QString& publicId);

    // "registration" of an administrator in words.
    static QString registrationText(const QJsonObject& administrator);

signals:
    void createRequested();
    void refreshRequested();
    void detailsRequested(const QString& publicId);
    void invitationRequested(const QString& publicId);

protected:
    void showEvent(QShowEvent *event) override;
    void hideEvent(QHideEvent *event) override;

private:
    void buildScene();
    void updateDetails();

    QJsonArray administrators_;
    QHash<QString, AdministratorNodeItem*> items_;
    QString selectedId_;
    bool loaded_ = false;

    QGraphicsScene *scene_ = nullptr;
    MapCanvas *canvas_ = nullptr;
    QLabel *statusLabel_ = nullptr;
    QFrame *detailsPanel_ = nullptr;
    QLabel *detailsTitle_ = nullptr;
    QLabel *detailsText_ = nullptr;
    QPushButton *createButton_ = nullptr;
    QPushButton *refreshButton_ = nullptr;
    QPushButton *invitationButton_ = nullptr;
    QTimer *timer_ = nullptr;
};

#endif // ADMINISTRATORSVIEW_H
