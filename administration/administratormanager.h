#pragma once

#include <QJsonArray>
#include <QJsonObject>
#include <QObject>
#include <QPointer>

class QLabel;
class QVBoxLayout;
class QWidget;
class InfrastructureManager;

class AdministratorManager : public QObject
{
    Q_OBJECT

public:
    AdministratorManager(
        InfrastructureManager* infrastructure,
        QWidget* dialogParent,
        QObject* parent = nullptr);

    // Панель со списком администраторов (карточки). Родитель — страница Access.
    QWidget* createListPanel(QWidget* parent);

public slots:
    // Загружает дерево инфраструктуры и открывает форму создания.
    void createAdministrator();

    // Перезагружает список администраторов.
    void refreshAdministrators();

private:
    void showCreateDialog(
        const QJsonArray& dataCenters,
        const QJsonArray& unassignedZones);

    void showCredentialsDialog(
        const QJsonObject& credentials,
        const QString& temporaryPassword,
        const QString& link);

    void populateList(const QJsonArray& administrators);
    void showDetails(const QString& publicId);

    void showDetailDialog(
        const QJsonObject& administrator,
        const QJsonArray& dataCenters,
        const QJsonArray& unassignedZones);

    // Диалог изменения доступа. Возвращает true, если пользователь нажал OK.
    bool showAccessDialog(
        const QJsonObject& administrator,
        const QJsonArray& dataCenters,
        const QJsonArray& unassignedZones,
        QJsonArray& grants);

    InfrastructureManager* infrastructure_ = nullptr;
    QPointer<QWidget> dialogParent_;
    QPointer<QVBoxLayout> listLayout_;
    QPointer<QLabel> listStatus_;
};