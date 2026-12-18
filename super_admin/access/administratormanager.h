#pragma once

#include <QJsonArray>
#include <QJsonObject>
#include <QObject>
#include <QPointer>

class QWidget;
class AdministratorsView;
class InfrastructureManager;

class AdministratorManager : public QObject
{
    Q_OBJECT

public:
    AdministratorManager(
        InfrastructureManager* infrastructure,
        QWidget* dialogParent,
        QObject* parent = nullptr);

    // Содержимое страницы Access: схема администраторов.
    QWidget* createView(QWidget* parent);

public slots:
    // Загружает дерево инфраструктуры и открывает форму создания.
    void createAdministrator();

    // Перезагружает список администраторов.
    void refreshAdministrators();

    // Новая ссылка для администратора, который ещё не зарегистрировался.
    void recreateInvitation(const QString& publicId);

private:
    void showCreateDialog(
        const QJsonArray& dataCenters,
        const QJsonArray& unassignedZones);

    void showCredentialsDialog(
        const QString& heading,
        const QJsonObject& credentials,
        const QString& temporaryPassword,
        const QString& link);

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
    QPointer<AdministratorsView> view_;
};