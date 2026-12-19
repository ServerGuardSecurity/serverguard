#ifndef OPERATIONTEXTS_H
#define OPERATIONTEXTS_H

#include "common/apiclient.h"

#include <QDateTime>
#include <QHash>
#include <QJsonObject>
#include <QString>

// Texts about protected operations and security keys, the same in all windows.
namespace OperationTexts
{

inline QString lookUp(const QHash<QString, QString>& names, const QString& key)
{
    return names.value(key, key);
}

inline QString action(const QString& key)
{
    static const QHash<QString, QString> names = {
        {"infrastructure.archive", QStringLiteral("Удаление в архив")},
        {"administrator.delete", QStringLiteral("Удаление администратора")},
        {"administrator.grant_global", QStringLiteral("Выдача полного доступа")},
        {"administrator.promote_super", QStringLiteral("Назначение Super Administrator")},
        {"update.agents", QStringLiteral("Обновление агентов")}, {"update.central", QStringLiteral("Обновление Central")}};
    return lookUp(names, key);
}

inline QString objectType(const QString& key)
{
    static const QHash<QString, QString> names = {
        {"data_center", QStringLiteral("Дата-центр")}, {"network_zone", QStringLiteral("Сеть")},
        {"server_group", QStringLiteral("Группа")}, {"server", QStringLiteral("Сервер")},
        {"agent", QStringLiteral("Агент")}, {"administrator", QStringLiteral("Администратор")},
        {"subnet", QStringLiteral("Подсеть")}, {"gateway", QStringLiteral("Шлюз")},
        {"vpn_network", QStringLiteral("VPN-сеть")}, {"update_plan", QStringLiteral("План обновления")}};
    return lookUp(names, key);
}

inline QString status(const QString& key)
{
    static const QHash<QString, QString> names = {
        {"PENDING_APPROVAL", QStringLiteral("Ждёт подтверждения")}, {"WAITING", QStringLiteral("Период ожидания")},
        {"EXECUTED", QStringLiteral("Выполнена")}, {"REJECTED", QStringLiteral("Отклонена")},
        {"CANCELLED", QStringLiteral("Отменена")}, {"EXPIRED", QStringLiteral("Срок истёк")},
        {"FAILED", QStringLiteral("Не выполнена")}};
    return lookUp(names, key);
}

inline QString event(const QString& key)
{
    static const QHash<QString, QString> names = {
        {"created", QStringLiteral("Создана")}, {"approved", QStringLiteral("Подтверждена")},
        {"waiting", QStringLiteral("Начался период ожидания")}, {"reminder", QStringLiteral("Скоро будет выполнена")},
        {"executed", QStringLiteral("Выполнена")}, {"rejected", QStringLiteral("Отклонена")},
        {"cancelled", QStringLiteral("Отменена")}, {"expired", QStringLiteral("Срок истёк")},
        {"failed", QStringLiteral("Не выполнена, ничего не изменено")}};
    return lookUp(names, key);
}

// What Central answers with "code"; its own message is in English.
inline QString reason(const QString& code)
{
    static const QHash<QString, QString> names = {
        {"object_changed", QStringLiteral("Объект изменился после запроса. Проверьте последствия ещё раз.")},
        {"has_children", QStringLiteral("Внутри есть другие объекты. Подтвердите, что их тоже нужно удалить.")},
        {"blocked", QStringLiteral("Удалить нельзя: от объекта зависит активная VPN-сеть.")},
        {"release_revoked", QStringLiteral("Эта версия отозвана разработчиком. Создайте обновление заново.")},
        {"release_unavailable", QStringLiteral("Версия отозвана. Создайте обновление заново.")},
        {"central_update_open", QStringLiteral("Другое обновление Central ещё не завершено.")},
        {"busy", QStringLiteral("Другое обновление Central ещё не завершено.")},
        {"operation_exists", QStringLiteral("Для этого объекта уже есть открытая операция. Она на странице Operations.")},
        {"too_many_operations", QStringLiteral("Слишком много открытых операций. Завершите или отмените часть из них.")},
        {"reason_required", QStringLiteral("Укажите причину, не короче 5 символов.")},
        {"not_found", QStringLiteral("Объект не найден или у вас нет к нему доступа.")},
        {"not_permitted", QStringLiteral("У вас нет права на это действие. Защищённые операции доступны только "
                                        "Super Administrator.")},
        {"no_second_super_admin", QStringLiteral("Операция заблокирована: её должен подтвердить второй Super Administrator, "
                                                 "а его нет. Назначить его может root на Central (security_admin.py appoint).")},
        {"confirmation_required", QStringLiteral("Без пароля операция не подтверждается.")},
        {"security_key_required", QStringLiteral("Central требует ключ безопасности, одного пароля недостаточно.")},
        {"not_open", QStringLiteral("Операция или ключ уже не ждёт подтверждения.")},
        {"own_account", QStringLiteral("Это действие нельзя выполнить со своей учётной записью.")},
        {"not_applicable", QStringLiteral("Администратор не активен, ещё не зарегистрировался или уже Super Administrator.")},
        {"same_person", QStringLiteral("Вы уже подтвердили эту операцию. Второе подтверждение даёт другой человек.")},
        {"already_approved", QStringLiteral("Это подтверждение уже получено.")},
        {"approver_not_independent", QStringLiteral("Вас пригласил один администратор, поэтому второе подтверждение "
                                                   "возможно только после проверки на Central (security_admin.py appoint).")},
        {"approver_too_new", QStringLiteral("Вы стали Super Administrator меньше 24 часов назад.")},
        {"approval_invalid", QStringLiteral("Подтверждение относится к другой операции.")},
        {"security_key_invalid", QStringLiteral("Нет действующего ключа безопасности. Зарегистрируйте ключ: "
                                               "Operations, вкладка «Ключи безопасности».")},
        {"security_key_too_new", QStringLiteral("Ключ подтверждён меньше 24 часов назад и для CRITICAL ещё не подходит.")},
        {"security_key_not_vouched", QStringLiteral("Для второго подтверждения ключ должен быть подтверждён на Central "
                                                   "(security_admin.py confirm-key).")},
        {"security_key_cloned", QStringLiteral("Счётчик ключа пошёл назад: возможно, существует его копия. Отзовите этот ключ.")},
        {"security_key_revoked", QStringLiteral("Ключ, которым подтверждали операцию, отозван.")},
        {"signature_invalid", QStringLiteral("Central не принял подпись ключа.")},
        {"registration_invalid", QStringLiteral("Central не принял этот ключ. Нужна разрешённая модель с PIN-кодом.")},
        {"response_invalid", QStringLiteral("Central не принял ответ ключа.")},
        {"challenge_used", QStringLiteral("Этот запрос к ключу уже использован. Начните заново.")},
        {"challenge_expired", QStringLiteral("Время на ответ ключа вышло. Начните заново.")},
        {"model_not_allowed", QStringLiteral("Эта модель ключа не разрешена на Central.")},
        {"no_models", QStringLiteral("На Central ещё не разрешена ни одна модель ключей (security_admin.py allow-model).")},
        {"key_exists", QStringLiteral("Такой ключ уже есть. Сначала отзовите старый.")},
        {"owner_key_needed", QStringLiteral("У владельца есть рабочий ключ: новый он должен подтвердить им сам.")},
        {"other_person_needed", QStringLiteral("Первый ключ подтверждает другой Super Administrator или root на Central.")},
        {"too_many_attempts", QStringLiteral("Слишком много попыток. Повторите через 10 минут.")},
        {"policy_changed", QStringLiteral("Политика безопасности изменилась после запроса.")}};
    return names.value(code);
}

inline QString error(const ApiClient::Response& response)
{
    // 404 without a code: this Central does not have the address at all.
    if (response.statusCode == 404 && response.code.isEmpty())
        return QStringLiteral("Central не поддерживает защищённые операции. Обновите его до 1.7.0.");
    const QString known = reason(response.code);
    return known.isEmpty() ? response.error : known;
}

inline QString time(const QJsonValue& seconds)
{
    return seconds.isDouble() ? QDateTime::fromSecsSinceEpoch(static_cast<qint64>(seconds.toDouble()))
                                    .toString(QStringLiteral("dd.MM.yyyy HH:mm"))
                              : QString();
}

inline QString duration(int seconds)
{
    return seconds >= 3600 ? QStringLiteral("%1 ч").arg(seconds / 3600) : QStringLiteral("%1 мин").arg(seconds / 60);
}

// What the user has to do now.
inline QString confirmationHint(bool needsKey)
{
    return needsKey ? QStringLiteral("Введите пароль, затем PIN ключа в окне Windows и коснитесь ключа.")
                    : QStringLiteral("Введите свой пароль, чтобы подтвердить операцию.");
}

} // namespace OperationTexts

#endif // OPERATIONTEXTS_H
