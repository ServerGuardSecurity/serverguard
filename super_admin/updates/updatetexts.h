#ifndef UPDATETEXTS_H
#define UPDATETEXTS_H

#include "super_admin/operations/operationtexts.h"

#include <QJsonArray>

// Texts about updates, the same in all windows.
namespace UpdateTexts
{

inline QString planStatus(const QString& key)
{
    static const QHash<QString, QString> names = {
        {"DRAFT", QStringLiteral("Не начато")}, {"ACTIVE", QStringLiteral("Выполняется")}, {"PAUSED", QStringLiteral("Приостановлено")},
        {"COMPLETED", QStringLiteral("Завершено")}, {"CANCELLED", QStringLiteral("Отменено")}, {"FAILED", QStringLiteral("Не выполнено")},
        {"RECOVERY_REQUIRED", QStringLiteral("Нужно восстановление")}};
    return OperationTexts::lookUp(names, key);
}

inline QString jobStatus(const QString& key)
{
    static const QHash<QString, QString> names = {
        {"PLANNED", QStringLiteral("Ждёт очереди")}, {"QUEUED", QStringLiteral("Ждёт связи")}, {"OFFERED", QStringLiteral("Задание отправлено")},
        {"DOWNLOADING", QStringLiteral("Загрузка")}, {"VERIFYING", QStringLiteral("Проверка подписей")}, {"INSTALLING", QStringLiteral("Установка")},
        {"CHECKING", QStringLiteral("Проверка работы")}, {"SUCCEEDED", QStringLiteral("Обновлено")}, {"FAILED", QStringLiteral("Ошибка")},
        {"ROLLED_BACK", QStringLiteral("Возвращена прежняя версия")}, {"CANCELLED", QStringLiteral("Отменено")},
        {"SKIPPED", QStringLiteral("Пропущено")}, {"EXPIRED", QStringLiteral("Не вышел на связь вовремя")}};
    return OperationTexts::lookUp(names, key);
}

// Why something is not possible or did not work: codes of Central and of the installers.
inline QString reason(const QString& key)
{
    static const QHash<QString, QString> names = {
        {"agent_too_old", QStringLiteral("старый агент: переустановите его один раз по SSH")},
        {"no_agent", QStringLiteral("нет работающего агента")}, {"up_to_date", QStringLiteral("уже обновлён")},
        {"newer_installed", QStringLiteral("установлена более новая версия")}, {"no_previous", QStringLiteral("нет прежней версии")},
        {"incompatible", QStringLiteral("версия не подходит")}, {"dependency_missing", QStringLiteral("не хватает другого модуля")},
        {"downgrade", QStringLiteral("версия старее установленной")}, {"metadata_expired", QStringLiteral("данные сервера обновлений просрочены")},
        {"metadata_rollback", QStringLiteral("получены устаревшие данные обновлений")}, {"metadata_invalid", QStringLiteral("подпись данных неверна")},
        {"manifest_invalid", QStringLiteral("данные обновления повреждены")}, {"release_signature_invalid", QStringLiteral("подпись версии неверна")},
        {"release_revoked", QStringLiteral("версия отозвана")}, {"release_unavailable", QStringLiteral("версия отозвана или неизвестна")},
        {"package_invalid", QStringLiteral("пакет повреждён")}, {"archive_unsafe", QStringLiteral("пакет небезопасен")},
        {"selftest_failed", QStringLiteral("новая версия не прошла самопроверку")}, {"health_timeout", QStringLiteral("новая версия не вышла на связь")},
        {"disk_full", QStringLiteral("мало места на диске")}, {"busy", QStringLiteral("сейчас нельзя: сервер занят или нет связи")},
        {"timeout", QStringLiteral("долго нет ответа")}, {"interrupted", QStringLiteral("сервер перезагрузился, ничего не изменено")},
        {"migration_failed", QStringLiteral("база данных не обновилась, прежняя версия работает")},
        {"consent_needed", QStringLiteral("нужно согласие на необратимое изменение базы: команда в подробностях")},
        {"recovery_required", QStringLiteral("нужно восстановление на сервере Central")}, {"failures", QStringLiteral("слишком много ошибок")},
        {"not_configured", QStringLiteral("служба обновлений не настроена")}, {"network", QStringLiteral("сервер обновлений недоступен")},
        {"updater_missing", QStringLiteral("на Central не установлена программа обновления")}, {"no_servers", QStringLiteral("нет подходящих серверов")},
        {"protected_operation_required", QStringLiteral("слишком много одиночных обновлений за сутки: выберите серверы вместе")},
        {"internal", QStringLiteral("внутренняя ошибка")}};
    return names.value(key, key);
}

inline QString error(const ApiClient::Response& response)
{
    if (response.statusCode == 404 && response.code.isEmpty())
        return QStringLiteral("Central ещё не поддерживает обновления. Обновите его до 1.8.0.");
    const QString known = reason(response.code);
    if (!response.code.isEmpty() && known != response.code)
        return known.left(1).toUpper() + known.mid(1) + QStringLiteral(".\n") + response.error;
    return OperationTexts::error(response);
}

inline QString component(const QString& key)
{
    static const QHash<QString, QString> names = {
        {"api", QStringLiteral("Central")}, {"core", QStringLiteral("Агент")}, {"app", QStringLiteral("Desktop")},
        {"updater", QStringLiteral("Программа обновления")}};
    return key.startsWith(QLatin1String("module:")) ? QStringLiteral("Модуль ") + key.mid(7) : names.value(key, key);
}

// Always shown as plain text.
inline QString changelog(const QJsonObject& release)
{
    const QJsonObject all = release.value("changelog").toObject();
    const QJsonArray lines = all.value(all.contains("ru") ? QStringLiteral("ru") : all.keys().value(0)).toArray();
    QStringList text;
    for (const QJsonValue& line : lines)
        text.append(QStringLiteral("• ") + line.toString());
    return text.join('\n');
}

} // namespace UpdateTexts

#endif // UPDATETEXTS_H
