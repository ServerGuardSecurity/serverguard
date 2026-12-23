#ifndef OPERATIONTEXTS_H
#define OPERATIONTEXTS_H

#include "common/apiclient.h"

#include <QDateTime>
#include <QHash>
#include <QJsonObject>
#include <QObject>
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
        {"infrastructure.archive", QObject::tr("Move to archive")},
        {"administrator.delete", QObject::tr("Delete administrator", "operation")},
        {"administrator.grant_global", QObject::tr("Grant full access", "operation")},
        {"administrator.promote_super", QObject::tr("Appoint a Super Administrator")}};
    return lookUp(names, key);
}

inline QString objectType(const QString& key)
{
    static const QHash<QString, QString> names = {
        {"data_center", QObject::tr("Data center")}, {"network_zone", QObject::tr("Network")},
        {"server_group", QObject::tr("Group")}, {"server", QObject::tr("Server")},
        {"agent", QObject::tr("Agent")}, {"administrator", QObject::tr("Administrator")},
        {"subnet", QObject::tr("Subnet")}, {"gateway", QObject::tr("Gateway")},
        {"vpn_network", QObject::tr("VPN network")}};
    return lookUp(names, key);
}

inline QString status(const QString& key)
{
    static const QHash<QString, QString> names = {
        {"PENDING_APPROVAL", QObject::tr("Waiting for approval")}, {"WAITING", QObject::tr("Waiting period")},
        {"EXECUTED", QObject::tr("Carried out")}, {"REJECTED", QObject::tr("Rejected")},
        {"CANCELLED", QObject::tr("Cancelled")}, {"EXPIRED", QObject::tr("Expired")},
        {"FAILED", QObject::tr("Not carried out")}};
    return lookUp(names, key);
}

inline QString event(const QString& key)
{
    static const QHash<QString, QString> names = {
        {"created", QObject::tr("Created", "operation")}, {"approved", QObject::tr("Approved")},
        {"waiting", QObject::tr("The waiting period has started")}, {"reminder", QObject::tr("Will be carried out soon")},
        {"executed", QObject::tr("Carried out")}, {"rejected", QObject::tr("Rejected")},
        {"cancelled", QObject::tr("Cancelled")}, {"expired", QObject::tr("Expired")},
        {"failed", QObject::tr("Not carried out, nothing was changed")}};
    return lookUp(names, key);
}

// What Central answers with "code"; its own message is in English.
inline QString reason(const QString& code)
{
    static const QHash<QString, QString> names = {
        {"object_changed", QObject::tr("The object has changed since the request. Check the consequences again.")},
        {"has_children", QObject::tr("There are other objects inside. Confirm that they must be deleted too.")},
        {"blocked", QObject::tr("Cannot delete: an active VPN network depends on the object.")},
        {"operation_exists", QObject::tr(
                                        "There is already an open operation for this object. It is on the Operations page.")},
        {"too_many_operations", QObject::tr("Too many open operations. Finish or cancel some of them.")},
        {"reason_required", QObject::tr("Give a reason of at least 5 characters.")},
        {"not_found", QObject::tr("The object was not found or you do not have access to it.")},
        {"not_permitted", QObject::tr("You do not have the right to do this. Protected operations are available only to a Super "
                                      "Administrator.")},
        {"no_second_super_admin", QObject::tr(
                                        "The operation is blocked: a second Super Administrator must approve it, and there is none. "
                                        "root can appoint one on Central (security_admin.py appoint).")},
        {"confirmation_required", QObject::tr("The operation cannot be approved without a password.")},
        {"security_key_required", QObject::tr("Central requires a security key, a password alone is not enough.")},
        {"not_open", QObject::tr("The operation or the key is no longer waiting for approval.")},
        {"own_account", QObject::tr("You cannot do this with your own account.")},
        {"not_applicable", QObject::tr("The administrator is not active, has not registered yet or is already a Super Administrator.")},
        {"same_person", QObject::tr("You have already approved this operation. The second approval must come from another person.")},
        {"already_approved", QObject::tr("This approval has already been received.")},
        {"approver_not_independent", QObject::tr(
                                        "You were both invited by the same administrator, so the second approval is possible only "
                                        "after a check on Central (security_admin.py appoint).")},
        {"approver_too_new", QObject::tr("You became a Super Administrator less than 24 hours ago.")},
        {"approval_invalid", QObject::tr("The approval belongs to another operation.")},
        {"security_key_invalid", QObject::tr(
                                        "There is no valid security key. Register one: Operations, the “Security keys” tab.")},
        {"security_key_too_new", QObject::tr(
                                        "The key was confirmed less than 24 hours ago and cannot be used for CRITICAL yet.")},
        {"security_key_not_vouched", QObject::tr(
                                        "For the second approval the key must be confirmed on Central (security_admin.py "
                                        "confirm-key).")},
        {"security_key_cloned", QObject::tr(
                                        "The counter of the key went backwards: a copy of it may exist. Revoke this key.")},
        {"security_key_revoked", QObject::tr("The key that approved the operation has been revoked.")},
        {"signature_invalid", QObject::tr("Central did not accept the signature of the key.")},
        {"registration_invalid", QObject::tr("Central did not accept this key. An allowed model with a PIN is required.")},
        {"response_invalid", QObject::tr("Central did not accept the answer of the key.")},
        {"challenge_used", QObject::tr("This request to the key has already been used. Start again.")},
        {"challenge_expired", QObject::tr("The time for the key to answer has run out. Start again.")},
        {"model_not_allowed", QObject::tr("This key model is not allowed on Central.")},
        {"no_models", QObject::tr("No key model is allowed on Central yet (security_admin.py allow-model).")},
        {"key_exists", QObject::tr("There is already such a key. Revoke the old one first.")},
        {"owner_key_needed", QObject::tr("The owner has a working key and must confirm the new one with it.")},
        {"other_person_needed", QObject::tr(
                                        "The first key is confirmed by another Super Administrator or by root on Central.")},
        {"too_many_attempts", QObject::tr("Too many attempts. Try again in 10 minutes.")},
        {"policy_changed", QObject::tr("The security policy has changed since the request.")}};
    return names.value(code);
}

inline QString error(const ApiClient::Response& response)
{
    // 404 without a code: this Central does not have the address at all.
    if (response.statusCode == 404 && response.code.isEmpty())
        return QObject::tr("Central does not support protected operations. Update it to 1.7.0.");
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
    return seconds >= 3600 ? QObject::tr("%1 h").arg(seconds / 3600) : QObject::tr("%1 min").arg(seconds / 60);
}

// What the user has to do now.
inline QString confirmationHint(bool needsKey)
{
    return needsKey ? QObject::tr("Enter the password, then the PIN of the key in the Windows dialog, and touch the key.")
                    : QObject::tr("Enter your password to approve the operation.");
}

} // namespace OperationTexts

#endif // OPERATIONTEXTS_H
