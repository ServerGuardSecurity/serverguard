// SecurityKey::ask(): the part that needs Windows and a real device.

#include "securitykey.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QLibrary>
#include <QObject>
#include <QThread>
#include <QWidget>

#include <memory>
#include <vector>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <webauthn.h>

namespace
{

constexpr auto kBase64 = QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals;

// Loaded at run time: webauthn.dll is missing before Windows 10 1903, and the
// rest of the program must start there too.
struct WebAuthn
{
    decltype(&WebAuthNGetApiVersionNumber) version = nullptr;
    decltype(&WebAuthNAuthenticatorMakeCredential) make = nullptr;
    decltype(&WebAuthNAuthenticatorGetAssertion) get = nullptr;
    decltype(&WebAuthNFreeCredentialAttestation) freeAttestation = nullptr;
    decltype(&WebAuthNFreeAssertion) freeAssertion = nullptr;
    decltype(&WebAuthNGetErrorName) errorName = nullptr;

    WebAuthn()
    {
        QLibrary library(QStringLiteral("webauthn"));
        const auto load = [&library](auto& function, const char *name)
        {
            function = reinterpret_cast<std::remove_reference_t<decltype(function)>>(library.resolve(name));
        };
        load(version, "WebAuthNGetApiVersionNumber");
        load(make, "WebAuthNAuthenticatorMakeCredential");
        load(get, "WebAuthNAuthenticatorGetAssertion");
        load(freeAttestation, "WebAuthNFreeCredentialAttestation");
        load(freeAssertion, "WebAuthNFreeAssertion");
        load(errorName, "WebAuthNGetErrorName");
    }

    bool ready() const
    {
        return version && make && get && freeAttestation && freeAssertion && errorName && version() >= 1;
    }
};

QByteArray decode(const QJsonValue& value)
{
    return QByteArray::fromBase64(value.toString().toLatin1(), kBase64);
}

QString encode(const void *data, DWORD size)
{
    return QString::fromLatin1(QByteArray(static_cast<const char*>(data), static_cast<qsizetype>(size)).toBase64(kBase64));
}

PBYTE bytes(QByteArray& data)
{
    return reinterpret_cast<PBYTE>(data.data());
}

PCWSTR wide(const QString& text)
{
    return reinterpret_cast<PCWSTR>(text.utf16());
}

// The list of credentials in the form Windows expects; owns its memory.
class CredentialList
{
public:
    explicit CredentialList(const QJsonArray& items)
    {
        for (const QJsonValue& item : items)
            ids_.push_back(decode(item.toObject().value("id")));
        for (QByteArray& id : ids_)
            credentials_.push_back({WEBAUTHN_CREDENTIAL_EX_CURRENT_VERSION, static_cast<DWORD>(id.size()), bytes(id),
                                    WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY, 0});
        for (WEBAUTHN_CREDENTIAL_EX& credential : credentials_)
            pointers_.push_back(&credential);
        list_ = {static_cast<DWORD>(pointers_.size()), pointers_.data()};
    }
    CredentialList(const CredentialList&) = delete;
    CredentialList& operator=(const CredentialList&) = delete;

    WEBAUTHN_CREDENTIAL_LIST *get() { return pointers_.empty() ? nullptr : &list_; }

private:
    std::vector<QByteArray> ids_;
    std::vector<WEBAUTHN_CREDENTIAL_EX> credentials_;
    std::vector<WEBAUTHN_CREDENTIAL_EX*> pointers_;
    WEBAUTHN_CREDENTIAL_LIST list_{};
};

QString errorText(const WebAuthn& windows, HRESULT result, SecurityKey::Action action)
{
    const QString name = QString::fromWCharArray(windows.errorName(result));
    if (name == QLatin1String("NotAllowedError"))
        return QObject::tr("The action was cancelled or the time for the key ran out.");
    if (name == QLatin1String("InvalidStateError"))
        return action == SecurityKey::Action::Register
                   ? QObject::tr("This key is already registered. Insert another one.")
                   : QObject::tr("The inserted key is not the one registered for your account.");
    if (name == QLatin1String("ConstraintError") || name == QLatin1String("NotSupportedError"))
        return QObject::tr("This key is not suitable: a FIDO2 key with a PIN is required.");
    return QObject::tr("Windows did not get an answer from the key: %1 (0x%2).")
        .arg(name, QString::number(static_cast<quint32>(result), 16));
}

// Blocks until the user has answered the dialog of Windows.
SecurityKey::Answer askWindows(const QJsonObject& question, SecurityKey::Action action, HWND window)
{
    static const WebAuthn windows;
    if (!windows.ready())
        return {{}, QObject::tr("This version of Windows does not support FIDO2 keys. Windows 10 1903 or later is required.")};

    const bool create = action == SecurityKey::Action::Register;
    const QJsonObject options = question.value("options").toObject();
    QByteArray clientData = QJsonDocument(QJsonObject{
        {"type", create ? QStringLiteral("webauthn.create") : QStringLiteral("webauthn.get")},
        {"challenge", options.value("challenge")},
        {"origin", question.value("origin")},
        {"crossOrigin", false}}).toJson(QJsonDocument::Compact);
    const WEBAUTHN_CLIENT_DATA client{WEBAUTHN_CLIENT_DATA_CURRENT_VERSION, static_cast<DWORD>(clientData.size()),
                                      bytes(clientData), WEBAUTHN_HASH_ALGORITHM_SHA_256};
    const auto timeout = static_cast<DWORD>(options.value("timeout").toInt(120000));
    QJsonObject body{{"challenge_id", question.value("challenge_id")},
                     {"client_data", encode(clientData.constData(), static_cast<DWORD>(clientData.size()))}};

    if (create)
    {
        const QJsonObject rpOptions = options.value("rp").toObject();
        const QJsonObject userOptions = options.value("user").toObject();
        const QString rpId = rpOptions.value("id").toString();
        const QString rpName = rpOptions.value("name").toString();
        const QString userName = userOptions.value("name").toString();
        const QString displayName = userOptions.value("displayName").toString();
        QByteArray userId = decode(userOptions.value("id"));

        const WEBAUTHN_RP_ENTITY_INFORMATION rp{WEBAUTHN_RP_ENTITY_INFORMATION_CURRENT_VERSION, wide(rpId), wide(rpName), nullptr};
        const WEBAUTHN_USER_ENTITY_INFORMATION user{WEBAUTHN_USER_ENTITY_INFORMATION_CURRENT_VERSION,
                                                    static_cast<DWORD>(userId.size()), bytes(userId), wide(userName),
                                                    nullptr, wide(displayName)};
        std::vector<WEBAUTHN_COSE_CREDENTIAL_PARAMETER> algorithms;
        for (const QJsonValue& item : options.value("pubKeyCredParams").toArray())
            algorithms.push_back({WEBAUTHN_COSE_CREDENTIAL_PARAMETER_CURRENT_VERSION, WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
                                  static_cast<LONG>(item.toObject().value("alg").toInt())});
        const WEBAUTHN_COSE_CREDENTIAL_PARAMETERS parameters{static_cast<DWORD>(algorithms.size()), algorithms.data()};
        CredentialList exclude(options.value("excludeCredentials").toArray());

        // Version 3 is known to every Windows that has this interface.
        WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS request{};
        request.dwVersion = WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_3;
        request.dwTimeoutMilliseconds = timeout;
        request.dwAuthenticatorAttachment = WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM;
        request.dwUserVerificationRequirement = WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED;
        request.dwAttestationConveyancePreference = WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_DIRECT;
        request.pExcludeCredentialList = exclude.get();

        WEBAUTHN_CREDENTIAL_ATTESTATION *made = nullptr;
        const HRESULT result = windows.make(window, &rp, &user, &parameters, &client, &request, &made);
        if (FAILED(result) || !made)
            return {{}, errorText(windows, result, action)};
        body.insert("attestation_object", encode(made->pbAttestationObject, made->cbAttestationObject));
        windows.freeAttestation(made);
        return {body, {}};
    }

    const QString rpId = options.value("rpId").toString();
    CredentialList allow(options.value("allowCredentials").toArray());
    WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS request{};
    request.dwVersion = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_4;
    request.dwTimeoutMilliseconds = timeout;
    request.dwAuthenticatorAttachment = WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM;
    request.dwUserVerificationRequirement = WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED;
    request.pAllowCredentialList = allow.get();

    WEBAUTHN_ASSERTION *made = nullptr;
    const HRESULT result = windows.get(window, wide(rpId), &client, &request, &made);
    if (FAILED(result) || !made)
        return {{}, errorText(windows, result, action)};
    body.insert("credential_id", encode(made->Credential.pbId, made->Credential.cbId));
    body.insert("authenticator_data", encode(made->pbAuthenticatorData, made->cbAuthenticatorData));
    body.insert("signature", encode(made->pbSignature, made->cbSignature));
    windows.freeAssertion(made);
    return {body, {}};
}

} // namespace

void SecurityKey::ask(const QJsonObject& question, Action action, QWidget *window,
                      const std::function<void(const Answer&)>& done)
{
    const auto handle = reinterpret_cast<HWND>(window->window()->winId());
    auto answer = std::make_shared<Answer>();
    // Windows keeps its dialog open inside the call, so not in the window's thread.
    QThread *thread = QThread::create([question, action, handle, answer]()
                                      { *answer = askWindows(question, action, handle); });
    QObject::connect(thread, &QThread::finished, window, [answer, done]() { done(*answer); });
    QObject::connect(thread, &QThread::finished, thread, &QObject::deleteLater);
    thread->start();
}
