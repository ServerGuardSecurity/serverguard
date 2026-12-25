// SecurityKey::ask() on systems where the program cannot talk to a FIDO2 key
// yet (Linux, see docs/CROSS_PLATFORM_PLAN.md). Central still takes the
// password where the password is enough.

#include "securitykey.h"

#include <QObject>
#include <QTimer>
#include <QWidget>

void SecurityKey::ask(const QJsonObject&, Action, QWidget *window, const std::function<void(const Answer&)>& done)
{
    // Asynchronous, as on Windows: callers do not expect the answer inside ask().
    QTimer::singleShot(0, window, [done]()
                       { done({{}, QObject::tr("Security keys are not supported on this system yet.")}); });
}
