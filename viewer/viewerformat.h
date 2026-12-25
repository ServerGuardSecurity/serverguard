#ifndef VIEWERFORMAT_H
#define VIEWERFORMAT_H

#include <QDateTime>
#include <QJsonValue>
#include <QObject>
#include <QString>

// Values of Central as the Viewer window shows them.
namespace ViewerFormat
{

inline QString orDash(const QString &text)
{
    return text.isEmpty() ? QStringLiteral("-") : text;
}

inline QString lastSeen(const QJsonValue &value)
{
    const QString iso = value.toString();

    if (iso.isEmpty())
        return QObject::tr("never");

    const QDateTime dateTime = QDateTime::fromString(iso, Qt::ISODate).toLocalTime();

    return dateTime.isValid()
               ? dateTime.toString(QStringLiteral("dd.MM.yyyy HH:mm:ss"))
               : iso;
}

} // namespace ViewerFormat

#endif // VIEWERFORMAT_H
