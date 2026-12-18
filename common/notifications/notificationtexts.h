#ifndef NOTIFICATIONTEXTS_H
#define NOTIFICATIONTEXTS_H

#include <QColor>
#include <QList>
#include <QPair>
#include <QString>

// Names and colors of levels and categories, the same in all windows.
namespace NotificationTexts
{

using Names = QList<QPair<QString, QString>>;

inline const Names& levels()
{
    static const Names names = {{"critical", "CRITICAL"}, {"high", "HIGH"}, {"medium", "MEDIUM"}, {"low", "LOW"}};
    return names;
}

inline const Names& categories()
{
    static const Names names = {
        {"security", QStringLiteral("Безопасность")}, {"connections", QStringLiteral("Соединения")},
        {"servers", QStringLiteral("Серверы")}, {"controllers", QStringLiteral("Контроллеры")},
        {"administration", QStringLiteral("Администрирование")}, {"system", QStringLiteral("Система")}};
    return names;
}

inline QString nameOf(const Names& names, const QString& key)
{
    for (const auto& name : names)
        if (name.first == key)
            return name.second;
    return key;
}

inline QColor levelColor(const QString& level)
{
    if (level == "critical")
        return QColor("#C62828");
    if (level == "high")
        return QColor("#E0701A");
    if (level == "medium")
        return QColor("#D9A400");
    return QColor("#6F8FAF");
}

} // namespace NotificationTexts

#endif // NOTIFICATIONTEXTS_H
