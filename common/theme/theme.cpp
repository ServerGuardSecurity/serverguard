#include "theme.h"

#include <QAbstractSpinBox>
#include <QApplication>
#include <QColor>
#include <QDebug>
#include <QEvent>
#include <QFile>
#include <QFont>
#include <QLineEdit>
#include <QPalette>
#include <QStyleFactory>
#include <QStyleHints>

namespace
{

// For everything the style sheet does not reach: without it the colours come
// from Windows, and its dark theme puts dark text on a black background.
QPalette lightPalette()
{
    const QColor text("#292A26");
    const QColor disabled("#99948B");

    QPalette palette;
    palette.setColor(QPalette::Window, QColor("#F2F1EC"));
    palette.setColor(QPalette::WindowText, text);
    palette.setColor(QPalette::Base, QColor("#FFFFFF"));
    palette.setColor(QPalette::AlternateBase, QColor("#F7F6F1"));
    palette.setColor(QPalette::Text, text);
    palette.setColor(QPalette::PlaceholderText, QColor("#77766E"));
    palette.setColor(QPalette::Button, QColor("#FFFFFF"));
    palette.setColor(QPalette::ButtonText, text);
    palette.setColor(QPalette::BrightText, QColor("#FFFFFF"));
    palette.setColor(QPalette::ToolTipBase, QColor("#FFFFFF"));
    palette.setColor(QPalette::ToolTipText, text);
    palette.setColor(QPalette::Highlight, QColor("#D66C35"));
    palette.setColor(QPalette::HighlightedText, QColor("#FFFFFF"));
    palette.setColor(QPalette::Accent, QColor("#D66C35"));
    palette.setColor(QPalette::Link, QColor("#B95728"));
    palette.setColor(QPalette::LinkVisited, QColor("#B95728"));
    palette.setColor(QPalette::Light, QColor("#FFFFFF"));
    palette.setColor(QPalette::Midlight, QColor("#F0EFEA"));
    palette.setColor(QPalette::Mid, QColor("#C9C6BA"));
    palette.setColor(QPalette::Dark, QColor("#A6A295"));
    palette.setColor(QPalette::Shadow, QColor("#77766E"));
    for (const QPalette::ColorRole role : {QPalette::WindowText, QPalette::Text, QPalette::ButtonText})
        palette.setColor(QPalette::Disabled, role, disabled);
    return palette;
}

// Qt ignores the style sheet padding for the text of number and time fields,
// so the text would touch the frame.
class SpinBoxTextMargin : public QObject
{
public:
    using QObject::QObject;

    bool eventFilter(QObject* object, QEvent* event) override
    {
        if (event->type() == QEvent::Polish && qobject_cast<QAbstractSpinBox*>(object))
        {
            if (auto* editor = object->findChild<QLineEdit*>())
                editor->setTextMargins(8, 0, 0, 0);
        }
        return QObject::eventFilter(object, event);
    }
};

} // namespace

void Theme::install(QApplication& app)
{
    QApplication::styleHints()->setColorScheme(Qt::ColorScheme::Light);
    QApplication::setStyle(QStyleFactory::create(QStringLiteral("Fusion")));
    QApplication::setPalette(lightPalette());
    QApplication::setFont(QFont(QStringLiteral("Segoe UI"), 10));

    app.installEventFilter(new SpinBoxTextMargin(&app));

    QFile sheet(QStringLiteral(":/theme/theme.qss"));
    if (sheet.open(QIODevice::ReadOnly))
        app.setStyleSheet(QString::fromUtf8(sheet.readAll()));
    else
        qWarning() << "The style sheet of the program was not found";
}
