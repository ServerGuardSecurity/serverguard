#ifndef BACKBUTTON_H
#define BACKBUTTON_H

#include <QBoxLayout>
#include <QObject>
#include <QPushButton>
#include <QWidget>

// "Back" at the top of a window opened from StartWindow. It closes the window,
// and StartWindow returns by itself.
inline QPushButton *addBackButton(QWidget *window, QBoxLayout *layout)
{
    auto *button = new QPushButton(QStringLiteral("\u2190 ") + QObject::tr("Back"), window);
    button->setObjectName(QStringLiteral("backButton"));
    button->setCursor(Qt::PointingHandCursor);
    button->setStyleSheet(QStringLiteral(
        "QPushButton { background: transparent; border: none; padding: 4px 0px; color: #555149;"
        " font-size: 13px; font-weight: bold; }"
        "QPushButton:hover, QPushButton:focus { color: #B95B2E; }"));
    layout->insertWidget(0, button, 0, Qt::AlignLeft);
    QObject::connect(button, &QPushButton::clicked, window, &QWidget::close);
    return button;
}

#endif // BACKBUTTON_H
