#include "navigationmanager.h"

#include "common/uistrings.h"

#include <QAction>
#include <QEvent>
#include <QKeySequence>
#include <QLayout>
#include <QMenu>
#include <QPushButton>
#include <QSettings>
#include <QShortcut>
#include <QTimer>
#include <QToolButton>

namespace
{
const char* AllowedProperty = "sgNavigationAllowed";
const char* OverflowProperty = "sgNavigationOverflow";  // hidden by arrange(), not by the workspace
}

NavigationManager::NavigationManager(QWidget* header, QWidget* window) : QObject(window), header_(header)
{
    more_ = new QToolButton(header_);
    more_->setObjectName("moreSectionsButton"_s);
    more_->setText(QObject::tr("More"));
    more_->setPopupMode(QToolButton::InstantPopup);
    more_->setToolButtonStyle(Qt::ToolButtonTextOnly);
    more_->setMinimumHeight(39);
    more_->setCheckable(true);  // checked while the open section is inside the menu
    menu_ = new QMenu(more_);
    more_->setMenu(menu_);
    more_->hide();
    header_->installEventFilter(this);

    for (int number = 1; number <= 9; ++number)
    {
        auto* shortcut = new QShortcut(QKeySequence(Qt::CTRL | static_cast<Qt::Key>(Qt::Key_0 + number)), window);
        connect(shortcut, &QShortcut::activated, this, [this, number]()
                {
                    const QStringList codes = allowed();
                    if (number <= codes.size())
                        open(codes.at(number - 1));
                });
    }
    auto* backShortcut = new QShortcut(QKeySequence(Qt::ALT | Qt::Key_Left), window);
    connect(backShortcut, &QShortcut::activated, this, [this]() { back(); });
}

void NavigationManager::add(const QString& code, QPushButton* button)
{
    if (!button)
        return;
    // Allowed unless the workspace hid it on purpose. A button of a window that is
    // not shown yet counts as hidden in Qt as well, so only an explicit hide counts.
    const bool hiddenOnPurpose = button->testAttribute(Qt::WA_WState_ExplicitShowHide)
                                 && button->testAttribute(Qt::WA_WState_Hidden)
                                 && !button->property(OverflowProperty).toBool();
    button->setProperty(AllowedProperty, !hiddenOnPurpose);
    for (const Section& section : sections_)
        if (section.button == button)
            return;  // added before (the workspace was loaded again): only the permission changed
    sections_.append({code, button});
    connect(button, &QPushButton::clicked, this, [this, code]() { opened(code); });
    // "More" sits right after the last section button.
    if (QLayout* layout = header_->layout())
    {
        const int index = layout->indexOf(button);
        if (index >= 0)
        {
            layout->removeWidget(more_);
            if (auto* box = qobject_cast<QBoxLayout*>(layout))
                box->insertWidget(index + 1, more_);
        }
    }
}

void NavigationManager::keep(QWidget* widget)
{
    kept_.append(widget);
}

QList<bool> NavigationManager::fitting(const QList<int>& widths, int available, int moreWidth, int spacing)
{
    QList<bool> result(widths.size(), true);
    int total = 0;
    for (int width : widths)
        total += width + spacing;
    if (total <= available)
        return result;
    int used = moreWidth + spacing;
    for (qsizetype index = 0; index < widths.size(); ++index)
    {
        used += widths.at(index) + spacing;
        result[index] = used <= available;
        if (!result.at(index))
            for (qsizetype rest = index; rest < widths.size(); ++rest)
                result[rest] = false;
        if (!result.at(index))
            break;
    }
    return result;
}

void NavigationManager::arrange()
{
    if (arranging_)
        return;
    arranging_ = true;
    QList<Section> shown;
    QList<int> widths;
    for (const Section& section : sections_)
        if (section.button && section.button->property(AllowedProperty).toBool())
        {
            shown.append(section);
            widths.append(section.button->sizeHint().width());
        }
    // Everything else in the header (brand, notifications, logout, ...) keeps its width.
    int reserved = 0;
    const int spacing = header_->layout() ? header_->layout()->spacing() : 5;
    if (QLayout* layout = header_->layout())
        for (int index = 0; index < layout->count(); ++index)
        {
            QLayoutItem* item = layout->itemAt(index);
            QWidget* widget = item->widget();
            bool section = widget == more_;
            for (const Section& candidate : sections_)
                section = section || widget == candidate.button;
            if (section || (widget && widget->isHidden()))
                continue;
            // Nested layouts (the brand) want their size hint; spacers only their minimum.
            reserved += (item->spacerItem() ? item->minimumSize().width() : item->sizeHint().width()) + spacing;
        }
    for (const QPointer<QWidget>& widget : kept_)
        if (widget && !widget->isHidden() && !header_->isAncestorOf(widget))
            reserved += widget->sizeHint().width() + spacing;
    const QMargins margins = header_->layout() ? header_->layout()->contentsMargins() : QMargins();
    const int available = header_->width() - reserved - margins.left() - margins.right();
    // "More" may show the open section ("More: Access"): its widest text is kept free.
    QString widest = QObject::tr("More");
    for (const Section& section : shown)
        if (section.code == current_)
            widest = QObject::tr("More: %1").arg(section.button->text());
    const QString shownText = more_->text();
    more_->setText(widest);
    const int moreWidth = more_->sizeHint().width();
    more_->setText(shownText);
    constexpr int Margin = 24;  // what the layout keeps between the groups of the header
    const QList<bool> fits = fitting(widths, available - Margin, moreWidth, spacing);

    menu_->clear();
    for (qsizetype index = 0; index < shown.size(); ++index)
    {
        QPushButton* button = shown.at(index).button;
        button->setVisible(fits.at(index));
        button->setProperty(OverflowProperty, !fits.at(index));
        if (fits.at(index))
            continue;
        QAction* action = menu_->addAction(button->text());
        action->setCheckable(true);
        action->setChecked(button->isChecked());
        const QString code = shown.at(index).code;
        connect(action, &QAction::triggered, this, [this, code]() { open(code); });
    }
    more_->setVisible(!menu_->isEmpty());
    QString currentText;
    for (const Section& section : sections_)
        if (section.code == current_ && section.button && section.button->isHidden())
            currentText = section.button->text();
    more_->setText(currentText.isEmpty() ? QObject::tr("More") : QObject::tr("More: %1").arg(currentText));
    more_->setChecked(!currentText.isEmpty());
    arranging_ = false;
}

bool NavigationManager::open(const QString& code)
{
    for (const Section& section : sections_)
        if (section.code == code && section.button && section.button->property(AllowedProperty).toBool())
        {
            section.button->click();  // the window's own slot opens the page
            return true;
        }
    return false;
}

void NavigationManager::opened(const QString& code)
{
    if (code == current_)
        return;
    if (!current_.isEmpty())
        history_.append(current_);
    while (history_.size() > 20)
        history_.removeFirst();
    current_ = code;
    rememberSection(code);
    for (const Section& section : sections_)
        if (section.button)
            section.button->setChecked(section.code == code);
    QTimer::singleShot(0, this, [this]() { arrange(); });
}

bool NavigationManager::back()
{
    while (!history_.isEmpty())
    {
        const QString previous = history_.takeLast();
        const QString was = current_;
        current_.clear();  // so that opened() does not put it back into the history
        if (open(previous))
            return true;
        current_ = was;
    }
    return false;
}

bool NavigationManager::openStart(const QString& home)
{
    const QString remembered = rememberedSection();
    if (!remembered.isEmpty() && open(remembered))
        return true;
    return open(home);
}

QStringList NavigationManager::allowed() const
{
    QStringList codes;
    for (const Section& section : sections_)
        if (section.button && section.button->property(AllowedProperty).toBool() && !codes.contains(section.code))
            codes.append(section.code);
    return codes;
}

QStringList NavigationManager::overflowing() const
{
    QStringList codes;
    for (const Section& section : sections_)
        if (section.button && section.button->property(AllowedProperty).toBool() && section.button->isHidden())
            codes.append(section.code);
    return codes;
}

QString NavigationManager::rememberedSection()
{
    return QSettings().value("navigation/lastSection"_s).toString();
}

void NavigationManager::rememberSection(const QString& code)
{
    QSettings().setValue("navigation/lastSection"_s, code);
}

bool NavigationManager::eventFilter(QObject* watched, QEvent* event)
{
    if (watched == header_ && event->type() == QEvent::Resize)
        QTimer::singleShot(0, this, [this]() { arrange(); });
    return QObject::eventFilter(watched, event);
}
