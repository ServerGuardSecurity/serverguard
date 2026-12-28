#include "terminalwidget.h"

#include <vterm.h>

#include <QApplication>
#include <QClipboard>
#include <QFontDatabase>
#include <QFontMetrics>
#include <QInputMethodEvent>
#include <QKeyEvent>
#include <QMouseEvent>
#include <QPainter>
#include <QScrollBar>
#include <QWheelEvent>

namespace
{

TerminalWidget* owner(void* user)
{
    return static_cast<TerminalWidget*>(user);
}

int onDamage(VTermRect, void* user)
{
    owner(user)->update();
    return 1;
}

int onMoveCursor(VTermPos position, VTermPos, int visible, void* user)
{
    owner(user)->moveCursor(position.row, position.col, visible != 0);
    return 1;
}

int onTermProp(VTermProp property, VTermValue* value, void* user)
{
    if (property == VTERM_PROP_TITLE && value->string.str)
        owner(user)->setTitle(QString::fromUtf8(value->string.str, static_cast<qsizetype>(value->string.len)));
    if (property == VTERM_PROP_CURSORVISIBLE)
        owner(user)->moveCursor(-1, -1, value->boolean);
    return 1;
}

int onBell(void* user)
{
    owner(user)->ring();
    return 1;
}

int onPushLine(int columns, const VTermScreenCell* cells, void* user)
{
    owner(user)->pushLine(columns, cells);
    return 1;
}

int onPopLine(int columns, VTermScreenCell* cells, void* user)
{
    return owner(user)->popLine(columns, cells) ? 1 : 0;
}

void onOutput(const char* bytes, size_t length, void* user)
{
    owner(user)->output(bytes, length);
}

const VTermScreenCallbacks Callbacks = {
    onDamage, nullptr, onMoveCursor, onTermProp, onBell, nullptr, onPushLine, onPopLine, nullptr,
};

QColor colorOf(const VTermScreen* screen, VTermColor color)
{
    vterm_screen_convert_color_to_rgb(screen, &color);
    return QColor(color.rgb.red, color.rgb.green, color.rgb.blue);
}

TerminalWidget::Cell convert(const VTermScreen* screen, const VTermScreenCell& cell, const QColor& fg, const QColor& bg)
{
    TerminalWidget::Cell result;
    for (int index = 0; index < VTERM_MAX_CHARS_PER_CELL && cell.chars[index]; ++index)
    {
        const char32_t code = cell.chars[index];
        result.text += QString::fromUcs4(&code, 1);
    }
    result.fg = VTERM_COLOR_IS_DEFAULT_FG(&cell.fg) ? fg : colorOf(screen, cell.fg);
    result.bg = VTERM_COLOR_IS_DEFAULT_BG(&cell.bg) ? bg : colorOf(screen, cell.bg);
    result.bold = cell.attrs.bold;
    result.italic = cell.attrs.italic;
    result.underline = cell.attrs.underline != 0;
    result.reverse = cell.attrs.reverse;
    result.strike = cell.attrs.strike;
    result.width = cell.width > 0 ? cell.width : 1;
    return result;
}

}

TerminalWidget::TerminalWidget(QWidget* parent) : QWidget(parent)
{
    setFocusPolicy(Qt::StrongFocus);
    setAttribute(Qt::WA_InputMethodEnabled, true);
    setAttribute(Qt::WA_OpaquePaintEvent, true);
    setMouseTracking(false);
    setCursor(Qt::IBeamCursor);
    font_ = QFontDatabase::systemFont(QFontDatabase::FixedFont);
    font_.setStyleHint(QFont::Monospace);
    font_.setPointSize(qMax(10, font_.pointSize()));
    const QFontMetrics metrics(font_);
    cellWidth_ = qMax(1, metrics.horizontalAdvance(QLatin1Char('M')));
    cellHeight_ = qMax(1, metrics.height());
    ascent_ = metrics.ascent();

    scrollBar_ = new QScrollBar(Qt::Vertical, this);
    scrollBar_->setRange(0, 0);
    connect(scrollBar_, &QScrollBar::valueChanged, this, [this](int value)
            {
                scrollOffset_ = scrollBar_->maximum() - value;
                update();
            });

    vterm_ = vterm_new(rows_, columns_);
    vterm_set_utf8(vterm_, 1);
    vterm_output_set_callback(vterm_, onOutput, this);
    screen_ = vterm_obtain_screen(vterm_);
    vterm_screen_set_callbacks(screen_, &Callbacks, this);
    vterm_screen_set_damage_merge(screen_, VTERM_DAMAGE_SCROLL);
    vterm_screen_enable_altscreen(screen_, 1);
    VTermColor fg, bg;
    vterm_color_rgb(&fg, static_cast<uint8_t>(foreground_.red()), static_cast<uint8_t>(foreground_.green()),
                    static_cast<uint8_t>(foreground_.blue()));
    vterm_color_rgb(&bg, static_cast<uint8_t>(background_.red()), static_cast<uint8_t>(background_.green()),
                    static_cast<uint8_t>(background_.blue()));
    vterm_screen_set_default_colors(screen_, &fg, &bg);
    // The 16 basic colours (Tango): the xterm blue is hardly readable on a dark background.
    static const unsigned int Palette[16] = {0x2e3436, 0xcc0000, 0x4e9a06, 0xc4a000, 0x3465a4, 0x75507b,
                                             0x06989a, 0xd3d7cf, 0x555753, 0xef2929, 0x8ae234, 0xfce94f,
                                             0x729fcf, 0xad7fa8, 0x34e2e2, 0xeeeeec};
    VTermState* state = vterm_obtain_state(vterm_);
    for (int index = 0; index < 16; ++index)
    {
        VTermColor color;
        vterm_color_rgb(&color, static_cast<uint8_t>(Palette[index] >> 16), static_cast<uint8_t>(Palette[index] >> 8),
                        static_cast<uint8_t>(Palette[index]));
        vterm_state_set_palette_color(state, index, &color);
    }
    vterm_screen_reset(screen_, 1);
}

TerminalWidget::~TerminalWidget()
{
    vterm_free(vterm_);
}

void TerminalWidget::feed(const QByteArray& bytes)
{
    if (bytes.isEmpty())
        return;
    vterm_input_write(vterm_, bytes.constData(), static_cast<size_t>(bytes.size()));
    vterm_screen_flush_damage(screen_);
    if (scrollOffset_ == 0)
        update();
}

void TerminalWidget::setReadOnly(bool readOnly)
{
    readOnly_ = readOnly;
    cursorVisible_ = cursorVisible_ && !readOnly;
    update();
}

void TerminalWidget::reset()
{
    scrollback_.clear();
    scrollOffset_ = 0;
    vterm_screen_reset(screen_, 1);
    updateScrollBar();
    update();
}

void TerminalWidget::output(const char* bytes, size_t length)
{
    if (!readOnly_ && send)
        send(QByteArray(bytes, static_cast<qsizetype>(length)));
}

void TerminalWidget::pushLine(int columns, const void* cells)
{
    const auto* row = static_cast<const VTermScreenCell*>(cells);
    QVector<Cell> line;
    line.reserve(columns);
    for (int column = 0; column < columns; ++column)
        line.append(convert(screen_, row[column], foreground_, background_));
    scrollback_.append(line);
    while (scrollback_.size() > ScrollbackLimit)
        scrollback_.removeFirst();
    if (scrollOffset_ > 0)
        scrollOffset_ = qMin(scrollOffset_ + 1, static_cast<int>(scrollback_.size()));
    updateScrollBar();
}

bool TerminalWidget::popLine(int columns, void* cells)
{
    if (scrollback_.isEmpty())
        return false;
    const QVector<Cell> line = scrollback_.takeLast();
    auto* row = static_cast<VTermScreenCell*>(cells);
    for (int column = 0; column < columns; ++column)
    {
        VTermScreenCell& cell = row[column];
        cell = VTermScreenCell{};
        const QString text = column < line.size() ? line.at(column).text : QString();
        const QList<uint> codes = text.toUcs4();
        for (int index = 0; index < codes.size() && index < VTERM_MAX_CHARS_PER_CELL; ++index)
            cell.chars[index] = codes.at(index);
        cell.width = 1;
        vterm_color_rgb(&cell.fg, static_cast<uint8_t>(foreground_.red()), static_cast<uint8_t>(foreground_.green()),
                        static_cast<uint8_t>(foreground_.blue()));
        vterm_color_rgb(&cell.bg, static_cast<uint8_t>(background_.red()), static_cast<uint8_t>(background_.green()),
                        static_cast<uint8_t>(background_.blue()));
    }
    updateScrollBar();
    return true;
}

void TerminalWidget::moveCursor(int row, int column, bool visible)
{
    if (row >= 0)
        cursor_ = QPoint(column, row);
    cursorVisible_ = visible && !readOnly_;
    update();
}

void TerminalWidget::setTitle(const QString& title)
{
    if (titleChanged)
        titleChanged(title);
}

void TerminalWidget::ring()
{
    if (bell)
        bell();
    else
        QApplication::beep();
}

TerminalWidget::Cell TerminalWidget::cellAt(int line, int column) const
{
    if (line < scrollback_.size())
    {
        const QVector<Cell>& row = scrollback_.at(line);
        if (column < row.size())
            return row.at(column);
        Cell empty;
        empty.fg = foreground_;
        empty.bg = background_;
        return empty;
    }
    VTermScreenCell cell{};
    vterm_screen_get_cell(screen_, VTermPos{line - static_cast<int>(scrollback_.size()), column}, &cell);
    return convert(screen_, cell, foreground_, background_);
}

QString TerminalWidget::screenText() const
{
    QStringList lines;
    const int first = static_cast<int>(scrollback_.size());
    for (int row = 0; row < rows_; ++row)
    {
        QString line;
        for (int column = 0; column < columns_; ++column)
        {
            const Cell cell = cellAt(first + row, column);
            line += cell.text.isEmpty() ? QStringLiteral(" ") : cell.text;
            if (cell.width > 1)
                column += cell.width - 1;
        }
        while (line.endsWith(QLatin1Char(' ')))
            line.chop(1);
        lines << line;
    }
    while (!lines.isEmpty() && lines.last().isEmpty())
        lines.removeLast();
    return lines.join(QLatin1Char('\n'));
}

QString TerminalWidget::selectedText() const
{
    if (selectionStart_.y() < 0 || selectionStart_ == selectionEnd_)
        return QString();
    QPoint from = selectionStart_, to = selectionEnd_;
    if (std::make_pair(to.y(), to.x()) < std::make_pair(from.y(), from.x()))
        std::swap(from, to);
    QStringList lines;
    for (int line = from.y(); line <= to.y(); ++line)
    {
        const int first = line == from.y() ? from.x() : 0;
        const int last = line == to.y() ? to.x() : columns_;
        QString text;
        for (int column = first; column < last; ++column)
        {
            const Cell cell = cellAt(line, column);
            text += cell.text.isEmpty() ? QStringLiteral(" ") : cell.text;
        }
        while (text.endsWith(QLatin1Char(' ')))
            text.chop(1);
        lines << text;
    }
    return lines.join(QLatin1Char('\n'));
}

void TerminalWidget::paintEvent(QPaintEvent*)
{
    QPainter painter(this);
    painter.fillRect(rect(), background_);
    painter.setFont(font_);
    const int firstLine = static_cast<int>(scrollback_.size()) - scrollOffset_;
    QPoint from = selectionStart_, to = selectionEnd_;
    if (std::make_pair(to.y(), to.x()) < std::make_pair(from.y(), from.x()))
        std::swap(from, to);
    const bool hasSelection = from.y() >= 0 && from != to;
    for (int row = 0; row < rows_; ++row)
    {
        const int line = firstLine + row;
        for (int column = 0; column < columns_; ++column)
        {
            Cell cell = cellAt(line, column);
            QColor fg = cell.fg, bg = cell.bg;
            if (cell.reverse)
                std::swap(fg, bg);
            const bool selected = hasSelection && std::make_pair(line, column) >= std::make_pair(from.y(), from.x())
                                  && std::make_pair(line, column) < std::make_pair(to.y(), to.x());
            if (selected)
            {
                bg = QColor(0x4a, 0x6f, 0xa5);
                fg = Qt::white;
            }
            const QRect box(column * cellWidth_, row * cellHeight_, cellWidth_ * cell.width, cellHeight_);
            if (bg != background_)
                painter.fillRect(box, bg);
            if (!cell.text.isEmpty() && cell.text != QStringLiteral(" "))
            {
                QFont font = font_;
                font.setBold(cell.bold);
                font.setItalic(cell.italic);
                font.setUnderline(cell.underline);
                font.setStrikeOut(cell.strike);
                painter.setFont(font);
                painter.setPen(fg);
                painter.drawText(box.left(), box.top() + ascent_, cell.text);
            }
            column += cell.width - 1;
        }
    }
    if (cursorVisible_ && scrollOffset_ == 0 && hasFocus())
    {
        const QRect box(cursor_.x() * cellWidth_, cursor_.y() * cellHeight_, cellWidth_, cellHeight_);
        painter.setCompositionMode(QPainter::RasterOp_SourceXorDestination);
        painter.fillRect(box, QColor(0xe8, 0xe6, 0xdf));
    }
    else if (cursorVisible_ && scrollOffset_ == 0)
    {
        painter.setPen(foreground_);
        painter.drawRect(cursor_.x() * cellWidth_, cursor_.y() * cellHeight_, cellWidth_ - 1, cellHeight_ - 1);
    }
}

void TerminalWidget::resizeEvent(QResizeEvent*)
{
    const int barWidth = scrollBar_->sizeHint().width();
    scrollBar_->setGeometry(width() - barWidth, 0, barWidth, height());
    const int columns = qMax(20, (width() - barWidth) / cellWidth_);
    const int rows = qMax(5, height() / cellHeight_);
    if (columns == columns_ && rows == rows_)
        return;
    columns_ = columns;
    rows_ = rows;
    vterm_set_size(vterm_, rows_, columns_);
    vterm_screen_flush_damage(screen_);
    updateScrollBar();
    if (resized)
        resized(columns_, rows_);
    update();
}

void TerminalWidget::updateScrollBar()
{
    const QSignalBlocker blocker(scrollBar_);
    const int maximum = static_cast<int>(scrollback_.size());
    scrollBar_->setRange(0, maximum);
    scrollBar_->setPageStep(rows_);
    scrollOffset_ = qBound(0, scrollOffset_, maximum);
    scrollBar_->setValue(maximum - scrollOffset_);
}

bool TerminalWidget::focusNextPrevChild(bool)
{
    return false;
}

void TerminalWidget::sendKey(int key, Qt::KeyboardModifiers modifiers, const QString& text)
{
    int mod = VTERM_MOD_NONE;
    if (modifiers & Qt::ShiftModifier)
        mod |= VTERM_MOD_SHIFT;
    if (modifiers & Qt::AltModifier)
        mod |= VTERM_MOD_ALT;
    if (modifiers & Qt::ControlModifier)
        mod |= VTERM_MOD_CTRL;
    const auto modifier = static_cast<VTermModifier>(mod);

    static const QHash<int, VTermKey> keys = {
        {Qt::Key_Return, VTERM_KEY_ENTER},     {Qt::Key_Enter, VTERM_KEY_ENTER},     {Qt::Key_Tab, VTERM_KEY_TAB},
        {Qt::Key_Backtab, VTERM_KEY_TAB},      {Qt::Key_Backspace, VTERM_KEY_BACKSPACE},
        {Qt::Key_Escape, VTERM_KEY_ESCAPE},    {Qt::Key_Up, VTERM_KEY_UP},           {Qt::Key_Down, VTERM_KEY_DOWN},
        {Qt::Key_Left, VTERM_KEY_LEFT},        {Qt::Key_Right, VTERM_KEY_RIGHT},     {Qt::Key_Insert, VTERM_KEY_INS},
        {Qt::Key_Delete, VTERM_KEY_DEL},       {Qt::Key_Home, VTERM_KEY_HOME},       {Qt::Key_End, VTERM_KEY_END},
        {Qt::Key_PageUp, VTERM_KEY_PAGEUP},    {Qt::Key_PageDown, VTERM_KEY_PAGEDOWN},
    };
    if (keys.contains(key))
    {
        vterm_keyboard_key(vterm_, keys.value(key), key == Qt::Key_Backtab
                                                       ? static_cast<VTermModifier>(mod | VTERM_MOD_SHIFT)
                                                       : modifier);
        return;
    }
    if (key >= Qt::Key_F1 && key <= Qt::Key_F12)
    {
        vterm_keyboard_key(vterm_, static_cast<VTermKey>(VTERM_KEY_FUNCTION(key - Qt::Key_F1 + 1)), modifier);
        return;
    }
    if ((modifiers & Qt::ControlModifier) && key >= Qt::Key_A && key <= Qt::Key_Z)
    {
        vterm_keyboard_unichar(vterm_, static_cast<uint32_t>(QChar::toLower(char32_t(key))), modifier);
        return;
    }
    for (const char32_t code : text.toUcs4())
        if (code >= 0x20 || code == 0x09)
            vterm_keyboard_unichar(vterm_, code, static_cast<VTermModifier>(mod & ~VTERM_MOD_SHIFT));
}

void TerminalWidget::keyPressEvent(QKeyEvent* event)
{
    const Qt::KeyboardModifiers modifiers = event->modifiers();
    const bool controlShift = (modifiers & Qt::ControlModifier) && (modifiers & Qt::ShiftModifier);
    if (controlShift && event->key() == Qt::Key_C)
    {
        copy();
        return;
    }
    if ((controlShift && event->key() == Qt::Key_V) || ((modifiers & Qt::ShiftModifier) && event->key() == Qt::Key_Insert))
    {
        paste();
        return;
    }
    if ((modifiers & Qt::ShiftModifier) && (event->key() == Qt::Key_PageUp || event->key() == Qt::Key_PageDown))
    {
        scrollBar_->setValue(scrollBar_->value() + (event->key() == Qt::Key_PageUp ? -rows_ : rows_));
        return;
    }
    if (readOnly_)
        return;
    if (scrollOffset_ != 0)
        scrollBar_->setValue(scrollBar_->maximum());  // typing brings the prompt back
    selectionStart_ = selectionEnd_ = QPoint(-1, -1);
    sendKey(event->key(), modifiers, event->text());
}

void TerminalWidget::inputMethodEvent(QInputMethodEvent* event)
{
    if (!readOnly_ && !event->commitString().isEmpty())
        for (const char32_t code : event->commitString().toUcs4())
            vterm_keyboard_unichar(vterm_, code, VTERM_MOD_NONE);
    event->accept();
}

QPoint TerminalWidget::cellUnder(const QPoint& position) const
{
    const int column = qBound(0, position.x() / cellWidth_, columns_);
    const int row = qBound(0, position.y() / cellHeight_, rows_ - 1);
    return QPoint(column, static_cast<int>(scrollback_.size()) - scrollOffset_ + row);
}

void TerminalWidget::mousePressEvent(QMouseEvent* event)
{
    setFocus();
    if (event->button() == Qt::LeftButton)
    {
        selecting_ = true;
        selectionStart_ = selectionEnd_ = cellUnder(event->position().toPoint());
        update();
    }
    else if (event->button() == Qt::MiddleButton)
    {
        paste();
    }
}

void TerminalWidget::mouseMoveEvent(QMouseEvent* event)
{
    if (!selecting_)
        return;
    selectionEnd_ = cellUnder(event->position().toPoint());
    update();
}

void TerminalWidget::mouseReleaseEvent(QMouseEvent* event)
{
    if (event->button() != Qt::LeftButton)
        return;
    selecting_ = false;
    selectionEnd_ = cellUnder(event->position().toPoint());
    const QString text = selectedText();
    if (!text.isEmpty() && QApplication::clipboard()->supportsSelection())
        QApplication::clipboard()->setText(text, QClipboard::Selection);
    update();
}

void TerminalWidget::wheelEvent(QWheelEvent* event)
{
    const int lines = -event->angleDelta().y() / 40;
    scrollBar_->setValue(scrollBar_->value() + lines);
    event->accept();
}

void TerminalWidget::copy()
{
    const QString text = selectedText();
    if (!text.isEmpty())
        QApplication::clipboard()->setText(text);
}

void TerminalWidget::paste()
{
    if (readOnly_)
        return;
    const QString text = QApplication::clipboard()->text();
    if (text.isEmpty())
        return;
    vterm_keyboard_start_paste(vterm_);
    for (const char32_t code : text.toUcs4())
        vterm_keyboard_unichar(vterm_, code == U'\n' ? U'\r' : code, VTERM_MOD_NONE);
    vterm_keyboard_end_paste(vterm_);
}
