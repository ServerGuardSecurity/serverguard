#ifndef TERMINALWIDGET_H
#define TERMINALWIDGET_H

#include <QColor>
#include <QFont>
#include <QList>
#include <QPoint>
#include <QString>
#include <QVector>
#include <QWidget>

#include <functional>

struct VTerm;
struct VTermScreen;
class QScrollBar;

// A terminal screen (xterm-256color) drawn by libvterm. It knows nothing about
// SSH: bytes from the server go to feed(), what the keyboard types comes out
// of send. Copying: select with the mouse, Ctrl+Shift+C; pasting: Ctrl+Shift+V
// (bracketed, so that a pasted text is not run line by line by a shell that
// knows bracketed paste). Shift+PageUp/PageDown and the wheel scroll back.
class TerminalWidget : public QWidget
{
public:
    explicit TerminalWidget(QWidget* parent = nullptr);
    ~TerminalWidget() override;

    TerminalWidget(const TerminalWidget&) = delete;
    TerminalWidget& operator=(const TerminalWidget&) = delete;

    void feed(const QByteArray& bytes);
    void setReadOnly(bool readOnly);  // after the session ended: no more input
    void reset();

    int columns() const { return columns_; }
    int rows() const { return rows_; }
    // The text of the screen (not of the scrollback), one line per row, without
    // trailing spaces: for tests and for "Copy screen".
    QString screenText() const;
    QString selectedText() const;
    int scrollbackLines() const { return static_cast<int>(scrollback_.size()); }

    std::function<void(const QByteArray&)> send;          // typed bytes for the server
    std::function<void(int columns, int rows)> resized;   // the PTY must follow
    std::function<void(const QString&)> titleChanged;
    std::function<void()> bell;

    static constexpr int ScrollbackLimit = 5000;

    // Callbacks of libvterm (public only for the C callbacks of the .cpp).
    struct Cell
    {
        QString text;
        QColor fg, bg;
        bool bold = false, italic = false, underline = false, reverse = false, strike = false;
        int width = 1;
    };
    void pushLine(int columns, const void* cells);
    bool popLine(int columns, void* cells);
    void moveCursor(int row, int column, bool visible);
    void setTitle(const QString& title);
    void ring();
    void output(const char* bytes, size_t length);

protected:
    void paintEvent(QPaintEvent* event) override;
    void resizeEvent(QResizeEvent* event) override;
    void keyPressEvent(QKeyEvent* event) override;
    void mousePressEvent(QMouseEvent* event) override;
    void mouseMoveEvent(QMouseEvent* event) override;
    void mouseReleaseEvent(QMouseEvent* event) override;
    void wheelEvent(QWheelEvent* event) override;
    bool focusNextPrevChild(bool next) override;  // Tab belongs to the shell
    void inputMethodEvent(QInputMethodEvent* event) override;

private:
    Cell cellAt(int line, int column) const;  // line: scrollback first, then the screen
    QPoint cellUnder(const QPoint& position) const;
    void paste();
    void copy();
    void updateScrollBar();
    void sendKey(int key, Qt::KeyboardModifiers modifiers, const QString& text);

    VTerm* vterm_ = nullptr;
    VTermScreen* screen_ = nullptr;
    QFont font_;
    QColor background_{0x1e, 0x1f, 0x1c};
    QColor foreground_{0xe8, 0xe6, 0xdf};
    int columns_ = 80;
    int rows_ = 24;
    int cellWidth_ = 8;
    int cellHeight_ = 16;
    int ascent_ = 12;
    QPoint cursor_;
    bool cursorVisible_ = true;
    bool readOnly_ = false;
    QList<QVector<Cell>> scrollback_;
    int scrollOffset_ = 0;  // lines scrolled back from the bottom
    QScrollBar* scrollBar_ = nullptr;
    bool selecting_ = false;
    QPoint selectionStart_{-1, -1}, selectionEnd_{-1, -1};  // (column, absolute line)
};

#endif // TERMINALWIDGET_H
