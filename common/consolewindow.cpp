#include "consolewindow.h"

#include <QObject>
#include <QTextEdit>
#include <QVBoxLayout>
#include <QTextCursor>
#include <QFontDatabase>

ConsoleWindow::ConsoleWindow(QWidget *parent)
    : QDialog(parent),
    m_console(new QTextEdit(this))
{
    setWindowTitle(QObject::tr("ServerGuard Central - Installer"));
    resize(850, 550);

    setModal(false);

    m_console->setReadOnly(true);

    m_console->setFont(
        QFontDatabase::systemFont(QFontDatabase::FixedFont)
        );

    m_console->setStyleSheet(
        "QTextEdit {"
        " background-color: #101418;"
        " color: #D6E2EA;"
        " border: 1px solid #303A42;"
        " padding: 8px;"
        "}"
        );

    auto *layout = new QVBoxLayout(this);
    layout->addWidget(m_console);

    setLayout(layout);
}

void ConsoleWindow::setConsoleTitle(const QString& title)
{
    setWindowTitle(
        QString("ServerGuard Central - %1").arg(title)
        );
}

void ConsoleWindow::appendOutput(const QString& text)
{
    m_console->moveCursor(QTextCursor::End);
    m_console->insertPlainText(text);
    m_console->ensureCursorVisible();
}

void ConsoleWindow::appendError(const QString& text)
{
    appendOutput(text);
}

void ConsoleWindow::finish(int exitCode)
{
    appendOutput(
        QObject::tr("\n\nProcess finished with exit code: %1\n")
            .arg(exitCode)
        );
}