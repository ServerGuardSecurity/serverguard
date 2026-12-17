#ifndef CONSOLEWINDOW_H
#define CONSOLEWINDOW_H

#include <QDialog>
#include <QString>

class QTextEdit;

class ConsoleWindow : public QDialog
{
    Q_OBJECT

public:
    explicit ConsoleWindow(QWidget *parent = nullptr);

    void setConsoleTitle(const QString& title);

    void appendOutput(const QString& text);
    void appendError(const QString& text);
    void finish(int exitCode);

private:
    QTextEdit *m_console;
};

#endif // CONSOLEWINDOW_H