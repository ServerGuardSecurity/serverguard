#ifndef NAVIGATIONMANAGER_H
#define NAVIGATIONMANAGER_H

#include <QList>
#include <QObject>
#include <QPointer>
#include <QString>
#include <QStringList>

class QMenu;
class QPushButton;
class QToolButton;
class QWidget;

// The sections of the main window and how one gets to them, at any width:
//
// * the buttons of the sections the workspace allows stay in the header as long
//   as they fit; the others move into a "More" menu, in the same order;
// * Ctrl+1..9 opens the sections in their order, Alt+Left goes back;
// * the section last open is remembered on this computer and opened next time
//   if the workspace still has it.
//
// Which sections exist is decided by Central (GET /api/v1/auth/workspace);
// this class only arranges the buttons it is given.
class NavigationManager : public QObject
{
public:
    NavigationManager(QWidget* header, QWidget* window);

    // A section button in the order of the header; hidden buttons are not allowed.
    void add(const QString& code, QPushButton* button);
    // Buttons that always stay in the header (notifications, logout, ...): their
    // width is kept free.
    void keep(QWidget* widget);

    void arrange();
    bool open(const QString& code);
    bool back();
    // Opens the remembered section, else home; false if neither is allowed.
    bool openStart(const QString& home);

    QStringList allowed() const;
    QStringList overflowing() const;
    QString current() const { return current_; }

    // Which of the buttons fit: the first ones whose widths and the "More" button fit.
    static QList<bool> fitting(const QList<int>& widths, int available, int moreWidth, int spacing);

    static QString rememberedSection();
    static void rememberSection(const QString& code);

protected:
    bool eventFilter(QObject* watched, QEvent* event) override;

private:
    struct Section
    {
        QString code;
        QPointer<QPushButton> button;
    };

    void opened(const QString& code);

    QWidget* header_;
    QToolButton* more_ = nullptr;
    QMenu* menu_ = nullptr;
    QList<Section> sections_;
    QList<QPointer<QWidget>> kept_;
    QStringList history_;
    QString current_;
    bool arranging_ = false;
};

#endif // NAVIGATIONMANAGER_H
