#ifndef LANGUAGE_H
#define LANGUAGE_H

#include <QList>
#include <QString>

class QPushButton;
class QWidget;

// Languages of the program. The texts in the code are English. Every file
// translations/serverguard_<code>.ts adds a language, nothing else has to be
// changed: see "Языки" in README.md.
namespace Language
{

struct Item
{
    QString code;  // "ru", "de", "pt_BR"
    QString name;  // in the language itself: "Русский"
};

QList<Item> available();
QString current();

// Loads the chosen language, or that of Windows. Before the first window.
void install();

// A button with the list of languages. The program restarts to change the
// language; with a question first if the user is signed in.
QPushButton *createButton(QWidget *parent, bool signedIn);

} // namespace Language

#endif // LANGUAGE_H
