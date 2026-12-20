#include "language.h"

#include <QActionGroup>
#include <QApplication>
#include <QDebug>
#include <QDir>
#include <QLocale>
#include <QMenu>
#include <QMessageBox>
#include <QObject>
#include <QProcess>
#include <QPushButton>
#include <QSettings>
#include <QTranslator>

namespace
{

const QString kEnglish = QStringLiteral("en");
const QString kSetting = QStringLiteral("language");
const QString kFolder = QStringLiteral(":/i18n");

QString fileOf(const QString& code)
{
    return kFolder + QStringLiteral("/serverguard_%1.qm").arg(code);
}

bool exists(const QString& code)
{
    return code == kEnglish || QFile::exists(fileOf(code));
}

QString chosen()
{
    // The variable is for tests and translators: it does not change the saved choice.
    for (const QString& code : {qEnvironmentVariable("SERVERGUARD_LANGUAGE"), QSettings().value(kSetting).toString()})
        if (!code.isEmpty() && exists(code))
            return code;

    for (const QString& tag : QLocale::system().uiLanguages())  // "pt-BR", "ru-RU", "ru"
    {
        const QString code = QString(tag).replace('-', '_');
        for (const QString& candidate : {code, code.section('_', 0, 0)})
            if (exists(candidate))
                return candidate;
    }
    return kEnglish;
}

void load(const QString& file)
{
    auto *translator = new QTranslator(qApp);
    if (translator->load(file))
        QCoreApplication::installTranslator(translator);
    else
        delete translator;
}

void change(const QString& code, QWidget *parent, bool signedIn)
{
    if (code == Language::current())
        return;
    if (signedIn
        && QMessageBox::question(parent, QObject::tr("Language"),
                                 QObject::tr("The program will restart to change the language, and you will have to "
                                             "sign in again. Restart now?"))
               != QMessageBox::Yes)
        return;

    QSettings settings;
    settings.setValue(kSetting, code);
    settings.sync();
    if (QProcess::startDetached(QCoreApplication::applicationFilePath(), {}))
        QCoreApplication::exit(0);
    else
        QMessageBox::information(parent, QObject::tr("Language"),
                                 QObject::tr("The language will change the next time the program starts."));
}

} // namespace

namespace Language
{

QString current()
{
    static const QString code = chosen();
    return code;
}

QList<Item> available()
{
    QList<Item> items = {{kEnglish, QStringLiteral("English")}};
    const QString prefix = QStringLiteral("serverguard_");
    for (const QString& file : QDir(kFolder).entryList({prefix + QStringLiteral("*.qm")}, QDir::Files, QDir::Name))
    {
        const QString code = file.chopped(3).mid(prefix.size());
        QTranslator translator;
        if (!translator.load(kFolder + '/' + file))
            continue;
        //: The name of your language in that language, for example "Deutsch".
        const char *self = QT_TRANSLATE_NOOP("Language", "English");
        const QString name = translator.translate("Language", self);
        items.append({code, name.isEmpty() ? code : name});
    }
    return items;
}

void install()
{
    const QString code = current();
    qInfo() << "Language:" << code;
    if (code != kEnglish)
    {
        load(kFolder + QStringLiteral("/qtbase_%1.qm").arg(code));  // buttons of the standard dialogs
        load(fileOf(code));
    }
    QGuiApplication::setLayoutDirection(QLocale(code).textDirection());
}

QPushButton *createButton(QWidget *parent, bool signedIn)
{
    auto *button = new QPushButton(parent);
    button->setObjectName(QStringLiteral("languageButton"));
    button->setCursor(Qt::PointingHandCursor);
    button->setToolTip(QObject::tr("Language"));

    auto *menu = new QMenu(button);
    auto *group = new QActionGroup(menu);
    for (const Item& item : available())
    {
        QAction *action = menu->addAction(item.name);
        action->setCheckable(true);
        action->setActionGroup(group);
        action->setChecked(item.code == current());
        if (action->isChecked())
            button->setText(QStringLiteral("🌐 ") + item.name);
        QObject::connect(action, &QAction::triggered, button, [code = item.code, button, signedIn, group]()
                         {
                             change(code, button->window(), signedIn);
                             for (QAction *other : group->actions())  // still the old one if cancelled
                                 other->setChecked(button->text().endsWith(' ' + other->text()));
                         });
    }
    button->setMenu(menu);
    return button;
}

} // namespace Language
