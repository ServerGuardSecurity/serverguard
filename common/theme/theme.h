#ifndef THEME_H
#define THEME_H

class QApplication;

// One light look for all windows and system dialogs, whatever theme Windows has.
// Colours and rules of the standard controls: theme.qss. A window's own style
// sheet only describes what is special about it.
namespace Theme
{

void install(QApplication& app);

} // namespace Theme

#endif // THEME_H
