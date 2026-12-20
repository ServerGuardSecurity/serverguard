#ifndef CENTRALTEXTS_H
#define CENTRALTEXTS_H

#include <QString>

// A text that came from Central (an error, the title of an event) in the
// language of the program. Central and its database keep one language, so the
// program translates. An unknown text is returned as it is.
QString centralText(const QString& text);

#endif // CENTRALTEXTS_H
