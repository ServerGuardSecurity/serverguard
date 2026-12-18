#ifndef UISTRINGS_H
#define UISTRINGS_H

#include <QString>
#include <cstddef>

// Narrow UTF-8 string literal -> QString:  "text"_s
inline QString operator""_s(const char *str, std::size_t size)
{
    return QString::fromUtf8(str, static_cast<qsizetype>(size));
}

#endif // UISTRINGS_H