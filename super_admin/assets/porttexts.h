#ifndef PORTTEXTS_H
#define PORTTEXTS_H

#include <QString>

// Names for the codes of the agent module security.ports.
namespace PortTexts
{

struct Risk
{
    QString title;
    QString explanation;
    bool danger = false;  // looks like an attack; the others are only worth a look
};

Risk risk(const QString& code);
QString exposure(const QString& code);
QString purpose(const QString& code);
QString flood(const QString& code);

} // namespace PortTexts

#endif // PORTTEXTS_H
