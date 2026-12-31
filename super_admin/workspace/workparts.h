#ifndef WORKPARTS_H
#define WORKPARTS_H

// Pieces shared by the work pages of the roles (incidents, maintenance,
// audit, reports, roles): tables, texts of states, the server choice and
// how a refusal of Central is shown.

#include "common/apiclient.h"

#include <QComboBox>
#include <QJsonObject>
#include <QString>
#include <QStringList>

#include <functional>

class QLabel;
class QTreeWidget;
class QTreeWidgetItem;
class QWidget;

namespace WorkParts
{

QTreeWidget* table(const QStringList& headers, QWidget* parent);
QLabel* statusLine(QWidget* parent);
void showStatus(QLabel* label, const QString& text, bool error = false);
// The reason Central gave, in the words of the program where it has them.
void showRefusal(QLabel* label, const ApiClient::Response& response);
QString refusal(const ApiClient::Response& response);

QString when(const QString& iso);            // local date and time, or a dash
QString severityText(const QString& code);   // low, medium, high, critical
void markSeverity(QTreeWidgetItem* item, int column, const QString& severity);
QString incidentStatusText(const QString& code);
QString taskStatusText(const QString& code);
QString priorityText(const QString& code);
QString historyKindText(const QString& kind);

// Asks for a text; false if cancelled or (when required) left empty.
bool askText(QWidget* parent, const QString& title, const QString& label, QString& text, bool required = true,
             bool multiline = true);

}

// A list of servers the administrator sees, filled from Central.
// Filling the list never emits currentIndexChanged: a view that reloads on a
// change of server would otherwise ask Central again for every item, in a
// loop. `done` runs once, only after the list was filled.
class ServerChoice : public QComboBox
{
public:
    ServerChoice(ApiClient* api, QWidget* parent = nullptr);
    void load(const std::function<void()>& done = {});
    QString serverId() const { return currentData().toString(); }
    // The last load succeeded (the list may still be empty).
    bool loaded() const { return loaded_; }
    bool loading() const { return loading_; }

private:
    ApiClient* api_;
    bool loaded_ = false;
    bool loading_ = false;
};

#endif // WORKPARTS_H
