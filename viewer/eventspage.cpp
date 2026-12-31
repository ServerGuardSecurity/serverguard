#include "eventspage.h"
#include "viewerformat.h"

#include <QComboBox>
#include <QDateTimeEdit>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QJsonDocument>
#include <QJsonValue>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QSplitter>
#include <QTableWidget>
#include <QUrl>
#include <QUrlQuery>

using ViewerFormat::lastSeen;
using ViewerFormat::orDash;

namespace
{

constexpr int PAGE_SIZE = 100;
constexpr int CUSTOM_PERIOD = -1;

QString categoryName(const QString &code)
{
    if (code == QLatin1String("security"))
        return QObject::tr("Security");
    if (code == QLatin1String("connections"))
        return QObject::tr("Connections");
    if (code == QLatin1String("servers"))
        return QObject::tr("Servers");
    if (code == QLatin1String("controllers"))
        return QObject::tr("Controllers");
    if (code == QLatin1String("system"))
        return QObject::tr("Agents and system");
    if (code == QLatin1String("administration"))
        return QObject::tr("Administration");
    return code;
}

}  // namespace

EventsPage::EventsPage(ApiClient *api, QWidget *parent)
    : ViewerPage(api, QObject::tr("Events"), parent)
{
    auto *filters = new QGridLayout();
    server_ = new QComboBox(this);
    server_->addItem(QObject::tr("All servers"), QString());
    category_ = new QComboBox(this);
    category_->addItem(QObject::tr("All categories"), QString());
    for (const char *code : {"security", "connections", "servers", "controllers", "system"})
        category_->addItem(categoryName(QLatin1String(code)), QLatin1String(code));
    severity_ = new QComboBox(this);
    severity_->addItem(QObject::tr("Any severity"), QString());
    severity_->addItem(QObject::tr("Critical"), QStringLiteral("critical"));
    severity_->addItem(QObject::tr("High"), QStringLiteral("high"));
    severity_->addItem(QObject::tr("Medium"), QStringLiteral("medium"));
    severity_->addItem(QObject::tr("Low"), QStringLiteral("low"));
    severity_->addItem(QObject::tr("Information"), QStringLiteral("info"));
    source_ = new QComboBox(this);
    source_->addItem(QObject::tr("Any source"), QString());
    source_->addItem(QObject::tr("Agent of the server"), QStringLiteral("agent"));
    source_->addItem(QObject::tr("Central"), QStringLiteral("central"));
    source_->addItem(QObject::tr("Neighbour agents"), QStringLiteral("relay"));
    period_ = new QComboBox(this);
    period_->addItem(QObject::tr("Last 24 hours"), 1);
    period_->addItem(QObject::tr("Last 7 days"), 7);
    period_->addItem(QObject::tr("Last 30 days"), 30);
    period_->addItem(QObject::tr("All time"), 0);
    period_->addItem(QObject::tr("Dates..."), CUSTOM_PERIOD);
    period_->setCurrentIndex(1);
    from_ = new QDateTimeEdit(QDateTime::currentDateTime().addDays(-7), this);
    to_ = new QDateTimeEdit(QDateTime::currentDateTime(), this);
    for (QDateTimeEdit *edit : {from_, to_})
    {
        edit->setCalendarPopup(true);
        edit->setDisplayFormat(QStringLiteral("dd.MM.yyyy HH:mm"));
        edit->setEnabled(false);
    }
    search_ = new QLineEdit(this);
    search_->setPlaceholderText(QObject::tr("Text in the title or type"));
    search_->setClearButtonEnabled(true);
    auto *apply = new QPushButton(QObject::tr("Show"), this);

    filters->addWidget(new QLabel(QObject::tr("Server:"), this), 0, 0);
    filters->addWidget(server_, 0, 1);
    filters->addWidget(new QLabel(QObject::tr("Category:"), this), 0, 2);
    filters->addWidget(category_, 0, 3);
    filters->addWidget(new QLabel(QObject::tr("Severity:"), this), 0, 4);
    filters->addWidget(severity_, 0, 5);
    filters->addWidget(new QLabel(QObject::tr("Source:"), this), 0, 6);
    filters->addWidget(source_, 0, 7);
    filters->addWidget(new QLabel(QObject::tr("Period:"), this), 1, 0);
    filters->addWidget(period_, 1, 1);
    filters->addWidget(new QLabel(QObject::tr("From:"), this), 1, 2);
    filters->addWidget(from_, 1, 3);
    filters->addWidget(new QLabel(QObject::tr("To:"), this), 1, 4);
    filters->addWidget(to_, 1, 5);
    filters->addWidget(search_, 1, 6);
    filters->addWidget(apply, 1, 7);
    body()->addLayout(filters);

    auto restart = [this]()
    {
        page_ = 1;
        reload();
    };
    connect(period_, &QComboBox::activated, this, [this, restart]()
            {
                const bool custom = period_->currentData().toInt() == CUSTOM_PERIOD;
                from_->setEnabled(custom);
                to_->setEnabled(custom);
                restart();
            });
    for (QComboBox *combo : {server_, category_, severity_, source_})
        connect(combo, &QComboBox::activated, this, restart);
    connect(apply, &QPushButton::clicked, this, restart);
    connect(search_, &QLineEdit::returnPressed, this, restart);

    auto *split = new QSplitter(Qt::Vertical, this);
    table_ = makeTable({QObject::tr("Time"), QObject::tr("Severity"), QObject::tr("Category"), QObject::tr("Server"),
                        QObject::tr("Source"), QObject::tr("Event")}, split);
    connect(table_, &QTableWidget::itemSelectionChanged, this, &EventsPage::openSelected);
    details_ = new QPlainTextEdit(split);
    details_->setReadOnly(true);
    details_->setPlaceholderText(QObject::tr("Choose an event to see it in full."));
    split->addWidget(table_);
    split->addWidget(details_);
    split->setStretchFactor(0, 3);
    split->setStretchFactor(1, 1);
    body()->addWidget(split, 1);

    auto *pager = new QHBoxLayout();
    previous_ = new QPushButton(QObject::tr("Newer"), this);
    next_ = new QPushButton(QObject::tr("Older"), this);
    pageLabel_ = new QLabel(this);
    connect(previous_, &QPushButton::clicked, this, [this]() { if (page_ > 1) { --page_; reload(); } });
    connect(next_, &QPushButton::clicked, this, [this]() { if (page_ < pages_) { ++page_; reload(); } });
    pager->addStretch(1);
    pager->addWidget(previous_);
    pager->addWidget(pageLabel_);
    pager->addWidget(next_);
    body()->addLayout(pager);
}

QString EventsPage::query() const
{
    QUrlQuery query;
    query.addQueryItem(QStringLiteral("page"), QString::number(page_));
    query.addQueryItem(QStringLiteral("page_size"), QString::number(PAGE_SIZE));
    for (const auto &[name, combo] : {std::pair{"server", server_}, std::pair{"category", category_},
                                      std::pair{"severity", severity_}, std::pair{"source", source_}})
    {
        const QString value = combo->currentData().toString();
        if (!value.isEmpty())
            query.addQueryItem(QLatin1String(name), value);
    }
    const int days = period_->currentData().toInt();
    if (days == CUSTOM_PERIOD)
    {
        query.addQueryItem(QStringLiteral("since"), from_->dateTime().toUTC().toString(Qt::ISODate));
        query.addQueryItem(QStringLiteral("until"), to_->dateTime().toUTC().toString(Qt::ISODate));
    }
    else if (days > 0)
    {
        query.addQueryItem(QStringLiteral("days"), QString::number(days));
    }
    if (!search_->text().trimmed().isEmpty())
        query.addQueryItem(QStringLiteral("search"), search_->text().trimmed());
    return query.toString(QUrl::FullyEncoded);
}

void EventsPage::reload()
{
    if (!serversLoaded_)
    {
        loadServers();
        return;
    }
    get(QStringLiteral("/api/v1/viewer/events?") + query(), [this](const QJsonObject &answer) { showEvents(answer); });
}

void EventsPage::loadServers()
{
    get(QStringLiteral("/api/v1/viewer/servers"), [this](const QJsonObject &answer)
        {
            const QString chosen = wanted_.isEmpty() ? server_->currentData().toString() : wanted_;
            while (server_->count() > 1)
                server_->removeItem(1);
            for (const QJsonValue &value : answer.value(QStringLiteral("servers")).toArray())
            {
                const QJsonObject server = value.toObject();
                server_->addItem(server.value(QStringLiteral("name")).toString(),
                                 server.value(QStringLiteral("public_id")).toString());
            }
            server_->setCurrentIndex(qMax(0, server_->findData(chosen)));
            wanted_.clear();
            serversLoaded_ = true;
            reload();
        });
}

void EventsPage::showServer(const QString &publicId)
{
    page_ = 1;
    const int index = server_->findData(publicId);
    if (index < 0)
    {
        wanted_ = publicId;
        serversLoaded_ = false;
        return;  // the page asks for the servers when it is shown
    }
    server_->setCurrentIndex(index);
}

void EventsPage::showEvents(const QJsonObject &answer)
{
    const QJsonArray events = answer.value(QStringLiteral("events")).toArray();
    table_->setSortingEnabled(false);
    table_->clearContents();
    table_->setRowCount(int(events.size()));
    int row = 0;
    for (const QJsonValue &value : events)
    {
        const QJsonObject event = value.toObject();
        setCell(table_, row, 0, lastSeen(event.value(QStringLiteral("created_at"))), event);
        setCell(table_, row, 1, event.value(QStringLiteral("severity")).toString());
        setCell(table_, row, 2, categoryName(event.value(QStringLiteral("category")).toString()));
        setCell(table_, row, 3, orDash(event.value(QStringLiteral("details")).toObject()
                                           .value(QStringLiteral("server")).toString()));
        setCell(table_, row, 4, orDash(event.value(QStringLiteral("source")).toString()));
        setCell(table_, row, 5, orDash(event.value(QStringLiteral("description")).toString()));
        ++row;
    }
    const QJsonObject pagination = answer.value(QStringLiteral("pagination")).toObject();
    pages_ = qMax(1, pagination.value(QStringLiteral("total_pages")).toInt(1));
    pageLabel_->setText(QObject::tr("Page %1 of %2 (%3 events)")
                            .arg(page_).arg(pages_).arg(pagination.value(QStringLiteral("total")).toInt()));
    previous_->setEnabled(page_ > 1);
    next_->setEnabled(page_ < pages_);
    details_->clear();
    if (events.isEmpty())
        setStatus(QObject::tr("No events match the filters."));
}

void EventsPage::openSelected()
{
    const QList<QTableWidgetItem *> selected = table_->selectedItems();
    if (selected.isEmpty())
        return;
    const QTableWidgetItem *first = table_->item(selected.first()->row(), 0);
    if (first == nullptr)
        return;
    const QJsonObject event = first->data(Qt::UserRole).toJsonObject();
    showEvent(event);
    // The full text and the details come from Central; the row already shows the rest.
    const QString id = event.value(QStringLiteral("public_id")).toString();
    if (id.isEmpty())
        return;
    api_->request("GET", QStringLiteral("/api/v1/viewer/events/%1").arg(id),
                  [self = QPointer<EventsPage>(this), id](const ApiClient::Response &response)
                  {
                      if (!self || !response.ok)
                          return;
                      const QJsonObject full = response.object.value(QStringLiteral("event")).toObject();
                      if (full.value(QStringLiteral("public_id")).toString() == id)
                          self->showEvent(full);
                  });
}

void EventsPage::showEvent(const QJsonObject &event)
{
    QStringList lines;
    lines << QObject::tr("Time: %1").arg(lastSeen(event.value(QStringLiteral("created_at"))));
    lines << QObject::tr("Severity: %1").arg(event.value(QStringLiteral("severity")).toString());
    lines << QObject::tr("Category: %1").arg(categoryName(event.value(QStringLiteral("category")).toString()));
    lines << QObject::tr("Type: %1").arg(event.value(QStringLiteral("action")).toString());
    lines << QObject::tr("Source: %1 (%2)").arg(orDash(event.value(QStringLiteral("source")).toString()),
                                               event.value(QStringLiteral("delivery")).toString());
    lines << QObject::tr("Event: %1").arg(event.value(QStringLiteral("description")).toString());
    const QString text = event.value(QStringLiteral("text")).toString();
    if (!text.isEmpty())
        lines << QString() << text;
    const QJsonObject details = event.value(QStringLiteral("details")).toObject();
    if (!details.isEmpty())
        lines << QString() << QObject::tr("Details:")
              << QString::fromUtf8(QJsonDocument(details).toJson(QJsonDocument::Indented));
    details_->setPlainText(lines.join(QLatin1Char('\n')));
}
