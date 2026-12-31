#include "viewerpage.h"

#include <QAbstractItemView>
#include <QDateTime>
#include <QHeaderView>
#include <QLabel>
#include <QPointer>
#include <QShowEvent>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QTimer>
#include <QVBoxLayout>

ViewerPage::ViewerPage(ApiClient *api, const QString &title, QWidget *parent)
    : QWidget(parent), api_(api)
{
    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(8);

    auto *heading = new QLabel(title, this);
    heading->setObjectName(QStringLiteral("sectionTitle"));
    layout->addWidget(heading);

    body_ = new QVBoxLayout();
    body_->setSpacing(8);
    layout->addLayout(body_, 1);

    status_ = new QLabel(this);
    status_->setObjectName(QStringLiteral("statusLabel"));
    status_->setWordWrap(true);
    layout->addWidget(status_);

    timer_ = new QTimer(this);
    timer_->setInterval(REFRESH_MS);
    connect(timer_, &QTimer::timeout, this, [this]() { reload(); });
}

void ViewerPage::showEvent(QShowEvent *event)
{
    QWidget::showEvent(event);
    reload();
    timer_->start();
}

void ViewerPage::hideEvent(QHideEvent *event)
{
    timer_->stop();
    QWidget::hideEvent(event);
}

void ViewerPage::get(const QString &path, const std::function<void(const QJsonObject &)> &done)
{
    if (loading_)
        return;
    loading_ = true;
    setStatus(QObject::tr("Loading..."));
    api_->request("GET", path, [self = QPointer<ViewerPage>(this), done](const ApiClient::Response &response)
                  {
                      if (!self)
                          return;
                      self->loading_ = false;
                      if (!response.ok)
                      {
                          self->setStatus(response.error.isEmpty() ? QObject::tr("Central did not answer.")
                                                                   : response.error, true);
                          return;
                      }
                      self->setStatus(QObject::tr("Last update: %1")
                                          .arg(QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss"))));
                      done(response.object);
                  });
}

void ViewerPage::setStatus(const QString &text, bool error)
{
    status_->setText(text);
    status_->setStyleSheet(error ? QStringLiteral("color: #B64236; font-size: 12px;")
                                 : QStringLiteral("color: #69675F; font-size: 12px;"));
}

QTableWidget *ViewerPage::makeTable(const QStringList &columns, QWidget *parent)
{
    auto *table = new QTableWidget(0, int(columns.size()), parent);
    table->setHorizontalHeaderLabels(columns);
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    table->setSelectionBehavior(QAbstractItemView::SelectRows);
    table->setSelectionMode(QAbstractItemView::SingleSelection);
    table->setAlternatingRowColors(true);
    table->verticalHeader()->setVisible(false);
    table->horizontalHeader()->setStretchLastSection(true);
    table->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
    table->setWordWrap(false);
    return table;
}

void ViewerPage::setCell(QTableWidget *table, int row, int column, const QString &text, const QVariant &data)
{
    auto *item = new QTableWidgetItem(text);
    item->setToolTip(text);
    if (data.isValid())
        item->setData(Qt::UserRole, data);
    table->setItem(row, column, item);
}
