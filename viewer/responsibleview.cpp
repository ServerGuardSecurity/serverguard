#include "responsibleview.h"

#include <QHeaderView>
#include <QJsonObject>
#include <QLabel>
#include <QTime>
#include <QTimer>
#include <QTreeWidget>
#include <QVBoxLayout>

namespace
{

constexpr int REFRESH_INTERVAL_MS = 30000;

enum Column { Name, Role, Scope, ColumnCount };

// The same names as on the Access page of the administrators.
QString roleName(const QString &code, const QString &fallback)
{
    if (code == QLatin1String("super_admin"))
        return QObject::tr("Super Administrator");
    if (code == QLatin1String("infrastructure_admin"))
        return QObject::tr("Infrastructure Admin");
    if (code == QLatin1String("ot_admin"))
        return QObject::tr("OT Admin");
    if (code == QLatin1String("security_admin"))
        return QObject::tr("Security Admin");
    if (code == QLatin1String("operator"))
        return QObject::tr("Operator");
    if (code == QLatin1String("maintenance_support"))
        return QObject::tr("Maintenance Support");
    if (code == QLatin1String("auditor"))
        return QObject::tr("Auditor");
    if (code == QLatin1String("viewer"))
        return QObject::tr("Viewer");
    return fallback;
}

QString scopeText(const QJsonObject &scope)
{
    const QString type = scope.value(QStringLiteral("type")).toString();
    const QString kind = type == QLatin1String("data_center") ? QObject::tr("Data center")
                         : type == QLatin1String("network_zone") ? QObject::tr("Network")
                         : type == QLatin1String("server_group") ? QObject::tr("Group")
                                                                 : QObject::tr("Server");
    return kind + QStringLiteral(": ") + scope.value(QStringLiteral("name")).toString();
}

} // namespace

ResponsibleView::ResponsibleView(ApiClient *api, QWidget *parent)
    : QWidget(parent),
    api_(api)
{
    auto *layout = new QVBoxLayout(this);

    statusLabel_ = new QLabel(QObject::tr("Loading..."), this);
    statusLabel_->setWordWrap(true);
    layout->addWidget(statusLabel_);

    list_ = new QTreeWidget(this);
    list_->setColumnCount(ColumnCount);
    list_->setHeaderLabels({QObject::tr("Administrator"), QObject::tr("Role"), QObject::tr("Responsible for")});
    list_->setRootIsDecorated(false);
    list_->setWordWrap(true);
    list_->header()->setSectionResizeMode(Name, QHeaderView::ResizeToContents);
    list_->header()->setSectionResizeMode(Role, QHeaderView::ResizeToContents);
    layout->addWidget(list_, 1);

    timer_ = new QTimer(this);
    timer_->setInterval(REFRESH_INTERVAL_MS);
    connect(timer_, &QTimer::timeout, this, &ResponsibleView::reload);
}

void ResponsibleView::showEvent(QShowEvent *event)
{
    QWidget::showEvent(event);
    reload();
    timer_->start();
}

void ResponsibleView::hideEvent(QHideEvent *event)
{
    timer_->stop();
    QWidget::hideEvent(event);
}

void ResponsibleView::reload()
{
    if (loading_)
        return;
    loading_ = true;

    api_->request("GET", QStringLiteral("/api/v1/viewer/administrators"),
                  [this](const ApiClient::Response &response)
    {
        loading_ = false;
        if (response.ok)
        {
            showPeople(response.object.value(QStringLiteral("administrators")).toArray());
            return;
        }
        // The list shows the last answer, not the present state.
        list_->setEnabled(false);
        statusLabel_->setStyleSheet(QStringLiteral("color: #B64236;"));
        statusLabel_->setText(response.statusCode == 404
                                  ? QObject::tr("Central does not support this list yet. Update Central.")
                                  : QObject::tr("Could not get the data: ") + response.error);
    });
}

void ResponsibleView::showPeople(const QJsonArray &people)
{
    list_->clear();
    for (const QJsonValue &value : people)
    {
        const QJsonObject person = value.toObject();

        QStringList scopes;
        if (person.value(QStringLiteral("everything")).toBool())
            scopes.append(QObject::tr("Whole infrastructure"));
        else
            for (const QJsonValue &scope : person.value(QStringLiteral("scopes")).toArray())
                scopes.append(scopeText(scope.toObject()));

        auto *item = new QTreeWidgetItem(list_);
        item->setText(Name, person.value(QStringLiteral("name")).toString());
        item->setText(Role, roleName(person.value(QStringLiteral("role_code")).toString(),
                                     person.value(QStringLiteral("role_name")).toString()));
        item->setText(Scope, scopes.join(QLatin1Char('\n')));
    }

    list_->setEnabled(true);
    statusLabel_->setStyleSheet(QString());
    statusLabel_->setText(people.isEmpty()
                              ? QObject::tr("Nobody is assigned to your servers.")
                              : QObject::tr("Updated at %1").arg(QTime::currentTime().toString("HH:mm:ss")));
}
