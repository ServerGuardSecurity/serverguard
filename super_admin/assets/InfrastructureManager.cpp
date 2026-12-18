#include "InfrastructureManager.h"
#include "super_admin/window/mainwindow.h"
#include "ui_DataCenterDialog.h"
#include "ui_NetworkDialog.h"
#include "ui_ServerGroupDialog.h"
#include "ui_ManagedServerDialog.h"
#include "ui_PickDialog.h"
#include "ui_SshPasswordDialog.h"
#include "ui_SshBusyDialog.h"
#include <QAction>
#include <QApplication>
#include <QBrush>
#include <QClipboard>
#include <QColor>
#include <QContextMenuEvent>
#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDialog>
#include <QEvent>
#include <QHash>
#include <QHostAddress>
#include <QIcon>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMenu>
#include <QMessageBox>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QPainter>
#include <QPixmap>
#include <QSslCertificate>
#include <QSslConfiguration>
#include <QSslError>
#include <QTreeWidget>
#include <QTreeWidgetItem>
#include <QTreeWidgetItemIterator>
#include <QUrl>
#include <functional>
static inline QString operator""_s(const char *str,size_t size){return QString::fromUtf8(str,static_cast<qsizetype>(size));}
using Kind=InfrastructureManager::Kind;
using ApiResult=InfrastructureManager::ApiResult;
namespace
{
QString normalizeFp(QString fp)
{
    fp.remove(QLatin1Char(':'));
    fp.remove(QLatin1Char(' '));
    fp.remove(QLatin1Char('\n'));
    fp.remove(QLatin1Char('\r'));
    return fp.trimmed().toUpper();
}
QString certFp(const QSslCertificate& cert)
{
    if(cert.isNull())return{};
    return QString::fromLatin1(cert.digest(QCryptographicHash::Sha256).toHex()).toUpper();
}
QString publicIdOf(const QJsonObject& o){return o["public_id"_s].toString().trimmed();}
QString txt(const QLineEdit *e){return e->text().trimmed();}
// Code of the data center that holds the servers of the user's own network.
constexpr char kLocalCenterCode[]="local-network";
bool isLocalCenter(const QJsonObject& o){return o["code"_s].toString()==QLatin1String(kLocalCenterCode);}
bool isRemoteCenter(const QJsonObject& o){return !isLocalCenter(o);}
bool isLocalAddress(const QString& text)
{
    // Private networks, VPN networks such as Tailscale (100.64/10) and
    // loopback, which is used for ports forwarded to a virtual machine.
    const QHostAddress address(text);
    for(const char *subnet:{"10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","169.254.0.0/16","100.64.0.0/10","127.0.0.0/8","fc00::/7"})
        if(address.isInSubnet(QHostAddress::parseSubnet(QString::fromLatin1(subnet))))return true;
    return false;
}
QString choiceText(const QJsonObject& o){return "%1 (ID %2)"_s.arg(o["name"_s].toString()).arg(o["id"_s].toInt());}
int choiceId(const QString& text)
{
    const int p=text.lastIndexOf(QLatin1String("(ID "));
    if(p<0)return 0;
    return text.mid(p+4).section(QLatin1Char(')'),0,0).toInt();
}
void showApiError(QWidget *parent,const QString& title,const ApiResult& r)
{
    QMessageBox::warning(parent,title,r.error.isEmpty()?"Unknown API error."_s:r.error);
}
struct KindInfo
{
    const char *deletePath;
    const char *childrenPath;
    const char *childrenKey;
    Kind childKind;
};
const KindInfo& kindInfo(Kind kind)
{
    static const KindInfo table[]={
        {"/api/v1/infrastructure/data-centers/%1","/api/v1/infrastructure/data-centers/%1/networks","networks",Kind::Network},
        {"/api/v1/infrastructure/networks/%1","/api/v1/infrastructure/networks/%1/server-groups","server_groups",Kind::Group},
        {"/api/v1/infrastructure/server-groups/%1","/api/v1/infrastructure/server-groups/%1/servers","servers",Kind::Server},
        {"/api/v1/infrastructure/servers/%1",nullptr,nullptr,Kind::Server}
    };
    return table[static_cast<int>(kind)];
}
QString ruName(Kind kind)
{
    switch(kind)
    {
    case Kind::DataCenter: return "дата-центр"_s;
    case Kind::Network: return "зону"_s;
    case Kind::Group: return "группу серверов"_s;
    case Kind::Server: return "сервер"_s;
    }
    return {};
}
QString cascadeQuestion(Kind kind,const QString& name)
{
    switch(kind)
    {
    case Kind::Server:
        return "Удалить сервер \"%1\"?\nЭто действие необратимо."_s.arg(name);
    case Kind::Group:
        return "Удалить группу \"%1\" и ВСЕ серверы в ней?\n\nВсе серверы этой группы будут удалены безвозвратно."_s.arg(name);
    case Kind::Network:
        return "Удалить зону \"%1\", ВСЕ группы и ВСЕ серверы в ней?\n\nЭто действие удалит всю иерархию внутри зоны безвозвратно."_s.arg(name);
    case Kind::DataCenter:
        return "Удалить дата-центр \"%1\", ВСЕ зоны, ВСЕ группы и ВСЕ серверы?\n\nЭТО УДАЛИТ ВСЮ ИЕРАРХИЮ ВНУТРИ ДАТА-ЦЕНТРА БЕЗВОЗВРАТНО.\n\nПодтверждаете полное уничтожение?"_s.arg(name);
    }
    return {};
}
struct AssetRow
{
    const char *category;
    const char *categoryName;
    const char *type;
    const char *typeName;
    const char *agentProfile;
    const char *agentProfileName;
    const char *legacyServerType;
};
struct ProfileRow{const char *id;const char *name;};
constexpr ProfileRow kProfiles[]={{"IT_STANDARD","IT Standard"},{"OT_PASSIVE","OT Passive"},{"RESTRICTED","Restricted"},{"DISCOVERY","Discovery"}};
constexpr AssetRow kAssetRows[]={
    {"IT","IT / АСУП","general","Универсальный сервер","IT_STANDARD","IT Standard","general"},
    {"IT","IT / АСУП","web","Web-сервер","IT_STANDARD","IT Standard","web"},
    {"IT","IT / АСУП","application","Сервер приложений","IT_STANDARD","IT Standard","application"},
    {"IT","IT / АСУП","api","API-сервер","IT_STANDARD","IT Standard","application"},
    {"IT","IT / АСУП","file","Файловый сервер","IT_STANDARD","IT Standard","general"},
    {"IT","IT / АСУП","print","Сервер печати","IT_STANDARD","IT Standard","general"},
    {"IT","IT / АСУП","proxy","Proxy-сервер","IT_STANDARD","IT Standard","general"},
    {"IT","IT / АСУП","reverse_proxy","Reverse Proxy","IT_STANDARD","IT Standard","web"},
    {"IT","IT / АСУП","load_balancer","Load Balancer","IT_STANDARD","IT Standard","general"},
    {"IT","IT / АСУП","cache","Cache-сервер","IT_STANDARD","IT Standard","general"},
    {"IT","IT / АСУП","message_broker","Message Broker","IT_STANDARD","IT Standard","application"},
    {"IT","IT / АСУП","integration","Сервер интеграции","IT_STANDARD","IT Standard","application"},
    {"IT","IT / АСУП","license","License-сервер","IT_STANDARD","IT Standard","general"},
    {"IT","IT / АСУП","remote_access","Сервер удалённого доступа","IT_STANDARD","IT Standard","general"},
    {"IT","IT / АСУП","terminal","Terminal-сервер","IT_STANDARD","IT Standard","general"},
    {"IT","IT / АСУП","bastion","Bastion Host","RESTRICTED","Restricted","general"},
    {"DATABASE","Базы данных","database","Сервер базы данных","IT_STANDARD","IT Standard","database"},
    {"DATABASE","Базы данных","sql_database","SQL Database","IT_STANDARD","IT Standard","database"},
    {"DATABASE","Базы данных","nosql_database","NoSQL Database","IT_STANDARD","IT Standard","database"},
    {"DATABASE","Базы данных","database_replica","Database Replica","IT_STANDARD","IT Standard","database"},
    {"DATABASE","Базы данных","database_cluster","Database Cluster","IT_STANDARD","IT Standard","database"},
    {"DATABASE","Базы данных","database_proxy","Database Proxy","IT_STANDARD","IT Standard","database"},
    {"DATABASE","Базы данных","data_warehouse","Data Warehouse","IT_STANDARD","IT Standard","database"},
    {"DATABASE","Базы данных","timeseries_database","Time-series Database","IT_STANDARD","IT Standard","database"},
    {"DATABASE","Базы данных","inmemory_database","In-memory Database","IT_STANDARD","IT Standard","database"},
    {"ENTERPRISE","Корпоративные системы","erp","ERP","IT_STANDARD","IT Standard","application"},
    {"ENTERPRISE","Корпоративные системы","crm","CRM","IT_STANDARD","IT Standard","application"},
    {"ENTERPRISE","Корпоративные системы","mes","MES","IT_STANDARD","IT Standard","application"},
    {"ENTERPRISE","Корпоративные системы","wms","WMS","IT_STANDARD","IT Standard","application"},
    {"ENTERPRISE","Корпоративные системы","hr","HR-система","IT_STANDARD","IT Standard","application"},
    {"ENTERPRISE","Корпоративные системы","accounting","Бухгалтерская система","IT_STANDARD","IT Standard","application"},
    {"ENTERPRISE","Корпоративные системы","document_management","Document Management","IT_STANDARD","IT Standard","application"},
    {"ENTERPRISE","Корпоративные системы","bi","BI-система","IT_STANDARD","IT Standard","application"},
    {"ENTERPRISE","Корпоративные системы","planning","Planning-система","IT_STANDARD","IT Standard","application"},
    {"ENTERPRISE","Корпоративные системы","edi","EDI","IT_STANDARD","IT Standard","application"},
    {"ENTERPRISE","Корпоративные системы","enterprise_portal","Enterprise Portal","IT_STANDARD","IT Standard","web"},
    {"SECURITY","Безопасность и мониторинг","monitoring","Monitoring-сервер","IT_STANDARD","IT Standard","application"},
    {"SECURITY","Безопасность и мониторинг","metrics","Metrics-сервер","IT_STANDARD","IT Standard","application"},
    {"SECURITY","Безопасность и мониторинг","logging","Logging-сервер","IT_STANDARD","IT Standard","application"},
    {"SECURITY","Безопасность и мониторинг","siem","SIEM","RESTRICTED","Restricted","application"},
    {"SECURITY","Безопасность и мониторинг","security_management","Security Management","RESTRICTED","Restricted","application"},
    {"SECURITY","Безопасность и мониторинг","vulnerability_scanner","Vulnerability Scanner","RESTRICTED","Restricted","application"},
    {"SECURITY","Безопасность и мониторинг","ids","IDS","RESTRICTED","Restricted","application"},
    {"SECURITY","Безопасность и мониторинг","ips","IPS","RESTRICTED","Restricted","application"},
    {"SECURITY","Безопасность и мониторинг","edr","EDR","RESTRICTED","Restricted","application"},
    {"SECURITY","Безопасность и мониторинг","ndr","NDR","RESTRICTED","Restricted","application"},
    {"SECURITY","Безопасность и мониторинг","soc","SOC-система","RESTRICTED","Restricted","application"},
    {"SECURITY","Безопасность и мониторинг","audit","Audit-система","RESTRICTED","Restricted","application"},
    {"SECURITY","Безопасность и мониторинг","alerting","Alerting-система","IT_STANDARD","IT Standard","application"},
    {"BACKUP","Резервное копирование","backup","Backup-сервер","RESTRICTED","Restricted","general"},
    {"BACKUP","Резервное копирование","backup_repository","Backup Repository","RESTRICTED","Restricted","general"},
    {"BACKUP","Резервное копирование","archive","Archive-сервер","RESTRICTED","Restricted","general"},
    {"BACKUP","Резервное копирование","recovery","Recovery-сервер","RESTRICTED","Restricted","general"},
    {"BACKUP","Резервное копирование","disaster_recovery","Disaster Recovery","RESTRICTED","Restricted","general"},
    {"BACKUP","Резервное копирование","replication","Replication-сервер","RESTRICTED","Restricted","general"},
    {"VIRTUALIZATION","Виртуализация и Cloud","hypervisor","Hypervisor","IT_STANDARD","IT Standard","virtual"},
    {"VIRTUALIZATION","Виртуализация и Cloud","virtualization_management","Virtualization Management","IT_STANDARD","IT Standard","virtual"},
    {"VIRTUALIZATION","Виртуализация и Cloud","vm_host","VM Host","IT_STANDARD","IT Standard","virtual"},
    {"VIRTUALIZATION","Виртуализация и Cloud","container_host","Container Host","IT_STANDARD","IT Standard","virtual"},
    {"VIRTUALIZATION","Виртуализация и Cloud","container_management","Container Management","IT_STANDARD","IT Standard","application"},
    {"VIRTUALIZATION","Виртуализация и Cloud","kubernetes_control_plane","Kubernetes Control Plane","RESTRICTED","Restricted","application"},
    {"VIRTUALIZATION","Виртуализация и Cloud","kubernetes_worker","Kubernetes Worker","IT_STANDARD","IT Standard","virtual"},
    {"VIRTUALIZATION","Виртуализация и Cloud","cloud_management","Cloud Management","RESTRICTED","Restricted","application"},
    {"VIRTUALIZATION","Виртуализация и Cloud","storage_virtualization","Storage Virtualization","IT_STANDARD","IT Standard","virtual"},
    {"NETWORK","Сетевая инфраструктура","dns","DNS","IT_STANDARD","IT Standard","other"},
    {"NETWORK","Сетевая инфраструктура","dhcp","DHCP","IT_STANDARD","IT Standard","other"},
    {"NETWORK","Сетевая инфраструктура","ntp","NTP","IT_STANDARD","IT Standard","other"},
    {"NETWORK","Сетевая инфраструктура","vpn","VPN","RESTRICTED","Restricted","other"},
    {"NETWORK","Сетевая инфраструктура","firewall","Firewall","RESTRICTED","Restricted","physical"},
    {"NETWORK","Сетевая инфраструктура","router","Router","DISCOVERY","Discovery","physical"},
    {"NETWORK","Сетевая инфраструктура","gateway","Gateway","DISCOVERY","Discovery","physical"},
    {"NETWORK","Сетевая инфраструктура","network_controller","Network Controller","IT_STANDARD","IT Standard","application"},
    {"NETWORK","Сетевая инфраструктура","wireless_controller","Wireless Controller","DISCOVERY","Discovery","physical"},
    {"NETWORK","Сетевая инфраструктура","mail","Mail-сервер","IT_STANDARD","IT Standard","application"},
    {"NETWORK","Сетевая инфраструктура","communication","Communication-сервер","IT_STANDARD","IT Standard","application"},
    {"NETWORK","Сетевая инфраструктура","voip","VoIP","DISCOVERY","Discovery","physical"},
    {"OT","АСУТП / OT","scada","SCADA","OT_PASSIVE","OT Passive","industrial"},
    {"OT","АСУТП / OT","hmi","HMI","OT_PASSIVE","OT Passive","industrial"},
    {"OT","АСУТП / OT","historian","Historian","OT_PASSIVE","OT Passive","industrial"},
    {"OT","АСУТП / OT","opc_server","OPC Server","OT_PASSIVE","OT Passive","industrial"},
    {"OT","АСУТП / OT","opc_ua","OPC UA Server","OT_PASSIVE","OT Passive","industrial"},
    {"OT","АСУТП / OT","industrial_application","Industrial Application","OT_PASSIVE","OT Passive","industrial"},
    {"OT","АСУТП / OT","engineering","Engineering Server","OT_PASSIVE","OT Passive","industrial"},
    {"OT","АСУТП / OT","engineering_workstation","Engineering Workstation","OT_PASSIVE","OT Passive","industrial"},
    {"OT","АСУТП / OT","industrial_alarm","Industrial Alarm","OT_PASSIVE","OT Passive","industrial"},
    {"OT","АСУТП / OT","batch","Batch-система","OT_PASSIVE","OT Passive","industrial"},
    {"OT","АСУТП / OT","recipe","Recipe Management","OT_PASSIVE","OT Passive","industrial"},
    {"OT","АСУТП / OT","process_data","Process Data Server","OT_PASSIVE","OT Passive","industrial"},
    {"OT","АСУТП / OT","industrial_database","Industrial Database","OT_PASSIVE","OT Passive","industrial"},
    {"OT","АСУТП / OT","industrial_gateway","Industrial Gateway","OT_PASSIVE","OT Passive","industrial"},
    {"OT","АСУТП / OT","protocol_gateway","Protocol Gateway","OT_PASSIVE","OT Passive","industrial"},
    {"OT","АСУТП / OT","industrial_remote_access","Industrial Remote Access","OT_PASSIVE","OT Passive","industrial"},
    {"OT_DEVICE","Промышленное оборудование","plc","PLC","DISCOVERY","Discovery","physical"},
    {"OT_DEVICE","Промышленное оборудование","rtu","RTU","DISCOVERY","Discovery","physical"},
    {"OT_DEVICE","Промышленное оборудование","industrial_controller","Industrial Controller","DISCOVERY","Discovery","physical"},
    {"OT_DEVICE","Промышленное оборудование","dcs_controller","DCS Controller","DISCOVERY","Discovery","physical"},
    {"OT_DEVICE","Промышленное оборудование","ied","IED","DISCOVERY","Discovery","physical"},
    {"OT_DEVICE","Промышленное оборудование","sensor_gateway","Sensor Gateway","DISCOVERY","Discovery","physical"},
    {"OT_DEVICE","Промышленное оборудование","iiot_gateway","IIoT Gateway","DISCOVERY","Discovery","physical"},
    {"OT_DEVICE","Промышленное оборудование","industrial_switch","Industrial Switch","DISCOVERY","Discovery","physical"},
    {"OT_DEVICE","Промышленное оборудование","industrial_firewall","Industrial Firewall","DISCOVERY","Discovery","physical"},
    {"OT_DEVICE","Промышленное оборудование","industrial_router","Industrial Router","DISCOVERY","Discovery","physical"},
    {"OT_DEVICE","Промышленное оборудование","industrial_wireless_gateway","Industrial Wireless Gateway","DISCOVERY","Discovery","physical"},
    {"OT_DEVICE","Промышленное оборудование","industrial_panel","Industrial Panel","DISCOVERY","Discovery","physical"},
    {"OT_DEVICE","Промышленное оборудование","industrial_terminal","Industrial Terminal","DISCOVERY","Discovery","physical"},
    {"OT_DEVICE","Промышленное оборудование","industrial_workstation","Industrial Workstation","OT_PASSIVE","OT Passive","physical"},
    {"IOT","IoT / Edge","iot","IoT Server","IT_STANDARD","IT Standard","iot"},
    {"IOT","IoT / Edge","iot_platform","IoT Platform","IT_STANDARD","IT Standard","application"},
    {"IOT","IoT / Edge","mqtt_broker","MQTT Broker","IT_STANDARD","IT Standard","application"},
    {"IOT","IoT / Edge","device_management","Device Management","IT_STANDARD","IT Standard","application"},
    {"IOT","IoT / Edge","edge","Edge Server","IT_STANDARD","IT Standard","iot"},
    {"IOT","IoT / Edge","edge_gateway","Edge Gateway","DISCOVERY","Discovery","physical"},
    {"IOT","IoT / Edge","telemetry","Telemetry Server","IT_STANDARD","IT Standard","application"},
    {"IOT","IoT / Edge","sensor_data","Sensor Data Server","IT_STANDARD","IT Standard","application"},
    {"IOT","IoT / Edge","ai_ml","AI / ML Server","IT_STANDARD","IT Standard","application"},
    {"IOT","IoT / Edge","gpu","GPU Server","IT_STANDARD","IT Standard","general"},
    {"IOT","IoT / Edge","scientific","Scientific Computing Server","IT_STANDARD","IT Standard","general"},
    {"IOT","IoT / Edge","custom","Custom Asset","DISCOVERY","Discovery","other"}
};
const AssetRow *findAsset(const QString& type)
{
    for(const AssetRow& a:kAssetRows)
        if(type==QLatin1String(a.type))return &a;
    return nullptr;
}
QStringList assetCategories()
{
    QStringList result;
    for(const AssetRow& a:kAssetRows)
    {
        const QString name=QString::fromUtf8(a.categoryName);
        if(!result.contains(name))result.append(name);
    }
    return result;
}
QString profileDescription(const QString& profile)
{
    if(profile=="IT_STANDARD")return "IT Standard: обычный мониторинг IT-сервера.";
    if(profile=="OT_PASSIVE")return "OT Passive: только пассивный мониторинг. Без управляющих команд, сканирования и изменений.";
    if(profile=="RESTRICTED")return "Restricted: ограниченный набор модулей и операций.";
    if(profile=="DISCOVERY")return "Discovery: обнаружение и инвентаризация. Полноценный Agent Core может не поддерживаться.";
    return {};
}
QColor statusColor(const QString& status)
{
    if(status=="online"||status=="active")return QColor("#2E9E5B");
    if(status=="pending")return QColor("#B97A00");
    if(status=="offline")return QColor("#D33F3F");
    return QColor("#77766E");
}
QString statusText(const QString& status)
{
    if(status=="online")return "Online"_s;
    if(status=="offline")return "Offline"_s;
    if(status=="active")return "Активен"_s;
    if(status=="inactive"||status=="disabled")return "Отключён"_s;
    if(status=="maintenance")return "Обслуживание"_s;
    if(status=="pending")return "Ожидает агента"_s;
    return status;
}
QIcon colorIcon(const QColor& color)
{
    QPixmap pixmap(48,48);
    pixmap.setDevicePixelRatio(4); // sharp on scaled screens
    pixmap.fill(Qt::transparent);
    QPainter painter(&pixmap);
    painter.setRenderHint(QPainter::Antialiasing);
    painter.setPen(Qt::NoPen);
    painter.setBrush(color);
    painter.drawRoundedRect(QRectF(1,1,10,10),3,3);
    return QIcon(pixmap);
}
QTreeWidgetItem *makeItem(QTreeWidget *tree,QTreeWidgetItem *parent,Kind kind,const QString& type,const QString& name,const QString& details,const QString& status,const QString& publicId)
{
    static const QIcon icons[]={colorIcon(QColor("#3D6FB0")),colorIcon(QColor("#7A62C9")),colorIcon(QColor("#C98A2B")),colorIcon(QColor("#D66C35"))};
    const QString state=status.trimmed().toLower();
    auto *item=parent?new QTreeWidgetItem(parent):new QTreeWidgetItem(tree);
    item->setText(0,name);
    item->setText(1,type);
    item->setText(2,details);
    item->setText(3,statusText(state));
    item->setIcon(0,icons[static_cast<int>(kind)]);
    item->setData(0,InfrastructureManager::PublicIdRole,publicId);
    item->setData(0,InfrastructureManager::KindRole,static_cast<int>(kind));
    item->setData(0,InfrastructureManager::StatusRole,state);
    item->setForeground(1,QBrush(QColor("#77766E")));
    item->setForeground(2,QBrush(QColor("#77766E")));
    item->setForeground(3,QBrush(statusColor(state)));
    QFont font=item->font(0);
    font.setBold(kind!=Kind::Server);
    item->setFont(0,font);
    return item;
}
using Filter=std::function<bool(const QJsonObject&)>;
bool pick(QWidget *parent,const QString& title,const QString& label,const QJsonArray& items,const Filter& filter,const QString& emptyMessage,QString& text,int& id)
{
    QStringList choices;
    for(const QJsonValue& v:items)
    {
        const QJsonObject o=v.toObject();
        if(!filter||filter(o))choices<<choiceText(o);
    }
    if(choices.isEmpty())
    {
        QMessageBox::information(parent,title,emptyMessage);
        return false;
    }
    QDialog d(parent);
    Ui::PickDialog ui;
    ui.setupUi(&d);
    d.setWindowTitle(title);
    ui.promptLabel->setText(label);
    ui.choiceBox->addItems(choices);
    if(d.exec()!=QDialog::Accepted)return false;
    text=ui.choiceBox->currentText();
    id=choiceId(text);
    return true;
}
}
InfrastructureManager::InfrastructureManager(MainWindow *window)
    : QObject(window),m_window(window),m_nam(new QNetworkAccessManager(this))
{
}
void InfrastructureManager::apiRequest(const QString& method,const QString& path,const ApiCallback& callback,const QJsonObject& payload)
{
    ApiResult failure;
    if(!m_window||m_window->apiBaseUrl.isEmpty()||m_window->token.isEmpty())
    {
        failure.error="Central API session is unavailable.";
        callback(failure);
        return;
    }
    QNetworkRequest request{QUrl(m_window->apiBaseUrl+path)};
    request.setRawHeader("Authorization",QByteArray("Bearer ")+m_window->token.toUtf8());
    request.setRawHeader("Accept","application/json");
    request.setTransferTimeout(15000);
    QNetworkReply *reply=nullptr;
    if(method=="GET")reply=m_nam->get(request);
    else if(method=="DELETE")reply=m_nam->deleteResource(request);
    else if(method=="POST"||method=="PUT")
    {
        request.setHeader(QNetworkRequest::ContentTypeHeader,"application/json"_s);
        const QByteArray body=QJsonDocument(payload).toJson(QJsonDocument::Compact);
        reply=method=="PUT"?m_nam->put(request,body):m_nam->post(request,body);
    }
    else
    {
        failure.error="Unsupported HTTP method.";
        callback(failure);
        return;
    }
    const QString expected=normalizeFp(m_window->trustedCertificateFingerprint);
    connect(reply,&QNetworkReply::sslErrors,this,[reply,expected](const QList<QSslError>&)
            {
                if(!expected.isEmpty()&&certFp(reply->sslConfiguration().peerCertificate())==expected)reply->ignoreSslErrors();
                else reply->abort();
            });
    connect(reply,&QNetworkReply::finished,this,[reply,callback,expected]()
            {
                ApiResult result;
                result.statusCode=reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
                const QByteArray data=reply->readAll();
                const bool netOk=reply->error()==QNetworkReply::NoError;
                const QString netError=reply->errorString();
                const bool certOk=!expected.isEmpty()&&certFp(reply->sslConfiguration().peerCertificate())==expected;
                reply->deleteLater();
                result.object=QJsonDocument::fromJson(data).object();
                const bool httpOk=result.statusCode>=200&&result.statusCode<300;
                const bool success=result.object.value("success"_s).toBool(false);
                const bool emptyOk=httpOk&&data.trimmed().isEmpty();
                const QString message=result.object.value("message"_s).toString();
                result.ok=certOk&&netOk&&httpOk&&(success||emptyOk);
                if(!certOk)result.error="Central API certificate verification failed.";
                else if(!result.ok&&!message.isEmpty())result.error=message;
                else if(!netOk)result.error=netError;
                else if(!httpOk)result.error="HTTP %1"_s.arg(result.statusCode);
                else if(!result.ok)result.error="API operation failed.";
                callback(result);
            });
}
void InfrastructureManager::loadCatalog(const std::function<void(const QJsonObject&)>& callback)
{
    apiRequest("GET"_s,"/api/v1/infrastructure/catalog"_s,[this,callback](const ApiResult& r)
               {
                   if(!r.ok)
                   {
                       showApiError(m_window,"Infrastructure"_s,r);
                       return;
                   }
                   callback(r.object);
               });
}
void InfrastructureManager::postRequest(const QString& path,const QJsonObject& payload,const QString& operationName)
{
    apiRequest("POST"_s,path,[this,operationName](const ApiResult& r)
               {
                   if(!r.ok)
                   {
                       showApiError(m_window,operationName,r);
                       return;
                   }
                   QString details=r.object.value("message"_s).toString(operationName+" completed successfully.");
                   const QString token=r.object.value("agent"_s).toObject().value("enrollment_token"_s).toString();
                   if(!token.isEmpty())
                   {
                       details+="\n\nEnrollment token (copy once):\n"+token;
                       QApplication::clipboard()->setText(token);
                   }
                   refreshInfrastructureView();
                   QMessageBox::information(m_window,operationName,details);
               },payload);
}
void InfrastructureManager::refreshInfrastructureView()
{
    if(!m_window||!m_window->infrastructureTree||m_window->token.isEmpty()||m_window->apiBaseUrl.isEmpty())return;
    loadCatalog([this](const QJsonObject& catalog)
                {
                    if(!m_window||!m_window->infrastructureTree)return;
                    QTreeWidget *tree=m_window->infrastructureTree;
                    const int generation=++m_generation;
                    const QList<QTreeWidgetItem*> before=tree->selectedItems();
                    const QString selectedId=before.isEmpty()?QString():before.first()->data(0,PublicIdRole).toString();
                    tree->clear();
                    QHash<int,QTreeWidgetItem*> none;
                    QHash<int,QTreeWidgetItem*> centers;
                    QHash<int,QTreeWidgetItem*> networks;
                    QHash<int,QTreeWidgetItem*> groups;
                    auto addLevel=[&](const char *arrayKey,const char *parentKey,const QHash<int,QTreeWidgetItem*>& parents,QHash<int,QTreeWidgetItem*>& out,Kind kind,const QString& type,const char *detailsKey,bool hasStatus)
                    {
                        for(const QJsonValue& v:catalog[QString::fromLatin1(arrayKey)].toArray())
                        {
                            const QJsonObject o=v.toObject();
                            QTreeWidgetItem *parent=nullptr;
                            if(parentKey)
                            {
                                parent=parents.value(o[QString::fromLatin1(parentKey)].toInt());
                                if(!parent)continue;
                            }
                            const int id=o["id"_s].toInt();
                            const bool local=!parentKey&&isLocalCenter(o);
                            auto *item=makeItem(tree,parent,kind,local?"Локальная сеть"_s:type,o["name"_s].toString(),o[QString::fromLatin1(detailsKey)].toString(),hasStatus?o["status"_s].toString("active"_s):QString(),publicIdOf(o));
                            out.insert(id,item);
                        }
                    };
                    addLevel("data_centers",nullptr,none,centers,Kind::DataCenter,"Дата-центр"_s,"location",true);
                    addLevel("networks","data_center_id",centers,networks,Kind::Network,"Сеть"_s,"network_scope",true);
                    addLevel("server_groups","network_zone_id",networks,groups,Kind::Group,"Группа"_s,"code",false);
                    apiRequest("GET"_s,"/api/v1/infrastructure/servers"_s,[this,groups,generation,selectedId](const ApiResult& r)
                               {
                                   if(!m_window||!m_window->infrastructureTree||generation!=m_generation)return;
                                   QTreeWidget *tree=m_window->infrastructureTree;
                                   if(!r.ok)
                                   {
                                       showApiError(m_window,"Servers"_s,r);
                                       tree->expandAll();
                                       if(onTreeLoaded)onTreeLoaded();
                                       return;
                                   }
                                   for(const QJsonValue& v:r.object["servers"_s].toArray())
                                   {
                                       const QJsonObject o=v.toObject();
                                       QTreeWidgetItem *parent=groups.value(o["server_group_id"_s].toInt());
                                       if(!parent)continue;
                                       const QString hostname=o["hostname"_s].toString();
                                       const QString managementIp=o["management_ip"_s].toString();
                                       const QString publicIp=o["public_ip"_s].toString();
                                       QStringList address{hostname,managementIp.isEmpty()?publicIp:managementIp};
                                       address.removeAll(QString());
                                       address.removeDuplicates();
                                       auto *item=makeItem(tree,parent,Kind::Server,"Сервер"_s,o["name"_s].toString(),address.join(" · "_s),o["status"_s].toString("pending"_s),publicIdOf(o));
                                       item->setData(0,HostnameRole,hostname);
                                       item->setData(0,ManagementIpRole,managementIp);
                                       item->setData(0,UserNameRole,o["management_username"_s].toString());
                                       item->setData(0,PortRole,o["management_port"_s].toInt(22));
                                       item->setData(0,PublicIpRole,publicIp);
                                   }
                                   tree->expandAll();
                                   for(QTreeWidgetItemIterator it(tree);*it&&!selectedId.isEmpty();++it)
                                       if((*it)->data(0,PublicIdRole).toString()==selectedId)tree->setCurrentItem(*it);
                                   if(onTreeLoaded)onTreeLoaded();
                               });
                });
}
bool InfrastructureManager::handleEventFilter(QObject *watched,QEvent *event)
{
    if(!m_window||!m_window->infrastructureTree)return false;
    QTreeWidget *tree=m_window->infrastructureTree;
    if(watched!=tree->viewport()||event->type()!=QEvent::ContextMenu)return false;
    auto *ctx=static_cast<QContextMenuEvent*>(event);
    QTreeWidgetItem *item=tree->itemAt(ctx->pos());
    if(!item)return true;
    const QString id=item->data(0,PublicIdRole).toString();
    const QString name=item->text(0);
    if(id.isEmpty())return true;
    const Kind kind=static_cast<Kind>(item->data(0,KindRole).toInt());
    QMenu menu(m_window);
    QAction *del=menu.addAction("Удалить "+ruName(kind));
    connect(del,&QAction::triggered,this,[this,kind,id,name](){deleteDirect(kind,id,name,true);});
    if(kind==Kind::Server)
    {
        menu.addSeparator();
        QAction *open=menu.addAction("Открыть"_s);
        connect(open,&QAction::triggered,this,[this,item](){m_window->openServerItem(item);});
    }
    menu.exec(ctx->globalPos());
    return true;
}
void InfrastructureManager::deleteDirect(Kind kind,const QString& id,const QString& name,bool confirm)
{
    if(id.isEmpty()||!m_window)return;
    if(confirm&&QMessageBox::question(m_window,"Удаление"_s,"Удалить %1 \"%2\"?\nЭто действие необратимо."_s.arg(ruName(kind),name),QMessageBox::Yes|QMessageBox::No)!=QMessageBox::Yes)return;
    apiRequest("DELETE"_s,QString::fromLatin1(kindInfo(kind).deletePath).arg(id),[this](const ApiResult& r)
               {
                   if(!r.ok)showApiError(m_window,"Удаление"_s,r);
                   refreshInfrastructureView();
               });
}
void InfrastructureManager::deleteRecursive(Kind kind,const QString& id,const DoneCallback& done)
{
    const KindInfo& ki=kindInfo(kind);
    auto removeSelf=[this,kind,id,done]()
    {
        apiRequest("DELETE"_s,QString::fromLatin1(kindInfo(kind).deletePath).arg(id),[id,done](const ApiResult& r)
                   {
                       done(r.ok,r.ok?QString():"%1 could not be deleted: %2"_s.arg(id,r.error));
                   });
    };
    if(!ki.childrenPath)
    {
        removeSelf();
        return;
    }
    apiRequest("GET"_s,QString::fromLatin1(ki.childrenPath).arg(id),[this,kind,id,done,removeSelf](const ApiResult& r)
               {
                   if(!r.ok)
                   {
                       done(false,"Could not list contents of %1: %2"_s.arg(id,r.error));
                       return;
                   }
                   const KindInfo& info=kindInfo(kind);
                   const QJsonArray items=r.object[QString::fromLatin1(info.childrenKey)].toArray();
                   deleteEach(info.childKind,items,0,[done,removeSelf](bool ok,const QString& error)
                              {
                                  if(!ok)
                                  {
                                      done(false,error);
                                      return;
                                  }
                                  removeSelf();
                              });
               });
}
void InfrastructureManager::deleteEach(Kind childKind,const QJsonArray& items,int index,const DoneCallback& done)
{
    if(index>=items.size())
    {
        done(true,QString());
        return;
    }
    const QString id=publicIdOf(items.at(index).toObject());
    if(id.isEmpty())
    {
        done(false,"An item in the list has no public_id.");
        return;
    }
    deleteRecursive(childKind,id,[this,childKind,items,index,done](bool ok,const QString& error)
                    {
                        if(!ok)
                        {
                            done(false,error);
                            return;
                        }
                        deleteEach(childKind,items,index+1,done);
                    });
}
void InfrastructureManager::deleteSelected()
{
    if(!m_window||!m_window->infrastructureTree)return;
    const QList<QTreeWidgetItem*> selected=m_window->infrastructureTree->selectedItems();
    if(selected.isEmpty())return;
    const QTreeWidgetItem *item=selected.first();
    const Kind kind=static_cast<Kind>(item->data(0,KindRole).toInt());
    const QString id=item->data(0,PublicIdRole).toString();
    const QString name=item->text(0);
    if(id.isEmpty())return;
    if(QMessageBox::question(m_window,"Каскадное удаление"_s,cascadeQuestion(kind,name),QMessageBox::Yes|QMessageBox::No)!=QMessageBox::Yes)return;
    deleteRecursive(kind,id,[this,name](bool ok,const QString& error)
                    {
                        if(ok)QMessageBox::information(m_window,"Каскадное удаление"_s,"\"%1\" и всё внутри успешно удалено."_s.arg(name));
                        else QMessageBox::critical(m_window,"Каскадное удаление"_s,error);
                        refreshInfrastructureView();
                    });
}
void InfrastructureManager::createDataCenter()
{
    if(!m_window)return;
    QDialog d(m_window);
    Ui::DataCenterDialog ui;
    ui.setupUi(&d);
    if(d.exec()!=QDialog::Accepted||txt(ui.nameEdit).isEmpty())return;
    postRequest("/api/v1/infrastructure/data-centers"_s,{
                                                             {"name"_s,txt(ui.nameEdit)},
                                                             {"code"_s,txt(ui.codeEdit)},
                                                             {"location"_s,txt(ui.locationEdit)},
                                                             {"timezone"_s,txt(ui.timezoneEdit)}
                                                         },"Create data center"_s);
}
void InfrastructureManager::createNetwork()
{
    if(!m_window)return;
    loadCatalog([this](const QJsonObject& c)
                {
                    QString center;
                    int centerId=0;
                    if(!pick(m_window,"Create network"_s,"Network will belong to:"_s,c["data_centers"_s].toArray(),isRemoteCenter,"Create a data center first."_s,center,centerId))return;
                    QDialog d(m_window);
                    Ui::NetworkDialog ui;
                    ui.setupUi(&d);
                    ui.centerLabel->setText(center);
                    if(d.exec()!=QDialog::Accepted||txt(ui.nameEdit).isEmpty())return;
                    postRequest("/api/v1/infrastructure/networks"_s,{
                                                                         {"name"_s,txt(ui.nameEdit)},
                                                                         {"code"_s,txt(ui.codeEdit)},
                                                                         {"zone_type"_s,"IT"_s},
                                                                         {"network_scope"_s,"LOCAL"_s},
                                                                         {"data_center_id"_s,centerId},
                                                                         {"description"_s,txt(ui.descriptionEdit)}
                                                                     },"Create network"_s);
                });
}
void InfrastructureManager::createServerGroup()
{
    if(!m_window)return;
    loadCatalog([this](const QJsonObject& c)
                {
                    const QString title="Create server group"_s;
                    QString center;
                    QString network;
                    int centerId=0;
                    int networkId=0;
                    if(!pick(m_window,title,"Group will belong to:"_s,c["data_centers"_s].toArray(),isRemoteCenter,"Create a data center first."_s,center,centerId))return;
                    if(!pick(m_window,title,"Group will belong to:"_s,c["networks"_s].toArray(),[centerId](const QJsonObject& o){return o["data_center_id"_s].toInt()==centerId;},"Create a network in this data center first."_s,network,networkId))return;
                    QDialog d(m_window);
                    Ui::ServerGroupDialog ui;
                    ui.setupUi(&d);
                    ui.centerLabel->setText(center);
                    ui.networkLabel->setText(network);
                    if(d.exec()!=QDialog::Accepted||txt(ui.nameEdit).isEmpty())return;
                    postRequest("/api/v1/infrastructure/server-groups"_s,{
                                                                              {"name"_s,txt(ui.nameEdit)},
                                                                              {"code"_s,txt(ui.codeEdit)},
                                                                              {"data_center_id"_s,centerId},
                                                                              {"network_zone_id"_s,networkId},
                                                                              {"description"_s,txt(ui.descriptionEdit)}
                                                                          },title);
                });
}
QJsonObject InfrastructureManager::askServer(const QString& title,const std::function<void(Ui::ManagedServerDialog&)>& prepare,bool local)
{
    QDialog d(m_window);
    Ui::ManagedServerDialog ui;
    ui.setupUi(&d);
    d.setWindowTitle(title);
    prepare(ui);
    ui.categoryBox->addItems(assetCategories());
    for(const ProfileRow& p:kProfiles)ui.profileBox->addItem(QString::fromLatin1(p.name),QString::fromLatin1(p.id));
    auto populateTypes=[&ui]()
    {
        ui.typeBox->clear();
        const QString categoryName=ui.categoryBox->currentText();
        for(const AssetRow& a:kAssetRows)
            if(QString::fromUtf8(a.categoryName)==categoryName)ui.typeBox->addItem(QString::fromUtf8(a.typeName),QString::fromLatin1(a.type));
    };
    auto updateProfile=[&ui]()
    {
        if(const AssetRow *a=findAsset(ui.typeBox->currentData().toString()))
        {
            const int idx=ui.profileBox->findData(QString::fromLatin1(a->agentProfile));
            if(idx>=0)ui.profileBox->setCurrentIndex(idx);
        }
        ui.profileInfo->setText(profileDescription(ui.profileBox->currentData().toString()));
    };
    connect(ui.categoryBox,&QComboBox::currentTextChanged,&d,[populateTypes](){populateTypes();});
    connect(ui.typeBox,QOverload<int>::of(&QComboBox::currentIndexChanged),&d,[updateProfile](int){updateProfile();});
    connect(ui.profileBox,QOverload<int>::of(&QComboBox::currentIndexChanged),&d,[&ui](int){ui.profileInfo->setText(profileDescription(ui.profileBox->currentData().toString()));});
    populateTypes();
    updateProfile();
    if(d.exec()!=QDialog::Accepted||ui.typeBox->currentIndex()<0||ui.profileBox->currentIndex()<0)return {};
    if(txt(ui.nameEdit).isEmpty()||txt(ui.sshUserEdit).isEmpty()||txt(ui.publicIpEdit).isEmpty()||(!local&&txt(ui.apiUrlEdit).isEmpty()))
    {
        QMessageBox::warning(m_window,title,"Заполните имя сервера, пользователя SSH и IP%1."_s.arg(local?QString():", а также API URL"_s));
        return {};
    }
    if(local&&!isLocalAddress(txt(ui.publicIpEdit)))
    {
        QMessageBox::warning(m_window,title,"\"%1\" — не адрес локальной сети.\n\nНужен адрес вида 192.168.x.x, 10.x.x.x или 172.16–31.x.x. Сервер из интернета добавляйте через \"Добавить\" → \"Сервер\"."_s.arg(txt(ui.publicIpEdit)));
        return {};
    }
    const QString selectedType=ui.typeBox->currentData().toString();
    const QString selectedProfile=ui.profileBox->currentData().toString();
    const QString selectedCategory=ui.categoryBox->currentText();
    const AssetRow *asset=findAsset(selectedType);
    if(!asset)
    {
        QMessageBox::critical(m_window,"Asset classification","Selected asset type could not be resolved.");
        return {};
    }
    const QString host=txt(ui.publicIpEdit);
    const QString user=txt(ui.sshUserEdit);
    const unsigned int sshPort=static_cast<unsigned int>(ui.portSpin->value());
    QDialog pd(m_window);
    Ui::SshPasswordDialog pui;
    pui.setupUi(&pd);
    pui.promptLabel->setText("Enter SSH password for %1@%2:%3 to verify connectivity:"_s.arg(user,host).arg(sshPort));
    if(pd.exec()!=QDialog::Accepted)return {};
    QString password=pui.passwordEdit->text();
    pui.passwordEdit->clear();
    if(password.isEmpty())return {};
    QString sshError;
    bool sshOk=false;
    {
        QDialog busy(m_window);
        Ui::SshBusyDialog bui;
        bui.setupUi(&busy);
        bui.statusLabel->setText("Connecting to %1@%2:%3..."_s.arg(user,host).arg(sshPort));
        busy.show();
        QCoreApplication::processEvents();
        sshOk=m_window->testSshConnection(host,sshPort,user,password,sshError);
        busy.close();
    }
    password.fill(QChar());
    if(!sshOk)
    {
        QMessageBox::critical(m_window,"SSH test failed"_s,"Could not connect to %1@%2:%3.\n\n%4"_s.arg(user,host).arg(sshPort).arg(sshError));
        return {};
    }
    const QString assetCategory=QString::fromLatin1(asset->category);
    const QString assetTypeName=QString::fromUtf8(asset->typeName);
    const QString legacyServerType=QString::fromLatin1(asset->legacyServerType);
    QJsonObject metadata;
    metadata.insert("asset_category",assetCategory);
    metadata.insert("asset_category_name",selectedCategory);
    metadata.insert("asset_type",selectedType);
    metadata.insert("asset_type_name",assetTypeName);
    metadata.insert("agent_profile",selectedProfile);
    metadata.insert("classification_version",1);
    QJsonObject payload;
    payload.insert("name",txt(ui.nameEdit));
    payload.insert("hostname",txt(ui.hostnameEdit));
    payload.insert("management_url",local?"ssh://%1:%2"_s.arg(host).arg(sshPort):txt(ui.apiUrlEdit));
    payload.insert("management_username",user);
    payload.insert("management_ip",QString());
    payload.insert("public_ip",host);
    payload.insert("management_port",ui.portSpin->value());
    payload.insert("description",txt(ui.descriptionEdit));
    payload.insert("server_type",legacyServerType);
    payload.insert("metadata",metadata);
    payload.insert("asset_category",assetCategory);
    payload.insert("asset_type",selectedType);
    payload.insert("agent_profile",selectedProfile);
    return payload;
}
void InfrastructureManager::createManagedServer()
{
    if(!m_window)return;
    loadCatalog([this](const QJsonObject& c)
                {
                    const QString title="Add managed server"_s;
                    QString center;
                    QString network;
                    QString group;
                    int centerId=0;
                    int networkId=0;
                    int groupId=0;
                    if(!pick(m_window,title,"Server will belong to:"_s,c["data_centers"_s].toArray(),isRemoteCenter,"Create a data center first."_s,center,centerId))return;
                    if(!pick(m_window,title,"Server network:"_s,c["networks"_s].toArray(),[centerId](const QJsonObject& o){return o["data_center_id"_s].toInt()==centerId;},"Create a network in this data center first."_s,network,networkId))return;
                    if(!pick(m_window,title,"Server group:"_s,c["server_groups"_s].toArray(),[centerId,networkId](const QJsonObject& o){return o["data_center_id"_s].toInt()==centerId&&o["network_zone_id"_s].toInt()==networkId;},"Create a server group in this network first."_s,group,groupId))return;
                    QJsonObject payload=askServer(title,[&](Ui::ManagedServerDialog& ui)
                                                  {
                                                      ui.centerLabel->setText(center);
                                                      ui.networkLabel->setText(network);
                                                      ui.groupLabel->setText(group);
                                                  },false);
                    if(payload.isEmpty())return;
                    payload.insert("data_center_id",centerId);
                    payload.insert("network_zone_id",networkId);
                    payload.insert("server_group_id",groupId);
                    postRequest("/api/v1/infrastructure/servers"_s,payload,title);
                });
}
void InfrastructureManager::ensureNode(int id,const QString& path,const QJsonObject& payload,const std::function<void(int)>& next)
{
    if(id>0)
    {
        next(id);
        return;
    }
    apiRequest("POST"_s,path,[this,next](const ApiResult& r)
               {
                   const int created=r.object["id"_s].toInt();
                   if(!r.ok||created<=0)
                   {
                       showApiError(m_window,"Локальная сеть"_s,r);
                       return;
                   }
                   next(created);
               },payload);
}
void InfrastructureManager::createLocalServer()
{
    if(!m_window)return;
    loadCatalog([this](const QJsonObject& c)
                {
                    const QString title="Сервер из локальной сети"_s;
                    int centerId=0;
                    for(const QJsonValue& v:c["data_centers"_s].toArray())
                        if(isLocalCenter(v.toObject()))centerId=v["id"_s].toInt();
                    QHash<QString,int> networks;
                    QString networkName;
                    const QJsonObject payload=askServer(title,[&](Ui::ManagedServerDialog& ui)
                                                        {
                                                            auto *form=ui.formLayout;
                                                            for(QWidget *w:{ui.apiUrlLabel,ui.centerTitleLabel,ui.networkTitleLabel,ui.groupTitleLabel})form->setRowVisible(w,false);
                                                            auto *box=new QComboBox(ui.nameEdit->parentWidget());
                                                            box->setEditable(true);
                                                            for(const QJsonValue& v:c["networks"_s].toArray())
                                                            {
                                                                if(centerId==0||v["data_center_id"_s].toInt()!=centerId)continue;
                                                                const QString name=v["name"_s].toString();
                                                                networks.insert(name.trimmed().toLower(),v["id"_s].toInt());
                                                                box->addItem(name);
                                                            }
                                                            if(box->count()==0)box->addItem("Виртуальные машины"_s);
                                                            networkName=box->currentText();
                                                            connect(box,&QComboBox::currentTextChanged,box,[&networkName](const QString& text){networkName=text;});
                                                            auto *label=new QLabel("Локальная сеть:"_s,box->parentWidget());
                                                            label->setStyleSheet("font-weight: 600;"_s);
                                                            box->setToolTip("Выберите сеть или впишите новое название"_s);
                                                            form->insertRow(0,label,box);
                                                            ui.publicIpLabel->setText("IP в локальной сети:"_s);
                                                            ui.publicIpEdit->setPlaceholderText("192.168.1.50"_s);
                                                            ui.noteLabel->setText("Название сети можно выбрать или вписать своё. Этот компьютер должен видеть сервер по SSH, а сам сервер — иметь доступ к Central. Пароль SSH нужен только для проверки и в Central не сохраняется."_s);
                                                        },true);
                    if(payload.isEmpty())return;
                    networkName=networkName.trimmed();
                    if(networkName.isEmpty())networkName="Виртуальные машины"_s;
                    const int networkId=networks.value(networkName.toLower());
                    int groupId=0;
                    for(const QJsonValue& v:c["server_groups"_s].toArray())
                        if(networkId>0&&groupId==0&&v["network_zone_id"_s].toInt()==networkId)groupId=v["id"_s].toInt();
                    ensureNode(centerId,"/api/v1/infrastructure/data-centers"_s,{
                                                                                      {"name"_s,"Локальная сеть"_s},
                                                                                      {"code"_s,QString::fromLatin1(kLocalCenterCode)},
                                                                                      {"location"_s,"Мои серверы и виртуальные машины"_s}
                                                                                  },[=,this](int center)
                               {
                                   ensureNode(networkId,"/api/v1/infrastructure/networks"_s,{
                                                                                                  {"name"_s,networkName},
                                                                                                  {"zone_type"_s,"OTHER"_s},
                                                                                                  {"network_scope"_s,"LOCAL"_s},
                                                                                                  {"data_center_id"_s,center}
                                                                                              },[=,this](int network)
                                              {
                                                  ensureNode(groupId,"/api/v1/infrastructure/server-groups"_s,{
                                                                                                                    {"name"_s,"Серверы"_s},
                                                                                                                    {"data_center_id"_s,center},
                                                                                                                    {"network_zone_id"_s,network}
                                                                                                                },[=,this](int group)
                                                             {
                                                                 QJsonObject server=payload;
                                                                 server.insert("data_center_id",center);
                                                                 server.insert("network_zone_id",network);
                                                                 server.insert("server_group_id",group);
                                                                 postRequest("/api/v1/infrastructure/servers"_s,server,title);
                                                             });
                                              });
                               });
                });
}
