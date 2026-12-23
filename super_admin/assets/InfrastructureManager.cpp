#include "InfrastructureManager.h"
#include "common/apiclient.h"
#include "common/authsession.h"
#include "common/sshclient.h"
#include "super_admin/operations/protectedoperationdialog.h"
#include "super_admin/window/mainwindow.h"
#include "ui_DataCenterDialog.h"
#include "ui_NetworkDialog.h"
#include "ui_ServerGroupDialog.h"
#include "ui_ManagedServerDialog.h"
#include "ui_PickDialog.h"
#include "ui_SshBusyDialog.h"
#include <QAction>
#include <QApplication>
#include <QBrush>
#include <QClipboard>
#include <QColor>
#include <QContextMenuEvent>
#include <QCoreApplication>
#include <QDialog>
#include <QDir>
#include <QEvent>
#include <QHash>
#include <QHostAddress>
#include <QIcon>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLayout>
#include <QMenu>
#include <QMessageBox>
#include <QObject>
#include <QPainter>
#include <QPixmap>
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
    QMessageBox::warning(parent,title,r.error.isEmpty()?QObject::tr("Unknown API error."):r.error);
}
// The name Central uses for this kind in protected operations.
QString objectType(Kind kind)
{
    switch(kind)
    {
    case Kind::DataCenter: return "data_center"_s;
    case Kind::Network: return "network_zone"_s;
    case Kind::Group: return "server_group"_s;
    case Kind::Server: return "server"_s;
    }
    return {};
}
QString ruName(Kind kind)
{
    switch(kind)
    {
    case Kind::DataCenter: return QObject::tr("data center", "delete");
    case Kind::Network: return QObject::tr("zone", "delete");
    case Kind::Group: return QObject::tr("server group", "delete");
    case Kind::Server: return QObject::tr("server", "delete");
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
constexpr ProfileRow kProfiles[]={{"IT_STANDARD",QT_TRANSLATE_NOOP("QObject", "IT Standard")},{"OT_PASSIVE",QT_TRANSLATE_NOOP("QObject", "OT Passive")},
                                  {"RESTRICTED",QT_TRANSLATE_NOOP("QObject", "Restricted")},{"DISCOVERY",QT_TRANSLATE_NOOP("QObject", "Discovery")}};
constexpr AssetRow kAssetRows[]={
    {"IT",QT_TRANSLATE_NOOP("QObject", "IT / Business systems"),"general",QT_TRANSLATE_NOOP("QObject", "General-purpose server"),"IT_STANDARD","IT Standard","general"},
    {"IT",QT_TRANSLATE_NOOP("QObject", "IT / Business systems"),"web",QT_TRANSLATE_NOOP("QObject", "Web server"),"IT_STANDARD","IT Standard","web"},
    {"IT",QT_TRANSLATE_NOOP("QObject", "IT / Business systems"),"application",QT_TRANSLATE_NOOP("QObject", "Application server"),"IT_STANDARD","IT Standard","application"},
    {"IT",QT_TRANSLATE_NOOP("QObject", "IT / Business systems"),"api",QT_TRANSLATE_NOOP("QObject", "API server"),"IT_STANDARD","IT Standard","application"},
    {"IT",QT_TRANSLATE_NOOP("QObject", "IT / Business systems"),"file",QT_TRANSLATE_NOOP("QObject", "File server"),"IT_STANDARD","IT Standard","general"},
    {"IT",QT_TRANSLATE_NOOP("QObject", "IT / Business systems"),"print",QT_TRANSLATE_NOOP("QObject", "Print server"),"IT_STANDARD","IT Standard","general"},
    {"IT",QT_TRANSLATE_NOOP("QObject", "IT / Business systems"),"proxy",QT_TRANSLATE_NOOP("QObject", "Proxy server"),"IT_STANDARD","IT Standard","general"},
    {"IT",QT_TRANSLATE_NOOP("QObject", "IT / Business systems"),"reverse_proxy",QT_TRANSLATE_NOOP("QObject", "Reverse Proxy"),"IT_STANDARD","IT Standard","web"},
    {"IT",QT_TRANSLATE_NOOP("QObject", "IT / Business systems"),"load_balancer",QT_TRANSLATE_NOOP("QObject", "Load Balancer"),"IT_STANDARD","IT Standard","general"},
    {"IT",QT_TRANSLATE_NOOP("QObject", "IT / Business systems"),"cache",QT_TRANSLATE_NOOP("QObject", "Cache server"),"IT_STANDARD","IT Standard","general"},
    {"IT",QT_TRANSLATE_NOOP("QObject", "IT / Business systems"),"message_broker",QT_TRANSLATE_NOOP("QObject", "Message Broker"),"IT_STANDARD","IT Standard","application"},
    {"IT",QT_TRANSLATE_NOOP("QObject", "IT / Business systems"),"integration",QT_TRANSLATE_NOOP("QObject", "Integration server"),"IT_STANDARD","IT Standard","application"},
    {"IT",QT_TRANSLATE_NOOP("QObject", "IT / Business systems"),"license",QT_TRANSLATE_NOOP("QObject", "License server"),"IT_STANDARD","IT Standard","general"},
    {"IT",QT_TRANSLATE_NOOP("QObject", "IT / Business systems"),"remote_access",QT_TRANSLATE_NOOP("QObject", "Remote access server"),"IT_STANDARD","IT Standard","general"},
    {"IT",QT_TRANSLATE_NOOP("QObject", "IT / Business systems"),"terminal",QT_TRANSLATE_NOOP("QObject", "Terminal server"),"IT_STANDARD","IT Standard","general"},
    {"IT",QT_TRANSLATE_NOOP("QObject", "IT / Business systems"),"bastion",QT_TRANSLATE_NOOP("QObject", "Bastion Host"),"RESTRICTED","Restricted","general"},
    {"DATABASE",QT_TRANSLATE_NOOP("QObject", "Databases"),"database",QT_TRANSLATE_NOOP("QObject", "Database server"),"IT_STANDARD","IT Standard","database"},
    {"DATABASE",QT_TRANSLATE_NOOP("QObject", "Databases"),"sql_database",QT_TRANSLATE_NOOP("QObject", "SQL Database"),"IT_STANDARD","IT Standard","database"},
    {"DATABASE",QT_TRANSLATE_NOOP("QObject", "Databases"),"nosql_database",QT_TRANSLATE_NOOP("QObject", "NoSQL Database"),"IT_STANDARD","IT Standard","database"},
    {"DATABASE",QT_TRANSLATE_NOOP("QObject", "Databases"),"database_replica",QT_TRANSLATE_NOOP("QObject", "Database Replica"),"IT_STANDARD","IT Standard","database"},
    {"DATABASE",QT_TRANSLATE_NOOP("QObject", "Databases"),"database_cluster",QT_TRANSLATE_NOOP("QObject", "Database Cluster"),"IT_STANDARD","IT Standard","database"},
    {"DATABASE",QT_TRANSLATE_NOOP("QObject", "Databases"),"database_proxy",QT_TRANSLATE_NOOP("QObject", "Database Proxy"),"IT_STANDARD","IT Standard","database"},
    {"DATABASE",QT_TRANSLATE_NOOP("QObject", "Databases"),"data_warehouse",QT_TRANSLATE_NOOP("QObject", "Data Warehouse"),"IT_STANDARD","IT Standard","database"},
    {"DATABASE",QT_TRANSLATE_NOOP("QObject", "Databases"),"timeseries_database",QT_TRANSLATE_NOOP("QObject", "Time-series Database"),"IT_STANDARD","IT Standard","database"},
    {"DATABASE",QT_TRANSLATE_NOOP("QObject", "Databases"),"inmemory_database",QT_TRANSLATE_NOOP("QObject", "In-memory Database"),"IT_STANDARD","IT Standard","database"},
    {"ENTERPRISE",QT_TRANSLATE_NOOP("QObject", "Enterprise systems"),"erp","ERP","IT_STANDARD","IT Standard","application"},
    {"ENTERPRISE",QT_TRANSLATE_NOOP("QObject", "Enterprise systems"),"crm","CRM","IT_STANDARD","IT Standard","application"},
    {"ENTERPRISE",QT_TRANSLATE_NOOP("QObject", "Enterprise systems"),"mes","MES","IT_STANDARD","IT Standard","application"},
    {"ENTERPRISE",QT_TRANSLATE_NOOP("QObject", "Enterprise systems"),"wms","WMS","IT_STANDARD","IT Standard","application"},
    {"ENTERPRISE",QT_TRANSLATE_NOOP("QObject", "Enterprise systems"),"hr",QT_TRANSLATE_NOOP("QObject", "HR system"),"IT_STANDARD","IT Standard","application"},
    {"ENTERPRISE",QT_TRANSLATE_NOOP("QObject", "Enterprise systems"),"accounting",QT_TRANSLATE_NOOP("QObject", "Accounting system"),"IT_STANDARD","IT Standard","application"},
    {"ENTERPRISE",QT_TRANSLATE_NOOP("QObject", "Enterprise systems"),"document_management",QT_TRANSLATE_NOOP("QObject", "Document Management"),"IT_STANDARD","IT Standard","application"},
    {"ENTERPRISE",QT_TRANSLATE_NOOP("QObject", "Enterprise systems"),"bi",QT_TRANSLATE_NOOP("QObject", "BI system"),"IT_STANDARD","IT Standard","application"},
    {"ENTERPRISE",QT_TRANSLATE_NOOP("QObject", "Enterprise systems"),"planning",QT_TRANSLATE_NOOP("QObject", "Planning system"),"IT_STANDARD","IT Standard","application"},
    {"ENTERPRISE",QT_TRANSLATE_NOOP("QObject", "Enterprise systems"),"edi","EDI","IT_STANDARD","IT Standard","application"},
    {"ENTERPRISE",QT_TRANSLATE_NOOP("QObject", "Enterprise systems"),"enterprise_portal",QT_TRANSLATE_NOOP("QObject", "Enterprise Portal"),"IT_STANDARD","IT Standard","web"},
    {"SECURITY",QT_TRANSLATE_NOOP("QObject", "Security and monitoring"),"monitoring",QT_TRANSLATE_NOOP("QObject", "Monitoring server"),"IT_STANDARD","IT Standard","application"},
    {"SECURITY",QT_TRANSLATE_NOOP("QObject", "Security and monitoring"),"metrics",QT_TRANSLATE_NOOP("QObject", "Metrics server"),"IT_STANDARD","IT Standard","application"},
    {"SECURITY",QT_TRANSLATE_NOOP("QObject", "Security and monitoring"),"logging",QT_TRANSLATE_NOOP("QObject", "Logging server"),"IT_STANDARD","IT Standard","application"},
    {"SECURITY",QT_TRANSLATE_NOOP("QObject", "Security and monitoring"),"siem","SIEM","RESTRICTED","Restricted","application"},
    {"SECURITY",QT_TRANSLATE_NOOP("QObject", "Security and monitoring"),"security_management",QT_TRANSLATE_NOOP("QObject", "Security Management"),"RESTRICTED","Restricted","application"},
    {"SECURITY",QT_TRANSLATE_NOOP("QObject", "Security and monitoring"),"vulnerability_scanner",QT_TRANSLATE_NOOP("QObject", "Vulnerability Scanner"),"RESTRICTED","Restricted","application"},
    {"SECURITY",QT_TRANSLATE_NOOP("QObject", "Security and monitoring"),"ids","IDS","RESTRICTED","Restricted","application"},
    {"SECURITY",QT_TRANSLATE_NOOP("QObject", "Security and monitoring"),"ips","IPS","RESTRICTED","Restricted","application"},
    {"SECURITY",QT_TRANSLATE_NOOP("QObject", "Security and monitoring"),"edr","EDR","RESTRICTED","Restricted","application"},
    {"SECURITY",QT_TRANSLATE_NOOP("QObject", "Security and monitoring"),"ndr","NDR","RESTRICTED","Restricted","application"},
    {"SECURITY",QT_TRANSLATE_NOOP("QObject", "Security and monitoring"),"soc",QT_TRANSLATE_NOOP("QObject", "SOC system"),"RESTRICTED","Restricted","application"},
    {"SECURITY",QT_TRANSLATE_NOOP("QObject", "Security and monitoring"),"audit",QT_TRANSLATE_NOOP("QObject", "Audit system"),"RESTRICTED","Restricted","application"},
    {"SECURITY",QT_TRANSLATE_NOOP("QObject", "Security and monitoring"),"alerting",QT_TRANSLATE_NOOP("QObject", "Alerting system"),"IT_STANDARD","IT Standard","application"},
    {"BACKUP",QT_TRANSLATE_NOOP("QObject", "Backup and recovery"),"backup",QT_TRANSLATE_NOOP("QObject", "Backup server"),"RESTRICTED","Restricted","general"},
    {"BACKUP",QT_TRANSLATE_NOOP("QObject", "Backup and recovery"),"backup_repository",QT_TRANSLATE_NOOP("QObject", "Backup Repository"),"RESTRICTED","Restricted","general"},
    {"BACKUP",QT_TRANSLATE_NOOP("QObject", "Backup and recovery"),"archive",QT_TRANSLATE_NOOP("QObject", "Archive server"),"RESTRICTED","Restricted","general"},
    {"BACKUP",QT_TRANSLATE_NOOP("QObject", "Backup and recovery"),"recovery",QT_TRANSLATE_NOOP("QObject", "Recovery server"),"RESTRICTED","Restricted","general"},
    {"BACKUP",QT_TRANSLATE_NOOP("QObject", "Backup and recovery"),"disaster_recovery",QT_TRANSLATE_NOOP("QObject", "Disaster Recovery"),"RESTRICTED","Restricted","general"},
    {"BACKUP",QT_TRANSLATE_NOOP("QObject", "Backup and recovery"),"replication",QT_TRANSLATE_NOOP("QObject", "Replication server"),"RESTRICTED","Restricted","general"},
    {"VIRTUALIZATION",QT_TRANSLATE_NOOP("QObject", "Virtualization and cloud"),"hypervisor",QT_TRANSLATE_NOOP("QObject", "Hypervisor"),"IT_STANDARD","IT Standard","virtual"},
    {"VIRTUALIZATION",QT_TRANSLATE_NOOP("QObject", "Virtualization and cloud"),"virtualization_management",QT_TRANSLATE_NOOP("QObject", "Virtualization Management"),"IT_STANDARD","IT Standard","virtual"},
    {"VIRTUALIZATION",QT_TRANSLATE_NOOP("QObject", "Virtualization and cloud"),"vm_host",QT_TRANSLATE_NOOP("QObject", "VM Host"),"IT_STANDARD","IT Standard","virtual"},
    {"VIRTUALIZATION",QT_TRANSLATE_NOOP("QObject", "Virtualization and cloud"),"container_host",QT_TRANSLATE_NOOP("QObject", "Container Host"),"IT_STANDARD","IT Standard","virtual"},
    {"VIRTUALIZATION",QT_TRANSLATE_NOOP("QObject", "Virtualization and cloud"),"container_management",QT_TRANSLATE_NOOP("QObject", "Container Management"),"IT_STANDARD","IT Standard","application"},
    {"VIRTUALIZATION",QT_TRANSLATE_NOOP("QObject", "Virtualization and cloud"),"kubernetes_control_plane",QT_TRANSLATE_NOOP("QObject", "Kubernetes Control Plane"),"RESTRICTED","Restricted","application"},
    {"VIRTUALIZATION",QT_TRANSLATE_NOOP("QObject", "Virtualization and cloud"),"kubernetes_worker",QT_TRANSLATE_NOOP("QObject", "Kubernetes Worker"),"IT_STANDARD","IT Standard","virtual"},
    {"VIRTUALIZATION",QT_TRANSLATE_NOOP("QObject", "Virtualization and cloud"),"cloud_management",QT_TRANSLATE_NOOP("QObject", "Cloud Management"),"RESTRICTED","Restricted","application"},
    {"VIRTUALIZATION",QT_TRANSLATE_NOOP("QObject", "Virtualization and cloud"),"storage_virtualization",QT_TRANSLATE_NOOP("QObject", "Storage Virtualization"),"IT_STANDARD","IT Standard","virtual"},
    {"NETWORK",QT_TRANSLATE_NOOP("QObject", "Network infrastructure"),"dns","DNS","IT_STANDARD","IT Standard","other"},
    {"NETWORK",QT_TRANSLATE_NOOP("QObject", "Network infrastructure"),"dhcp","DHCP","IT_STANDARD","IT Standard","other"},
    {"NETWORK",QT_TRANSLATE_NOOP("QObject", "Network infrastructure"),"ntp","NTP","IT_STANDARD","IT Standard","other"},
    {"NETWORK",QT_TRANSLATE_NOOP("QObject", "Network infrastructure"),"vpn","VPN","RESTRICTED","Restricted","other"},
    {"NETWORK",QT_TRANSLATE_NOOP("QObject", "Network infrastructure"),"firewall",QT_TRANSLATE_NOOP("QObject", "Firewall"),"RESTRICTED","Restricted","physical"},
    {"NETWORK",QT_TRANSLATE_NOOP("QObject", "Network infrastructure"),"router",QT_TRANSLATE_NOOP("QObject", "Router"),"DISCOVERY","Discovery","physical"},
    {"NETWORK",QT_TRANSLATE_NOOP("QObject", "Network infrastructure"),"gateway",QT_TRANSLATE_NOOP("QObject", "Gateway"),"DISCOVERY","Discovery","physical"},
    {"NETWORK",QT_TRANSLATE_NOOP("QObject", "Network infrastructure"),"network_controller",QT_TRANSLATE_NOOP("QObject", "Network Controller"),"IT_STANDARD","IT Standard","application"},
    {"NETWORK",QT_TRANSLATE_NOOP("QObject", "Network infrastructure"),"wireless_controller",QT_TRANSLATE_NOOP("QObject", "Wireless Controller"),"DISCOVERY","Discovery","physical"},
    {"NETWORK",QT_TRANSLATE_NOOP("QObject", "Network infrastructure"),"mail",QT_TRANSLATE_NOOP("QObject", "Mail server"),"IT_STANDARD","IT Standard","application"},
    {"NETWORK",QT_TRANSLATE_NOOP("QObject", "Network infrastructure"),"communication",QT_TRANSLATE_NOOP("QObject", "Communication server"),"IT_STANDARD","IT Standard","application"},
    {"NETWORK",QT_TRANSLATE_NOOP("QObject", "Network infrastructure"),"voip",QT_TRANSLATE_NOOP("QObject", "VoIP"),"DISCOVERY","Discovery","physical"},
    {"OT",QT_TRANSLATE_NOOP("QObject", "ICS / OT"),"scada","SCADA","OT_PASSIVE","OT Passive","industrial"},
    {"OT",QT_TRANSLATE_NOOP("QObject", "ICS / OT"),"hmi","HMI","OT_PASSIVE","OT Passive","industrial"},
    {"OT",QT_TRANSLATE_NOOP("QObject", "ICS / OT"),"historian",QT_TRANSLATE_NOOP("QObject", "Historian"),"OT_PASSIVE","OT Passive","industrial"},
    {"OT",QT_TRANSLATE_NOOP("QObject", "ICS / OT"),"opc_server",QT_TRANSLATE_NOOP("QObject", "OPC Server"),"OT_PASSIVE","OT Passive","industrial"},
    {"OT",QT_TRANSLATE_NOOP("QObject", "ICS / OT"),"opc_ua",QT_TRANSLATE_NOOP("QObject", "OPC UA Server"),"OT_PASSIVE","OT Passive","industrial"},
    {"OT",QT_TRANSLATE_NOOP("QObject", "ICS / OT"),"industrial_application",QT_TRANSLATE_NOOP("QObject", "Industrial Application"),"OT_PASSIVE","OT Passive","industrial"},
    {"OT",QT_TRANSLATE_NOOP("QObject", "ICS / OT"),"engineering",QT_TRANSLATE_NOOP("QObject", "Engineering Server"),"OT_PASSIVE","OT Passive","industrial"},
    {"OT",QT_TRANSLATE_NOOP("QObject", "ICS / OT"),"engineering_workstation",QT_TRANSLATE_NOOP("QObject", "Engineering Workstation"),"OT_PASSIVE","OT Passive","industrial"},
    {"OT",QT_TRANSLATE_NOOP("QObject", "ICS / OT"),"industrial_alarm",QT_TRANSLATE_NOOP("QObject", "Industrial Alarm"),"OT_PASSIVE","OT Passive","industrial"},
    {"OT",QT_TRANSLATE_NOOP("QObject", "ICS / OT"),"batch",QT_TRANSLATE_NOOP("QObject", "Batch system"),"OT_PASSIVE","OT Passive","industrial"},
    {"OT",QT_TRANSLATE_NOOP("QObject", "ICS / OT"),"recipe",QT_TRANSLATE_NOOP("QObject", "Recipe Management"),"OT_PASSIVE","OT Passive","industrial"},
    {"OT",QT_TRANSLATE_NOOP("QObject", "ICS / OT"),"process_data",QT_TRANSLATE_NOOP("QObject", "Process Data Server"),"OT_PASSIVE","OT Passive","industrial"},
    {"OT",QT_TRANSLATE_NOOP("QObject", "ICS / OT"),"industrial_database",QT_TRANSLATE_NOOP("QObject", "Industrial Database"),"OT_PASSIVE","OT Passive","industrial"},
    {"OT",QT_TRANSLATE_NOOP("QObject", "ICS / OT"),"industrial_gateway",QT_TRANSLATE_NOOP("QObject", "Industrial Gateway"),"OT_PASSIVE","OT Passive","industrial"},
    {"OT",QT_TRANSLATE_NOOP("QObject", "ICS / OT"),"protocol_gateway",QT_TRANSLATE_NOOP("QObject", "Protocol Gateway"),"OT_PASSIVE","OT Passive","industrial"},
    {"OT",QT_TRANSLATE_NOOP("QObject", "ICS / OT"),"industrial_remote_access",QT_TRANSLATE_NOOP("QObject", "Industrial Remote Access"),"OT_PASSIVE","OT Passive","industrial"},
    {"OT_DEVICE",QT_TRANSLATE_NOOP("QObject", "Industrial equipment"),"plc","PLC","DISCOVERY","Discovery","physical"},
    {"OT_DEVICE",QT_TRANSLATE_NOOP("QObject", "Industrial equipment"),"rtu","RTU","DISCOVERY","Discovery","physical"},
    {"OT_DEVICE",QT_TRANSLATE_NOOP("QObject", "Industrial equipment"),"industrial_controller",QT_TRANSLATE_NOOP("QObject", "Industrial Controller"),"DISCOVERY","Discovery","physical"},
    {"OT_DEVICE",QT_TRANSLATE_NOOP("QObject", "Industrial equipment"),"dcs_controller",QT_TRANSLATE_NOOP("QObject", "DCS Controller"),"DISCOVERY","Discovery","physical"},
    {"OT_DEVICE",QT_TRANSLATE_NOOP("QObject", "Industrial equipment"),"ied","IED","DISCOVERY","Discovery","physical"},
    {"OT_DEVICE",QT_TRANSLATE_NOOP("QObject", "Industrial equipment"),"sensor_gateway",QT_TRANSLATE_NOOP("QObject", "Sensor Gateway"),"DISCOVERY","Discovery","physical"},
    {"OT_DEVICE",QT_TRANSLATE_NOOP("QObject", "Industrial equipment"),"iiot_gateway",QT_TRANSLATE_NOOP("QObject", "IIoT Gateway"),"DISCOVERY","Discovery","physical"},
    {"OT_DEVICE",QT_TRANSLATE_NOOP("QObject", "Industrial equipment"),"industrial_switch",QT_TRANSLATE_NOOP("QObject", "Industrial Switch"),"DISCOVERY","Discovery","physical"},
    {"OT_DEVICE",QT_TRANSLATE_NOOP("QObject", "Industrial equipment"),"industrial_firewall",QT_TRANSLATE_NOOP("QObject", "Industrial Firewall"),"DISCOVERY","Discovery","physical"},
    {"OT_DEVICE",QT_TRANSLATE_NOOP("QObject", "Industrial equipment"),"industrial_router",QT_TRANSLATE_NOOP("QObject", "Industrial Router"),"DISCOVERY","Discovery","physical"},
    {"OT_DEVICE",QT_TRANSLATE_NOOP("QObject", "Industrial equipment"),"industrial_wireless_gateway",QT_TRANSLATE_NOOP("QObject", "Industrial Wireless Gateway"),"DISCOVERY","Discovery","physical"},
    {"OT_DEVICE",QT_TRANSLATE_NOOP("QObject", "Industrial equipment"),"industrial_panel",QT_TRANSLATE_NOOP("QObject", "Industrial Panel"),"DISCOVERY","Discovery","physical"},
    {"OT_DEVICE",QT_TRANSLATE_NOOP("QObject", "Industrial equipment"),"industrial_terminal",QT_TRANSLATE_NOOP("QObject", "Industrial Terminal"),"DISCOVERY","Discovery","physical"},
    {"OT_DEVICE",QT_TRANSLATE_NOOP("QObject", "Industrial equipment"),"industrial_workstation",QT_TRANSLATE_NOOP("QObject", "Industrial Workstation"),"OT_PASSIVE","OT Passive","physical"},
    {"IOT",QT_TRANSLATE_NOOP("QObject", "IoT / Edge"),"iot",QT_TRANSLATE_NOOP("QObject", "IoT Server"),"IT_STANDARD","IT Standard","iot"},
    {"IOT",QT_TRANSLATE_NOOP("QObject", "IoT / Edge"),"iot_platform",QT_TRANSLATE_NOOP("QObject", "IoT Platform"),"IT_STANDARD","IT Standard","application"},
    {"IOT",QT_TRANSLATE_NOOP("QObject", "IoT / Edge"),"mqtt_broker",QT_TRANSLATE_NOOP("QObject", "MQTT Broker"),"IT_STANDARD","IT Standard","application"},
    {"IOT",QT_TRANSLATE_NOOP("QObject", "IoT / Edge"),"device_management",QT_TRANSLATE_NOOP("QObject", "Device Management"),"IT_STANDARD","IT Standard","application"},
    {"IOT",QT_TRANSLATE_NOOP("QObject", "IoT / Edge"),"edge",QT_TRANSLATE_NOOP("QObject", "Edge Server"),"IT_STANDARD","IT Standard","iot"},
    {"IOT",QT_TRANSLATE_NOOP("QObject", "IoT / Edge"),"edge_gateway",QT_TRANSLATE_NOOP("QObject", "Edge Gateway"),"DISCOVERY","Discovery","physical"},
    {"IOT",QT_TRANSLATE_NOOP("QObject", "IoT / Edge"),"telemetry",QT_TRANSLATE_NOOP("QObject", "Telemetry Server"),"IT_STANDARD","IT Standard","application"},
    {"IOT",QT_TRANSLATE_NOOP("QObject", "IoT / Edge"),"sensor_data",QT_TRANSLATE_NOOP("QObject", "Sensor Data Server"),"IT_STANDARD","IT Standard","application"},
    {"IOT",QT_TRANSLATE_NOOP("QObject", "IoT / Edge"),"ai_ml",QT_TRANSLATE_NOOP("QObject", "AI / ML Server"),"IT_STANDARD","IT Standard","application"},
    {"IOT",QT_TRANSLATE_NOOP("QObject", "IoT / Edge"),"gpu",QT_TRANSLATE_NOOP("QObject", "GPU Server"),"IT_STANDARD","IT Standard","general"},
    {"IOT",QT_TRANSLATE_NOOP("QObject", "IoT / Edge"),"scientific",QT_TRANSLATE_NOOP("QObject", "Scientific Computing Server"),"IT_STANDARD","IT Standard","general"},
    {"IOT",QT_TRANSLATE_NOOP("QObject", "IoT / Edge"),"custom",QT_TRANSLATE_NOOP("QObject", "Custom Asset"),"DISCOVERY","Discovery","other"}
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
        const QString name=QObject::tr(a.categoryName);
        if(!result.contains(name))result.append(name);
    }
    return result;
}
QString profileDescription(const QString& profile)
{
    if(profile=="IT_STANDARD")return QObject::tr("IT Standard: regular monitoring of an IT server.");
    if(profile=="OT_PASSIVE")return QObject::tr(
                                        "OT Passive: passive monitoring only. No control commands, scanning or changes.");
    if(profile=="RESTRICTED")return QObject::tr("Restricted: a limited set of modules and operations.");
    if(profile=="DISCOVERY")return QObject::tr(
                                        "Discovery: discovery and inventory. The full Agent Core may not be supported.");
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
    if(status=="online")return QObject::tr("Online");
    if(status=="offline")return QObject::tr("Offline");
    if(status=="active")return QObject::tr("Active");
    if(status=="inactive"||status=="disabled")return QObject::tr("Disabled");
    if(status=="maintenance")return QObject::tr("Maintenance");
    if(status=="pending")return QObject::tr("Waiting for agent");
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
    : QObject(window),m_window(window),m_api(new ApiClient(window->apiBaseUrl,window->trustedFingerprints,this))
{
}
void InfrastructureManager::apiRequest(const QString& method,const QString& path,const ApiCallback& callback,const QJsonObject& payload)
{
    m_api->request(method.toLatin1(),path,[callback](const ApiClient::Response& response)
                   {
                       ApiResult result;
                       result.ok=response.ok;
                       result.object=response.object;
                       result.error=response.error;
                       result.statusCode=response.statusCode;
                       callback(result);
                   },payload);
}
void InfrastructureManager::loadCatalog(const std::function<void(const QJsonObject&)>& callback)
{
    apiRequest("GET"_s,"/api/v1/infrastructure/catalog"_s,[this,callback](const ApiResult& r)
               {
                   if(!r.ok)
                   {
                       showApiError(m_window,QObject::tr("Infrastructure"),r);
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
                   QString details=r.object.value("message"_s).toString(operationName+QObject::tr(
                                        " completed successfully."));
                   const QString token=r.object.value("agent"_s).toObject().value("enrollment_token"_s).toString();
                   if(!token.isEmpty())
                   {
                       details+=QObject::tr("\n\nEnrollment token (copy once):\n")+token;
                       QApplication::clipboard()->setText(token);
                   }
                   refreshInfrastructureView();
                   QMessageBox::information(m_window,operationName,details);
               },payload);
}
void InfrastructureManager::refreshInfrastructureView()
{
    if(!m_window||!m_window->infrastructureTree||!AuthSession::instance().isActive())return;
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
                            auto *item=makeItem(tree,parent,kind,local?QObject::tr("Local network"):type,o["name"_s].toString(),o[QString::fromLatin1(detailsKey)].toString(),hasStatus?o["status"_s].toString("active"_s):QString(),publicIdOf(o));
                            out.insert(id,item);
                        }
                    };
                    addLevel("data_centers",nullptr,none,centers,Kind::DataCenter,QObject::tr("Data center"),"location",true);
                    addLevel("networks","data_center_id",centers,networks,Kind::Network,QObject::tr("Network"),"network_scope",true);
                    addLevel("server_groups","network_zone_id",networks,groups,Kind::Group,QObject::tr("Group"),"code",false);
                    apiRequest("GET"_s,"/api/v1/infrastructure/servers"_s,[this,groups,generation,selectedId](const ApiResult& r)
                               {
                                   if(!m_window||!m_window->infrastructureTree||generation!=m_generation)return;
                                   QTreeWidget *tree=m_window->infrastructureTree;
                                   if(!r.ok)
                                   {
                                       showApiError(m_window,QObject::tr("Servers"),r);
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
                                       auto *item=makeItem(tree,parent,Kind::Server,QObject::tr("Server"),o["name"_s].toString(),address.join(" · "_s),o["status"_s].toString("pending"_s),publicIdOf(o));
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
    QAction *del=menu.addAction(QObject::tr("Delete ")+ruName(kind));
    connect(del,&QAction::triggered,this,[this,kind,id,name](){requestDeletion(kind,id,name);});
    if(kind==Kind::Server)
    {
        menu.addSeparator();
        QAction *open=menu.addAction(QObject::tr("Open"));
        connect(open,&QAction::triggered,this,[this,item](){m_window->openServerItem(item);});
    }
    menu.exec(ctx->globalPos());
    return true;
}
void InfrastructureManager::requestDeletion(Kind kind,const QString& id,const QString& name)
{
    // Central deletes the object with everything inside it, completely or not
    // at all, after the approval and the waiting period.
    if(!id.isEmpty()&&m_window)ProtectedOperationDialog::open(m_api,{"infrastructure.archive"_s,objectType(kind),id,name},m_window);
}
void InfrastructureManager::deleteSelected()
{
    if(!m_window||!m_window->infrastructureTree)return;
    const QList<QTreeWidgetItem*> selected=m_window->infrastructureTree->selectedItems();
    if(selected.isEmpty())return;
    const QTreeWidgetItem *item=selected.first();
    requestDeletion(static_cast<Kind>(item->data(0,KindRole).toInt()),item->data(0,PublicIdRole).toString(),item->text(0));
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
                                                         },QObject::tr("Create data center"));
}
void InfrastructureManager::createNetwork()
{
    if(!m_window)return;
    loadCatalog([this](const QJsonObject& c)
                {
                    QString center;
                    int centerId=0;
                    if(!pick(m_window,QObject::tr("Create network"),QObject::tr("Network will belong to:"),c["data_centers"_s].toArray(),isRemoteCenter,QObject::tr(
                                        "Create a data center first."),center,centerId))return;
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
                                                                     },QObject::tr("Create network"));
                });
}
void InfrastructureManager::createServerGroup()
{
    if(!m_window)return;
    loadCatalog([this](const QJsonObject& c)
                {
                    const QString title=QObject::tr("Create server group");
                    QString center;
                    QString network;
                    int centerId=0;
                    int networkId=0;
                    if(!pick(m_window,title,QObject::tr("Group will belong to:"),c["data_centers"_s].toArray(),isRemoteCenter,QObject::tr(
                                        "Create a data center first."),center,centerId))return;
                    if(!pick(m_window,title,QObject::tr("Group will belong to:"),c["networks"_s].toArray(),[centerId](const QJsonObject& o){return o["data_center_id"_s].toInt()==centerId;},QObject::tr(
                                        "Create a network in this data center first."),network,networkId))return;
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
    for(const ProfileRow& p:kProfiles)ui.profileBox->addItem(QObject::tr(p.name),QString::fromLatin1(p.id));
    auto populateTypes=[&ui]()
    {
        ui.typeBox->clear();
        const QString categoryName=ui.categoryBox->currentText();
        for(const AssetRow& a:kAssetRows)
            if(QObject::tr(a.categoryName)==categoryName)ui.typeBox->addItem(QObject::tr(a.typeName),QString::fromLatin1(a.type));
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
    ui.accessBox->addItem(QObject::tr("SSH key file"),static_cast<int>(SshAccess::Method::KeyFile));
    ui.accessBox->addItem(QObject::tr("Password"),static_cast<int>(SshAccess::Method::Password));
    ui.accessBox->addItem(QObject::tr("Key of this program, or a password if it is not accepted"),static_cast<int>(SshAccess::Method::Automatic));
    auto method=[&ui](){return static_cast<SshAccess::Method>(ui.accessBox->currentData().toInt());};
    connect(ui.accessBox,QOverload<int>::of(&QComboBox::currentIndexChanged),&d,[&ui,&d,method](int)
            {
                ui.formLayout->setRowVisible(ui.keyFileLabel,method()==SshAccess::Method::KeyFile);
                d.layout()->activate();
                d.resize(d.width(),d.layout()->totalHeightForWidth(d.width()));
            });
    connect(ui.keyFileButton,&QPushButton::clicked,&d,[&ui,&d]()
            {
                const QString chosen=SshPrompts::chooseKeyFile(&d,txt(ui.keyFileEdit));
                if(!chosen.isEmpty())ui.keyFileEdit->setText(QDir::toNativeSeparators(chosen));
            });
    // After a mistake the window opens again with everything that was typed.
    for(;;)
    {
        if(d.exec()!=QDialog::Accepted||ui.typeBox->currentIndex()<0||ui.profileBox->currentIndex()<0)return {};
        if(txt(ui.nameEdit).isEmpty()||txt(ui.sshUserEdit).isEmpty()||txt(ui.publicIpEdit).isEmpty())
        {
            QMessageBox::warning(m_window,title,QObject::tr("Fill in the server name, the SSH user and the IP."));
            continue;
        }
        if(local&&!isLocalAddress(txt(ui.publicIpEdit)))
        {
            QMessageBox::warning(m_window,title,QObject::tr(
                                            "\"%1\" is not a local network address.\n\nAn address like 192.168.x.x, 10.x.x.x or "
                                            "172.16–31.x.x is required. Add a server from the internet with \"Add\" → \"Server\".").arg(txt(ui.publicIpEdit)));
            continue;
        }
        SshAccess::Choice access{method(),QString()};
        if(access.method==SshAccess::Method::KeyFile)
        {
            // "Copy as path" in Windows Explorer adds quotes.
            access.keyFile=QDir::fromNativeSeparators(txt(ui.keyFileEdit).remove('"'));
            QString keyError;
            if(access.keyFile.isEmpty())keyError=QObject::tr("Choose the file of the private SSH key, or another way to sign in.");
            if(!keyError.isEmpty()||!SshAccess::checkKeyFile(access.keyFile,keyError))
            {
                QMessageBox::warning(m_window,title,keyError);
                continue;
            }
        }
        const QString selectedType=ui.typeBox->currentData().toString();
        const QString selectedProfile=ui.profileBox->currentData().toString();
        const AssetRow *asset=findAsset(selectedType);
        if(!asset)
        {
            QMessageBox::critical(m_window,QObject::tr("Asset classification"),QObject::tr("Selected asset type could not be resolved."));
            return {};
        }
        const QString host=txt(ui.publicIpEdit);
        const QString user=txt(ui.sshUserEdit);
        const unsigned int sshPort=static_cast<unsigned int>(ui.portSpin->value());
        // Signs in the chosen way only.
        QString sshError;
        bool sshOk=false;
        {
            QDialog busy(m_window);
            Ui::SshBusyDialog bui;
            bui.setupUi(&busy);
            bui.statusLabel->setText(QObject::tr("Connecting to %1@%2:%3...").arg(user,host).arg(sshPort));
            busy.show();
            QCoreApplication::processEvents();
            sshOk=m_window->testSshConnection(host,sshPort,user,access,sshError);
            busy.close();
        }
        if(!sshOk)
        {
            QMessageBox::critical(m_window,QObject::tr("SSH test failed"),QObject::tr("Could not connect to %1@%2:%3.\n\n%4").arg(user,host).arg(sshPort).arg(sshError));
            continue;
        }
        // The agent is installed later with the same key.
        QString saveError;
        if(!SshAccess::save(host,sshPort,user,access,saveError))QMessageBox::warning(m_window,title,saveError);
        const QString assetCategory=QString::fromLatin1(asset->category);
        const QString assetTypeName=QString::fromUtf8(asset->typeName);
        const QString legacyServerType=QString::fromLatin1(asset->legacyServerType);
        QJsonObject metadata;
        metadata.insert("asset_category",assetCategory);
        metadata.insert("asset_category_name",QString::fromUtf8(asset->categoryName));
        metadata.insert("asset_type",selectedType);
        metadata.insert("asset_type_name",assetTypeName);
        metadata.insert("agent_profile",selectedProfile);
        metadata.insert("classification_version",1);
        QJsonObject payload;
        payload.insert("name",txt(ui.nameEdit));
        payload.insert("hostname",txt(ui.hostnameEdit));
        // Central needs some address: without an API it is the SSH one.
        const QString apiUrl=local?QString():txt(ui.apiUrlEdit);
        payload.insert("management_url",apiUrl.isEmpty()?"ssh://%1:%2"_s.arg(host).arg(sshPort):apiUrl);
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
}
void InfrastructureManager::createManagedServer()
{
    if(!m_window)return;
    loadCatalog([this](const QJsonObject& c)
                {
                    const QString title=QObject::tr("Add managed server");
                    QString center;
                    QString network;
                    QString group;
                    int centerId=0;
                    int networkId=0;
                    int groupId=0;
                    if(!pick(m_window,title,QObject::tr("Server will belong to:"),c["data_centers"_s].toArray(),isRemoteCenter,QObject::tr(
                                        "Create a data center first."),center,centerId))return;
                    if(!pick(m_window,title,QObject::tr("Server network:"),c["networks"_s].toArray(),[centerId](const QJsonObject& o){return o["data_center_id"_s].toInt()==centerId;},QObject::tr(
                                        "Create a network in this data center first."),network,networkId))return;
                    if(!pick(m_window,title,QObject::tr("Server group:"),c["server_groups"_s].toArray(),[centerId,networkId](const QJsonObject& o){return o["data_center_id"_s].toInt()==centerId&&o["network_zone_id"_s].toInt()==networkId;},QObject::tr(
                                        "Create a server group in this network first."),group,groupId))return;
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
                       showApiError(m_window,QObject::tr("Local network"),r);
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
                    const QString title=QObject::tr("Server from the local network");
                    int centerId=0;
                    for(const QJsonValue& v:c["data_centers"_s].toArray())
                        if(isLocalCenter(v.toObject()))centerId=v["id"_s].toInt();
                    QHash<QString,int> networks;
                    QString networkName;
                    const QJsonObject payload=askServer(title,[&](Ui::ManagedServerDialog& ui)
                                                        {
                                                            auto *form=ui.formLayout;
                                                            for(QWidget *w:{ui.apiUrlLabel,ui.centerTitleLabel})form->setRowVisible(w,false);
                                                            auto *box=new QComboBox(ui.nameEdit->parentWidget());
                                                            box->setEditable(true);
                                                            for(const QJsonValue& v:c["networks"_s].toArray())
                                                            {
                                                                if(centerId==0||v["data_center_id"_s].toInt()!=centerId)continue;
                                                                const QString name=v["name"_s].toString();
                                                                networks.insert(name.trimmed().toLower(),v["id"_s].toInt());
                                                                box->addItem(name);
                                                            }
                                                            if(box->count()==0)box->addItem(QObject::tr(
                                        "Virtual machines"));
                                                            networkName=box->currentText();
                                                            connect(box,&QComboBox::currentTextChanged,box,[&networkName](const QString& text){networkName=text;});
                                                            auto *label=new QLabel(QObject::tr("Local network:"),box->parentWidget());
                                                            label->setStyleSheet("font-weight: 600;"_s);
                                                            box->setToolTip(QObject::tr(
                                        "Choose a network or type a new name"));
                                                            form->insertRow(0,label,box);
                                                            ui.publicIpLabel->setText(QObject::tr(
                                        "IP in the local network:"));
                                                            ui.publicIpEdit->setPlaceholderText("192.168.1.50"_s);
                                                            ui.noteLabel->setText(QObject::tr(
                                        "You can choose a network name or type your own. This computer must reach the server over "
                                        "SSH, and the server itself must have access to Central. Passwords and key passphrases are "
                                        "not stored; the path of the key file is remembered on this computer only."));
                                                        },true);
                    if(payload.isEmpty())return;
                    networkName=networkName.trimmed();
                    if(networkName.isEmpty())networkName=QObject::tr("Virtual machines");
                    const int networkId=networks.value(networkName.toLower());
                    int groupId=0;
                    for(const QJsonValue& v:c["server_groups"_s].toArray())
                        if(networkId>0&&groupId==0&&v["network_zone_id"_s].toInt()==networkId)groupId=v["id"_s].toInt();
                    ensureNode(centerId,"/api/v1/infrastructure/data-centers"_s,{
                                                                                      {"name"_s,QObject::tr(
                                        "Local network")},
                                                                                      {"code"_s,QString::fromLatin1(kLocalCenterCode)},
                                                                                      {"location"_s,QObject::tr(
                                        "My servers and virtual machines")}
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
                                                                                                                    {"name"_s,QObject::tr(
                                        "Servers")},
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
