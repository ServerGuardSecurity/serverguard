
#include "administratormanager.h"
#include "common/sessionsview.h"

#include "administratorsview.h"
#include "common/uistrings.h"
#include "super_admin/assets/InfrastructureManager.h"

#include <QAbstractItemView>
#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QFrame>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonObject>
#include <QJsonValue>
#include <QLabel>
#include <QLayoutItem>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QScrollArea>
#include <QTimer>
#include <QTreeWidget>
#include <QTreeWidgetItem>
#include <QTreeWidgetItemIterator>
#include <QVBoxLayout>
#include <QVariant>

namespace
{

constexpr int ScopeRole = Qt::UserRole;
constexpr int PublicIdRole = Qt::UserRole + 1;

const QString MainBackground = "#F2F1EC";
const QString SurfaceColor = "#FFFFFF";
const QString PrimaryText = "#252421";
const QString SecondaryText = "#77736C";
const QString BorderColor = "#E5E1D8";
const QString AccentColor = "#D66C35";

// ------------------------------------------------------------
// Общий стиль интерфейса
// ------------------------------------------------------------

QString administratorStyleSheet()
{
    return R"(
        QDialog {
            background-color: #F2F1EC;
            color: #252421;
            font-family: "Segoe UI";
            font-size: 13px;
        }

        QWidget {
            font-family: "Segoe UI";
            color: #252421;
        }

        QLabel {
            background: transparent;
            color: #252421;
        }

        QLabel#dialogTitle {
            font-size: 23px;
            font-weight: 700;
            color: #252421;
        }

        QLabel#dialogSubtitle {
            font-size: 12px;
            color: #77736C;
        }

        QLabel#sectionTitle {
            font-size: 14px;
            font-weight: 700;
            color: #252421;
        }

        QLabel#fieldLabel {
            color: #514E48;
            font-size: 12px;
            font-weight: 600;
        }

        QLabel#hintLabel {
            color: #77736C;
            font-size: 11px;
        }

        QLabel#statusLabel {
            font-weight: 700;
        }

        QFrame#sectionCard {
            background-color: #FFFFFF;
            border: 1px solid #E5E1D8;
            border-radius: 10px;
        }

        QLineEdit,
        QComboBox,
        QPlainTextEdit {
            background-color: #FFFFFF;
            color: #252421;
            border: 1px solid #DEDAD1;
            border-radius: 6px;
            padding: 9px 11px;
            selection-background-color: #D66C35;
            selection-color: #FFFFFF;
        }

        QLineEdit:hover,
        QComboBox:hover,
        QPlainTextEdit:hover {
            border-color: #BEB8AD;
        }

        QLineEdit:focus,
        QComboBox:focus,
        QPlainTextEdit:focus {
            border: 1px solid #D66C35;
        }

        QComboBox::drop-down {
            border: none;
            width: 28px;
        }

        QComboBox QAbstractItemView {
            background-color: #FFFFFF;
            color: #252421;
            border: 1px solid #DEDAD1;
            selection-background-color: #F4E6DC;
            selection-color: #252421;
            outline: none;
        }

        QCheckBox {
            spacing: 9px;
            color: #252421;
            font-weight: 600;
        }

        QCheckBox::indicator {
            width: 17px;
            height: 17px;
        }

        QCheckBox::indicator:unchecked {
            background-color: #FFFFFF;
            border: 1px solid #BEB8AD;
            border-radius: 4px;
        }

        QCheckBox::indicator:checked {
            background-color: #D66C35;
            border: 1px solid #D66C35;
            border-radius: 4px;
        }

        QTreeWidget {
            background-color: #FFFFFF;
            alternate-background-color: #FAF9F6;
            color: #252421;
            border: 1px solid #E5E1D8;
            border-radius: 7px;
            outline: none;
            padding: 6px;
        }

        QTreeWidget::item {
            min-height: 29px;
            padding: 3px;
        }

        QTreeWidget::item:hover {
            background-color: #F7F3ED;
        }

        QTreeWidget::item:selected {
            background-color: #F4E6DC;
            color: #252421;
        }

        QHeaderView::section {
            background-color: #F7F6F2;
            color: #514E48;
            border: none;
            border-bottom: 1px solid #E5E1D8;
            padding: 8px;
            font-weight: 600;
        }

        QScrollArea {
            background: transparent;
            border: none;
        }

        QScrollBar:vertical {
            background: transparent;
            width: 9px;
            margin: 2px;
        }

        QScrollBar::handle:vertical {
            background-color: #C9C3B9;
            border-radius: 4px;
            min-height: 30px;
        }

        QScrollBar::handle:vertical:hover {
            background-color: #A9A298;
        }

        QScrollBar::add-line:vertical,
        QScrollBar::sub-line:vertical {
            height: 0px;
        }

        QPushButton {
            background-color: #FFFFFF;
            color: #514E48;
            border: 1px solid #DEDAD1;
            border-radius: 6px;
            padding: 9px 18px;
            min-height: 20px;
            font-weight: 600;
        }

        QPushButton:hover {
            background-color: #F7F5F0;
            border-color: #C9C3B9;
        }

        QPushButton:pressed {
            background-color: #EEECE6;
        }

        QPushButton:disabled {
            background-color: #EEECE6;
            color: #A9A49B;
            border-color: #E5E1D8;
        }

        QPushButton#primaryButton {
            background-color: #D66C35;
            color: #FFFFFF;
            border: 1px solid #D66C35;
        }

        QPushButton#primaryButton:hover {
            background-color: #BE5B2A;
            border-color: #BE5B2A;
        }

        QPushButton#primaryButton:pressed {
            background-color: #A94E24;
        }

        QPushButton#dangerButton {
            background-color: #B5473C;
            color: #FFFFFF;
            border: 1px solid #B5473C;
        }

        QPushButton#dangerButton:hover {
            background-color: #98392F;
        }

        QDialogButtonBox {
            background: transparent;
        }
    )";
}

void applyAdministratorStyle(QWidget* widget)
{
    if (widget)
        widget->setStyleSheet(administratorStyleSheet());
}

QFrame* createSection(QWidget* parent, QVBoxLayout*& contentLayout)
{
    auto* frame = new QFrame(parent);
    frame->setObjectName("sectionCard");

    contentLayout = new QVBoxLayout(frame);
    contentLayout->setContentsMargins(18, 16, 18, 18);
    contentLayout->setSpacing(12);

    return frame;
}

QLabel* createSectionTitle(
    const QString& title,
    const QString& description,
    QWidget* parent)
{
    auto* container = new QWidget(parent);
    auto* layout = new QVBoxLayout(container);

    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(3);

    auto* titleLabel = new QLabel(title, container);
    titleLabel->setObjectName("sectionTitle");

    auto* descriptionLabel = new QLabel(description, container);
    descriptionLabel->setObjectName("hintLabel");
    descriptionLabel->setWordWrap(true);

    layout->addWidget(titleLabel);
    layout->addWidget(descriptionLabel);

    return titleLabel;
}

void configureField(
    QFormLayout* form,
    const QString& label,
    QWidget* field)
{
    auto* fieldLabel = new QLabel(label, form->parentWidget());
    fieldLabel->setObjectName("fieldLabel");

    form->addRow(fieldLabel, field);
}

void configureTree(QTreeWidget* tree)
{
    tree->setAlternatingRowColors(true);
    tree->setAnimated(true);
    tree->setUniformRowHeights(true);
    tree->setIndentation(23);
    tree->setRootIsDecorated(true);
    tree->setExpandsOnDoubleClick(true);
    tree->setSelectionMode(QAbstractItemView::SingleSelection);
    tree->header()->setStretchLastSection(true);
    tree->header()->setSectionResizeMode(QHeaderView::Stretch);
}

// ------------------------------------------------------------
// Дерево инфраструктуры
// ------------------------------------------------------------

// Узел с чекбоксом. Отметка родителя отмечает всех детей.
QTreeWidgetItem* addNode(
    QTreeWidget* tree,
    QTreeWidgetItem* parent,
    const QString& caption,
    const QString& scope,
    const QString& publicId)
{
    auto* item = parent
                     ? new QTreeWidgetItem(parent)
                     : new QTreeWidgetItem(tree);

    item->setText(0, caption);
    item->setData(0, ScopeRole, scope);
    item->setData(0, PublicIdRole, publicId);

    item->setFlags(
        item->flags()
        | Qt::ItemIsUserCheckable
        | Qt::ItemIsAutoTristate);

    item->setCheckState(0, Qt::Unchecked);

    return item;
}

// Контейнер без чекбокса.
QTreeWidgetItem* addContainer(
    QTreeWidget* tree,
    const QString& caption)
{
    auto* item = new QTreeWidgetItem(tree);

    item->setText(0, caption);
    item->setData(0, ScopeRole, QString());

    return item;
}

void addServers(
    QTreeWidget* tree,
    QTreeWidgetItem* parent,
    const QJsonArray& servers)
{
    for (const QJsonValue& value : servers)
    {
        const QJsonObject server = value.toObject();

        addNode(
            tree,
            parent,
            "Server: " + server.value("name"_s).toString(),
            "server"_s,
            server.value("public_id"_s).toString());
    }
}

void addZone(
    QTreeWidget* tree,
    QTreeWidgetItem* parent,
    const QJsonObject& zone)
{
    auto* zoneItem = addNode(
        tree,
        parent,
        "Zone: " + zone.value("name"_s).toString(),
        "network_zone"_s,
        zone.value("public_id"_s).toString());

    for (const QJsonValue& groupValue :
         zone.value("groups"_s).toArray())
    {
        const QJsonObject group = groupValue.toObject();

        auto* groupItem = addNode(
            tree,
            zoneItem,
            "Group: " + group.value("name"_s).toString(),
            "server_group"_s,
            group.value("public_id"_s).toString());

        addServers(
            tree,
            groupItem,
            group.value("servers"_s).toArray());
    }

    // Серверы зоны, не входящие ни в одну группу.
    addServers(
        tree,
        zoneItem,
        zone.value("servers"_s).toArray());
}

// Общий построитель дерева.
void buildAccessTree(
    QTreeWidget* tree,
    const QJsonArray& dataCenters,
    const QJsonArray& unassignedZones)
{
    for (const QJsonValue& dcValue : dataCenters)
    {
        const QJsonObject dc = dcValue.toObject();

        auto* dcItem = addNode(
            tree,
            nullptr,
            "Data center: " + dc.value("name"_s).toString(),
            "data_center"_s,
            dc.value("public_id"_s).toString());

        for (const QJsonValue& zoneValue :
             dc.value("zones"_s).toArray())
        {
            addZone(tree, dcItem, zoneValue.toObject());
        }
    }

    if (!unassignedZones.isEmpty())
    {
        auto* container = addContainer(
            tree,
            "Zones without a data center");

        for (const QJsonValue& zoneValue : unassignedZones)
        {
            addZone(tree, container, zoneValue.toObject());
        }
    }

    configureTree(tree);
    tree->expandAll();
}

// Полностью отмеченный узел = один грант.
// Частично отмеченный = спускаемся к детям.
void collectGrants(
    QTreeWidgetItem* item,
    QJsonArray& grants)
{
    const QString scope =
        item->data(0, ScopeRole).toString();

    if (scope.isEmpty())
    {
        for (int i = 0; i < item->childCount(); ++i)
            collectGrants(item->child(i), grants);

        return;
    }

    const Qt::CheckState state = item->checkState(0);

    if (state == Qt::Unchecked)
        return;

    if (state == Qt::Checked)
    {
        grants.append(QJsonObject{
            {"scope"_s, scope},
            {
                "target_id"_s,
                item->data(0, PublicIdRole).toString()
            }
        });

        return;
    }

    for (int i = 0; i < item->childCount(); ++i)
        collectGrants(item->child(i), grants);
}

// Оставляет видимыми только узлы, к которым есть доступ.
bool pruneUnchecked(QTreeWidgetItem* item)
{
    const bool isContainer =
        item->data(0, ScopeRole).toString().isEmpty();

    bool keep =
        !isContainer
        && item->checkState(0) != Qt::Unchecked;

    for (int i = 0; i < item->childCount(); ++i)
    {
        if (pruneUnchecked(item->child(i)) && isContainer)
            keep = true;
    }

    item->setHidden(!keep);
    return keep;
}

// Только просмотр: убираем возможность менять чекбоксы.
void makeReadOnly(QTreeWidget* tree)
{
    for (QTreeWidgetItemIterator it(tree); *it; ++it)
    {
        (*it)->setFlags(
            (*it)->flags() & ~Qt::ItemIsUserCheckable);
    }
}

void fillExpiryBox(QComboBox* box)
{
    // Те же значения, что INVITATION_EXPIRY_OPTIONS в auth_api.py.
    for (const int minutes : {5, 10, 15, 20, 25, 30})
        box->addItem(QStringLiteral("%1 минут").arg(minutes), minutes);
    box->addItem(QStringLiteral("1 час"), 60);
    box->addItem(QStringLiteral("Без срока"), QVariant());
    box->setCurrentIndex(2);
}

QJsonValue expiryValue(const QComboBox* box)
{
    const QVariant minutes = box->currentData();
    return minutes.isValid() ? QJsonValue(minutes.toInt()) : QJsonValue(QJsonValue::Null);
}

QString statusColor(const QString& status)
{
    const QString s = status.toLower();

    if (s == "active")
        return "#2F7D57";

    if (s == "pending" || s == "invited")
        return "#A56A12";

    return "#B5473C";
}

} // namespace

// ====================================================================
// Constructor
// ====================================================================

AdministratorManager::AdministratorManager(
    InfrastructureManager* infrastructure,
    QWidget* dialogParent,
    QObject* parent)
    : QObject(parent),
    infrastructure_(infrastructure),
    dialogParent_(dialogParent)
{
}

// ====================================================================
// Create administrator
// ====================================================================

void AdministratorManager::createAdministrator()
{
    QPointer<AdministratorManager> self(this);
    QPointer<QWidget> parentWidget = dialogParent_;

    infrastructure_->apiRequest(
        "GET"_s,
        "/api/v1/admin/access-tree"_s,
        [self, parentWidget](
            const InfrastructureManager::ApiResult& result)
        {
            if (!self)
                return;

            if (!result.ok)
            {
                QMessageBox::warning(
                    parentWidget,
                    "Create administrator",
                    "Could not load infrastructure.\n\n"
                        + result.error);

                return;
            }

            self->showCreateDialog(
                result.object.value("data_centers"_s).toArray(),
                result.object.value("unassigned_zones"_s).toArray());
        },
        QJsonObject());
}

// ====================================================================
// Create administrator dialog
// ====================================================================

void AdministratorManager::showCreateDialog(
    const QJsonArray& dataCenters,
    const QJsonArray& unassignedZones)
{
    QDialog dialog(dialogParent_);

    dialog.setObjectName("createAdministratorDialog");
    dialog.setWindowTitle("Create administrator");
    dialog.setMinimumSize(700, 760);
    dialog.resize(780, 850);

    applyAdministratorStyle(&dialog);

    auto* rootLayout = new QVBoxLayout(&dialog);
    rootLayout->setContentsMargins(24, 22, 24, 18);
    rootLayout->setSpacing(15);

    // ------------------------------------------------------------
    // Header
    // ------------------------------------------------------------

    auto* header = new QWidget(&dialog);
    auto* headerLayout = new QVBoxLayout(header);

    headerLayout->setContentsMargins(0, 0, 0, 0);
    headerLayout->setSpacing(5);

    auto* title = new QLabel("Create administrator", header);
    title->setObjectName("dialogTitle");

    auto* subtitle = new QLabel(
        "Create an administrator account and configure its infrastructure permissions.",
        header);
    subtitle->setObjectName("dialogSubtitle");
    subtitle->setWordWrap(true);

    headerLayout->addWidget(title);
    headerLayout->addWidget(subtitle);

    rootLayout->addWidget(header);

    // ------------------------------------------------------------
    // Scrollable content
    // ------------------------------------------------------------

    auto* scroll = new QScrollArea(&dialog);
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);
    scroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);

    auto* content = new QWidget(scroll);
    auto* contentLayout = new QVBoxLayout(content);

    contentLayout->setContentsMargins(1, 2, 9, 2);
    contentLayout->setSpacing(14);

    // ------------------------------------------------------------
    // Personal information
    // ------------------------------------------------------------

    QVBoxLayout* personalLayout = nullptr;

    auto* personalCard = createSection(
        content,
        personalLayout);

    personalLayout->addWidget(
        createSectionTitle(
            "Personal information",
            "Enter the administrator's identity and contact details.",
            personalCard)->parentWidget());

    auto* personalForm = new QFormLayout;
    personalForm->setContentsMargins(0, 4, 0, 0);
    personalForm->setHorizontalSpacing(18);
    personalForm->setVerticalSpacing(12);
    personalForm->setFieldGrowthPolicy(
        QFormLayout::ExpandingFieldsGrow);
    personalForm->setLabelAlignment(Qt::AlignLeft | Qt::AlignVCenter);

    auto* firstNameEdit = new QLineEdit(personalCard);
    auto* lastNameEdit = new QLineEdit(personalCard);
    auto* usernameEdit = new QLineEdit(personalCard);
    auto* emailEdit = new QLineEdit(personalCard);

    firstNameEdit->setPlaceholderText("First name");
    lastNameEdit->setPlaceholderText("Last name");
    usernameEdit->setPlaceholderText("Login");
    emailEdit->setPlaceholderText("administrator@example.com");

    firstNameEdit->setMinimumHeight(40);
    lastNameEdit->setMinimumHeight(40);
    usernameEdit->setMinimumHeight(40);
    emailEdit->setMinimumHeight(40);

    configureField(personalForm, "First name", firstNameEdit);
    configureField(personalForm, "Last name", lastNameEdit);
    configureField(personalForm, "Login", usernameEdit);
    configureField(personalForm, "Email", emailEdit);

    personalLayout->addLayout(personalForm);

    contentLayout->addWidget(personalCard);

    // ------------------------------------------------------------
    // Role and invitation
    // ------------------------------------------------------------

    QVBoxLayout* roleLayout = nullptr;

    auto* roleCard = createSection(
        content,
        roleLayout);

    roleLayout->addWidget(
        createSectionTitle(
            "Role and invitation",
            "Select the administrator role and invitation expiration period.",
            roleCard)->parentWidget());

    auto* roleForm = new QFormLayout;
    roleForm->setContentsMargins(0, 4, 0, 0);
    roleForm->setHorizontalSpacing(18);
    roleForm->setVerticalSpacing(12);
    roleForm->setFieldGrowthPolicy(
        QFormLayout::ExpandingFieldsGrow);
    roleForm->setLabelAlignment(Qt::AlignLeft | Qt::AlignVCenter);

    auto* roleBox = new QComboBox(roleCard);
    auto* expiryBox = new QComboBox(roleCard);

    roleBox->setMinimumHeight(40);
    expiryBox->setMinimumHeight(40);

    const char* const roles[][2] =
        {
            {"Super Administrator", "super_admin"},
            {"Infrastructure Administrator", "infrastructure_admin"},
            {"Security Administrator", "security_admin"},
            {"OT Administrator", "ot_admin"},
            {"Operator", "operator"},
            {"Viewer", "viewer"},
            {"Auditor", "auditor"},
            {"Maintenance / Support", "maintenance_support"}
        };

    for (const auto& role : roles)
    {
        roleBox->addItem(
            QString::fromLatin1(role[0]),
            QString::fromLatin1(role[1]));
    }

    fillExpiryBox(expiryBox);

    configureField(roleForm, "Administrator role", roleBox);
    configureField(roleForm, "Invitation validity", expiryBox);

    roleLayout->addLayout(roleForm);

    contentLayout->addWidget(roleCard);

    // ------------------------------------------------------------
    // Access permissions
    // ------------------------------------------------------------

    QVBoxLayout* accessLayout = nullptr;

    auto* accessCard = createSection(
        content,
        accessLayout);

    accessLayout->addWidget(
        createSectionTitle(
            "Infrastructure access",
            "Choose which infrastructure objects this administrator can access.",
            accessCard)->parentWidget());

    auto* fullAccessBox = new QCheckBox(
        "Grant full infrastructure access",
        accessCard);

    fullAccessBox->setMinimumHeight(28);

    auto* fullAccessHint = new QLabel(
        "When enabled, the administrator receives access to all data centers, zones, groups and servers.",
        accessCard);

    fullAccessHint->setObjectName("hintLabel");
    fullAccessHint->setWordWrap(true);

    accessLayout->addWidget(fullAccessBox);
    accessLayout->addWidget(fullAccessHint);

    auto* treeCaption = new QLabel(
        "SELECTED INFRASTRUCTURE",
        accessCard);

    treeCaption->setObjectName("fieldLabel");

    accessLayout->addWidget(treeCaption);

    auto* tree = new QTreeWidget(accessCard);

    tree->setHeaderLabel(
        "Infrastructure hierarchy");

    tree->setMinimumHeight(300);
    tree->setMaximumHeight(440);

    buildAccessTree(
        tree,
        dataCenters,
        unassignedZones);

    accessLayout->addWidget(tree);

    auto* treeHint = new QLabel(
        "Selecting a parent object grants access to all objects inside it. "
        "You can also select individual zones, groups or servers.",
        accessCard);

    treeHint->setObjectName("hintLabel");
    treeHint->setWordWrap(true);

    accessLayout->addWidget(treeHint);

    contentLayout->addWidget(accessCard);

    contentLayout->addStretch(1);

    scroll->setWidget(content);
    rootLayout->addWidget(scroll, 1);

    // ------------------------------------------------------------
    // Access state
    // ------------------------------------------------------------

    bool forcedBySuperAdmin = false;

    auto updateTreeState = [fullAccessBox, tree]()
    {
        tree->setEnabled(!fullAccessBox->isChecked());
    };

    auto updateRoleState = [
                               roleBox,
                               fullAccessBox,
                               updateTreeState,
                               &forcedBySuperAdmin]()
    {
        const bool isSuperAdmin =
            roleBox->currentData().toString() == "super_admin";

        if (isSuperAdmin)
        {
            fullAccessBox->setChecked(true);
            forcedBySuperAdmin = true;
        }
        else if (forcedBySuperAdmin)
        {
            fullAccessBox->setChecked(false);
            forcedBySuperAdmin = false;
        }

        fullAccessBox->setEnabled(!isSuperAdmin);

        updateTreeState();
    };

    connect(
        fullAccessBox,
        &QCheckBox::toggled,
        &dialog,
        [updateTreeState]()
        {
            updateTreeState();
        });

    connect(
        roleBox,
        QOverload<int>::of(&QComboBox::currentIndexChanged),
        &dialog,
        [updateRoleState](int)
        {
            updateRoleState();
        });

    updateRoleState();

    // ------------------------------------------------------------
    // Footer
    // ------------------------------------------------------------

    auto* footer = new QFrame(&dialog);
    auto* footerLayout = new QHBoxLayout(footer);

    footerLayout->setContentsMargins(0, 12, 0, 0);
    footerLayout->setSpacing(10);

    auto* cancelButton = new QPushButton("Cancel", footer);
    auto* createButton = new QPushButton(
        "Create administrator",
        footer);

    createButton->setObjectName("primaryButton");
    createButton->setDefault(true);
    createButton->setMinimumWidth(190);

    footerLayout->addStretch(1);
    footerLayout->addWidget(cancelButton);
    footerLayout->addWidget(createButton);

    rootLayout->addWidget(footer);

    connect(
        cancelButton,
        &QPushButton::clicked,
        &dialog,
        &QDialog::reject);

    connect(
        createButton,
        &QPushButton::clicked,
        &dialog,
        &QDialog::accept);

    // ------------------------------------------------------------
    // Execute
    // ------------------------------------------------------------

    if (dialog.exec() != QDialog::Accepted)
        return;

    const QString firstName =
        firstNameEdit->text().trimmed();

    const QString lastName =
        lastNameEdit->text().trimmed();

    const QString username =
        usernameEdit->text().trimmed();

    const QString email =
        emailEdit->text().trimmed();

    if (firstName.isEmpty()
        || lastName.isEmpty()
        || username.isEmpty()
        || email.isEmpty())
    {
        QMessageBox::warning(
            dialogParent_,
            "Create administrator",
            "First name, last name, login and email are required.");

        return;
    }

    // ------------------------------------------------------------
    // Collect grants
    // ------------------------------------------------------------

    QJsonArray grants;

    if (fullAccessBox->isChecked())
    {
        grants.append(QJsonObject{
            {"scope"_s, "global"_s}
        });
    }
    else
    {
        for (int i = 0; i < tree->topLevelItemCount(); ++i)
            collectGrants(tree->topLevelItem(i), grants);

        if (grants.isEmpty())
        {
            QMessageBox::warning(
                dialogParent_,
                "Create administrator",
                "Select at least one data center, zone, group or server, "
                "or enable full access.");

            return;
        }
    }

    const QJsonObject payload
        {
            {"first_name"_s, firstName},
            {"last_name"_s, lastName},
            {"username"_s, username},
            {"email"_s, email},
            {"role_code"_s, roleBox->currentData().toString()},
            {"expires_in_minutes"_s, expiryValue(expiryBox)},
            {"access_grants"_s, grants}
        };

    const QString fullName =
        firstName + " " + lastName;

    const QString roleName =
        roleBox->currentText();

    QPointer<QWidget> parentWidget =
        dialogParent_;

    QPointer<AdministratorManager> self(this);

    infrastructure_->apiRequest(
        "POST"_s,
        "/api/v1/admin/invitations"_s,
        [self, parentWidget, fullName, roleName, username](
            const InfrastructureManager::ApiResult& result)
        {
            if (!result.ok)
            {
                QMessageBox::warning(
                    parentWidget,
                    "Administrator creation",
                    "Could not create administrator.\n\n"
                        + result.error);

                return;
            }

            const QJsonObject administrator =
                result.object.value("administrator"_s).toObject();

            const QString password =
                result.object.value("temporary_password"_s).toString();

            const QString link =
                result.object.value("invitation"_s)
                    .toObject()
                    .value("link"_s)
                    .toString();

            const QString serverLogin =
                administrator.value("username"_s).toString();

            QJsonObject credentials
                {
                    {"full_name"_s, fullName},
                    {
                        "login"_s,
                        serverLogin.isEmpty()
                            ? username
                            : serverLogin
                    },
                    {"role_name"_s, roleName}
                };

            QApplication::clipboard()->setText(link);

            if (self)
            {
                self->refreshAdministrators();

                self->showCredentialsDialog(
                    QStringLiteral("Администратор создан"),
                    credentials,
                    password,
                    link);
            }
        },
        payload);
}

// ====================================================================
// Credentials dialog
// ====================================================================

void AdministratorManager::showCredentialsDialog(
    const QString& heading,
    const QJsonObject& credentials,
    const QString& temporaryPassword,
    const QString& link)
{
    QDialog dialog(dialogParent_);

    dialog.setWindowTitle(heading);
    dialog.setMinimumSize(580, 500);
    dialog.resize(640, 560);

    applyAdministratorStyle(&dialog);

    auto* layout = new QVBoxLayout(&dialog);
    layout->setContentsMargins(24, 22, 24, 20);
    layout->setSpacing(15);

    auto* title = new QLabel(
        heading,
        &dialog);

    title->setObjectName("dialogTitle");

    auto* info = new QLabel(
        QStringLiteral("Передайте администратору ссылку и временный пароль. "
                       "Они показаны один раз: потом их можно только создать заново."),
        &dialog);

    info->setWordWrap(true);
    info->setObjectName("dialogSubtitle");

    auto* detailsCard = new QFrame(&dialog);
    detailsCard->setObjectName("sectionCard");

    auto* detailsLayout = new QVBoxLayout(detailsCard);
    detailsLayout->setContentsMargins(18, 16, 18, 16);

    auto* details = new QLabel(
        QStringLiteral(
            "Имя: %1\n"
            "Логин: %2\n"
            "Временный пароль: %3\n"
            "Роль: %4")
            .arg(
                credentials.value("full_name"_s).toString(),
                credentials.value("login"_s).toString(),
                temporaryPassword,
                credentials.value("role_name"_s).toString()),
        detailsCard);

    details->setTextInteractionFlags(
        Qt::TextSelectableByMouse);

    details->setWordWrap(true);

    detailsLayout->addWidget(details);

    auto* linkCaption = new QLabel(
        QStringLiteral("Ссылка приглашения"),
        &dialog);

    linkCaption->setObjectName("sectionTitle");

    auto* linkHint = new QLabel(
        QStringLiteral("Одноразовая: работает до регистрации или до конца срока. Уже скопирована в буфер обмена."),
        &dialog);

    linkHint->setObjectName("hintLabel");

    auto* linkEdit = new QPlainTextEdit(link, &dialog);
    linkEdit->setReadOnly(true);
    linkEdit->setLineWrapMode(QPlainTextEdit::WidgetWidth);
    linkEdit->setMinimumHeight(100);

    auto* copyButton = new QPushButton(
        QStringLiteral("Скопировать ссылку"),
        &dialog);

    copyButton->setObjectName("primaryButton");

    auto* closeButton = new QPushButton(
        QStringLiteral("Закрыть"),
        &dialog);

    auto* footer = new QHBoxLayout;
    footer->addStretch(1);
    footer->addWidget(copyButton);
    footer->addWidget(closeButton);

    layout->addWidget(title);
    layout->addWidget(info);
    layout->addWidget(detailsCard);
    layout->addWidget(linkCaption);
    layout->addWidget(linkHint);
    layout->addWidget(linkEdit, 1);
    layout->addLayout(footer);

    connect(
        copyButton,
        &QPushButton::clicked,
        &dialog,
        [linkEdit]()
        {
            QApplication::clipboard()->setText(
                linkEdit->toPlainText());
        });

    connect(
        closeButton,
        &QPushButton::clicked,
        &dialog,
        &QDialog::accept);

    dialog.exec();
}

// ====================================================================
// Administrator list
// ====================================================================

QWidget* AdministratorManager::createView(QWidget* parent)
{
    view_ = new AdministratorsView(parent);

    connect(view_, &AdministratorsView::createRequested,
            this, &AdministratorManager::createAdministrator);
    connect(view_, &AdministratorsView::refreshRequested,
            this, &AdministratorManager::refreshAdministrators);
    connect(view_, &AdministratorsView::detailsRequested,
            this, &AdministratorManager::showDetails);
    connect(view_, &AdministratorsView::invitationRequested,
            this, &AdministratorManager::recreateInvitation);

    return view_;  // it asks for the list when it is shown
}

void AdministratorManager::refreshAdministrators()
{
    if (view_ && !view_->isLoaded())
        view_->showStatus(QStringLiteral("Загрузка администраторов..."));

    QPointer<AdministratorManager> self(this);

    infrastructure_->apiRequest(
        "GET"_s,
        "/api/v1/admin/administrators"_s,
        [self](const InfrastructureManager::ApiResult& result)
        {
            if (!self || !self->view_)
                return;

            if (result.ok)
                self->view_->showAdministrators(
                    result.object.value("administrators"_s).toArray());
            else if (result.statusCode == 403)
                self->view_->showDenied(
                    QStringLiteral("Эта страница доступна только главному администратору (Super Administrator)."));
            else
                self->view_->showStatus(
                    QStringLiteral("Не удалось загрузить администраторов: ") + result.error, true);
        },
        QJsonObject());
}

// ====================================================================
// New invitation link
// ====================================================================

void AdministratorManager::recreateInvitation(const QString& publicId)
{
    QDialog dialog(dialogParent_);
    dialog.setWindowTitle(QStringLiteral("Пересоздать ссылку"));
    dialog.setMinimumWidth(460);

    auto* layout = new QVBoxLayout(&dialog);
    layout->setContentsMargins(24, 22, 24, 20);
    layout->setSpacing(14);

    auto* info = new QLabel(
        QStringLiteral("Будут созданы новая ссылка и новый временный пароль. "
                       "Прежние ссылка и пароль сразу перестанут работать."),
        &dialog);
    info->setWordWrap(true);
    layout->addWidget(info);

    auto* form = new QFormLayout;
    auto* expiryBox = new QComboBox(&dialog);
    fillExpiryBox(expiryBox);
    form->addRow(QStringLiteral("Срок действия"), expiryBox);
    layout->addLayout(form);

    auto* buttons = new QDialogButtonBox(&dialog);
    auto* create = buttons->addButton(QStringLiteral("Создать ссылку"), QDialogButtonBox::AcceptRole);
    create->setObjectName("primaryButton");
    buttons->addButton(QStringLiteral("Отмена"), QDialogButtonBox::RejectRole);
    connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    layout->addWidget(buttons);
    applyAdministratorStyle(&dialog);

    if (dialog.exec() != QDialog::Accepted)
        return;

    QPointer<AdministratorManager> self(this);
    infrastructure_->apiRequest(
        "POST"_s,
        "/api/v1/admin/administrators/"_s + publicId + "/invitation"_s,
        [self](const InfrastructureManager::ApiResult& result)
        {
            if (!self)
                return;
            self->refreshAdministrators();

            if (!result.ok)
            {
                const QString reason =
                    result.statusCode == 409
                        ? QStringLiteral("Администратор уже зарегистрировался или его учётная запись отключена.")
                        : result.error;
                QMessageBox::warning(
                    self->dialogParent_,
                    QStringLiteral("Пересоздать ссылку"),
                    QStringLiteral("Не удалось создать новую ссылку.\n\n") + reason);
                return;
            }

            const QJsonObject administrator = result.object.value("administrator"_s).toObject();
            const QString link =
                result.object.value("invitation"_s).toObject().value("link"_s).toString();
            const QString name =
                administrator.value("first_name"_s).toString() + " "
                + administrator.value("last_name"_s).toString();

            QApplication::clipboard()->setText(link);
            self->showCredentialsDialog(
                QStringLiteral("Новая ссылка создана"),
                {
                    {"full_name"_s, name.trimmed()},
                    {"login"_s, administrator.value("username"_s)},
                    {"role_name"_s, administrator.value("role_name"_s)}
                },
                result.object.value("temporary_password"_s).toString(),
                link);
        },
        QJsonObject{{"expires_in_minutes"_s, expiryValue(expiryBox)}});
}

// ====================================================================
// Administrator details
// ====================================================================

void AdministratorManager::showDetails(
    const QString& publicId)
{
    QPointer<AdministratorManager> self(this);
    QPointer<QWidget> parentWidget = dialogParent_;

    infrastructure_->apiRequest(
        "GET"_s,
        "/api/v1/admin/administrators/"_s + publicId,
        [self, parentWidget](
            const InfrastructureManager::ApiResult& result)
        {
            if (!self)
                return;

            if (!result.ok)
            {
                QMessageBox::warning(
                    parentWidget,
                    "Administrator",
                    "Could not load administrator.\n\n"
                        + result.error);

                return;
            }

            const QJsonObject admin =
                result.object.value("administrator"_s).toObject();

            self->infrastructure_->apiRequest(
                "GET"_s,
                "/api/v1/admin/access-tree"_s,
                [self, parentWidget, admin](
                    const InfrastructureManager::ApiResult& treeResult)
                {
                    if (!self)
                        return;

                    if (!treeResult.ok)
                    {
                        QMessageBox::warning(
                            parentWidget,
                            "Administrator",
                            "Could not load infrastructure.\n\n"
                                + treeResult.error);

                        return;
                    }

                    self->showDetailDialog(
                        admin,
                        treeResult.object.value("data_centers"_s).toArray(),
                        treeResult.object.value("unassigned_zones"_s).toArray());
                },
                QJsonObject());
        },
        QJsonObject());
}

void AdministratorManager::showDetailDialog(
    const QJsonObject& administrator,
    const QJsonArray& dataCenters,
    const QJsonArray& unassignedZones)
{
    QDialog dialog(dialogParent_);

    dialog.setWindowTitle("Administrator details");
    dialog.setMinimumSize(620, 700);
    dialog.resize(700, 780);

    applyAdministratorStyle(&dialog);

    auto* root = new QVBoxLayout(&dialog);
    root->setContentsMargins(24, 22, 24, 20);
    root->setSpacing(14);

    auto* title = new QLabel(
        "Administrator details",
        &dialog);

    title->setObjectName("dialogTitle");

    auto* subtitle = new QLabel(
        "Account information and assigned infrastructure permissions.",
        &dialog);

    subtitle->setObjectName("dialogSubtitle");
    subtitle->setWordWrap(true);

    root->addWidget(title);
    root->addWidget(subtitle);

    auto* scroll = new QScrollArea(&dialog);
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);

    auto* content = new QWidget(scroll);
    auto* contentLayout = new QVBoxLayout(content);

    contentLayout->setContentsMargins(1, 1, 8, 1);
    contentLayout->setSpacing(14);

    // ------------------------------------------------------------
    // Account information
    // ------------------------------------------------------------

    QVBoxLayout* accountLayout = nullptr;

    auto* accountCard = createSection(
        content,
        accountLayout);

    accountLayout->addWidget(
        createSectionTitle(
            "Account information",
            "Administrator identity and account status.",
            accountCard)->parentWidget());

    auto* form = new QFormLayout;
    form->setContentsMargins(0, 5, 0, 0);
    form->setHorizontalSpacing(18);
    form->setVerticalSpacing(11);

    auto field = [&](const char* key)
    {
        auto* label = new QLabel(
            administrator.value(QLatin1String(key)).toString(),
            accountCard);

        label->setTextInteractionFlags(
            Qt::TextSelectableByMouse);

        label->setWordWrap(true);

        return label;
    };

    const QString publicId =
        administrator.value("public_id"_s).toString();

    const QString fullName =
        (administrator.value("first_name"_s).toString()
         + " "
         + administrator.value("last_name"_s).toString()).trimmed();

    const bool isSuperAdmin =
        administrator.value("role"_s).toString() == "super_admin";

    auto* nameValue = new QLabel(fullName, accountCard);
    nameValue->setTextInteractionFlags(Qt::TextSelectableByMouse);

    configureField(form, "Name", nameValue);
    configureField(form, "ID", field("public_id"));
    configureField(form, "Username", field("username"));
    configureField(form, "Email", field("email"));
    configureField(form, "Role", field("role"));

    auto* statusLabel = field("status");
    statusLabel->setObjectName("statusLabel");

    statusLabel->setStyleSheet(
        "font-weight: 700; color: "
        + statusColor(administrator.value("status"_s).toString())
        + ";");

    configureField(form, "Status", statusLabel);

    const QString registration = AdministratorsView::registrationText(administrator);
    if (!registration.isEmpty())
    {
        auto* registrationLabel = new QLabel(registration, accountCard);
        registrationLabel->setWordWrap(true);
        configureField(form, "Registration", registrationLabel);
    }

    accountLayout->addLayout(form);
    contentLayout->addWidget(accountCard);

    // ------------------------------------------------------------
    // Access permissions
    // ------------------------------------------------------------

    QVBoxLayout* accessLayout = nullptr;

    auto* accessCard = createSection(
        content,
        accessLayout);

    accessLayout->addWidget(
        createSectionTitle(
            "Infrastructure permissions",
            "Infrastructure objects currently available to this administrator.",
            accessCard)->parentWidget());

    const QJsonArray grants =
        administrator.value("access_grants"_s).toArray();

    bool fullAccess = false;

    auto* tree = new QTreeWidget(accessCard);
    tree->setHeaderLabel("Accessible infrastructure");
    tree->setMinimumHeight(300);
    tree->setMaximumHeight(420);

    buildAccessTree(
        tree,
        dataCenters,
        unassignedZones);

    for (const QJsonValue& value : grants)
    {
        const QJsonObject grant = value.toObject();

        const QString scope =
            grant.value("scope"_s).toString();

        if (scope == "global")
        {
            fullAccess = true;
            break;
        }

        const QString targetId =
            grant.value("target_id"_s).toString();

        for (QTreeWidgetItemIterator it(tree); *it; ++it)
        {
            if ((*it)->data(0, ScopeRole).toString() == scope
                && (*it)->data(0, PublicIdRole).toString() == targetId)
            {
                (*it)->setCheckState(0, Qt::Checked);
            }
        }
    }

    if (fullAccess)
    {
        for (int i = 0; i < tree->topLevelItemCount(); ++i)
        {
            QTreeWidgetItem* top =
                tree->topLevelItem(i);

            if (!top->data(0, ScopeRole).toString().isEmpty())
            {
                top->setCheckState(0, Qt::Checked);
                continue;
            }

            for (int j = 0; j < top->childCount(); ++j)
                top->child(j)->setCheckState(0, Qt::Checked);
        }
    }

    bool anyAccess = false;

    for (int i = 0; i < tree->topLevelItemCount(); ++i)
        anyAccess = pruneUnchecked(tree->topLevelItem(i)) || anyAccess;

    makeReadOnly(tree);

    if (fullAccess)
    {
        auto* accessInfo = new QLabel(
            "Full access: all data centers, zones, groups and servers.",
            accessCard);

        accessInfo->setWordWrap(true);
        accessInfo->setStyleSheet(
            "color: #2F7D57; font-weight: 700;");

        accessLayout->addWidget(accessInfo);
    }
    else if (!anyAccess)
    {
        auto* accessInfo = new QLabel(
            "No access granted.",
            accessCard);

        accessInfo->setWordWrap(true);
        accessInfo->setStyleSheet(
            "color: #B5473C; font-weight: 700;");

        accessLayout->addWidget(accessInfo);
    }

    accessLayout->addWidget(tree);

    contentLayout->addWidget(accessCard);
    contentLayout->addStretch(1);

    scroll->setWidget(content);
    root->addWidget(scroll, 1);

    // ------------------------------------------------------------
    // Buttons
    // ------------------------------------------------------------

    auto* footer = new QHBoxLayout;

    auto* editButton = new QPushButton(
        "Edit access",
        &dialog);

    auto* deleteButton = new QPushButton(
        "Delete administrator",
        &dialog);

    deleteButton->setObjectName("dangerButton");

    auto* sessionsButton = new QPushButton(
        "Sessions",
        &dialog);

    connect(sessionsButton, &QPushButton::clicked, &dialog,
            [this, publicId, fullName, &dialog]()
            {
                SessionsView::open(
                    infrastructure_->api(),
                    "/api/v1/admin/administrators/"_s + publicId + "/sessions"_s,
                    "Сеансы: "_s + fullName, &dialog);
            });

    auto* closeButton = new QPushButton(
        "Close",
        &dialog);

    editButton->setEnabled(!isSuperAdmin);

    if (isSuperAdmin)
    {
        editButton->setToolTip(
            "Super Administrator always has full access.");
    }

    footer->addWidget(deleteButton);
    footer->addStretch(1);
    footer->addWidget(sessionsButton);
    footer->addWidget(editButton);
    footer->addWidget(closeButton);

    root->addLayout(footer);

    connect(
        closeButton,
        &QPushButton::clicked,
        &dialog,
        &QDialog::reject);

    QPointer<AdministratorManager> self(this);
    QPointer<QWidget> parentWidget = dialogParent_;
    QPointer<QDialog> detailsDialog(&dialog);

    // ------------------------------------------------------------
    // Edit access
    // ------------------------------------------------------------

    connect(
        editButton,
        &QPushButton::clicked,
        &dialog,
        [self,
         parentWidget,
         detailsDialog,
         administrator,
         dataCenters,
         unassignedZones,
         publicId]()
        {
            if (!self || !detailsDialog)
                return;

            QJsonArray newGrants;

            if (!self->showAccessDialog(
                    administrator,
                    dataCenters,
                    unassignedZones,
                    newGrants))
            {
                return;
            }

            const QJsonObject payload
                {
                    {"access_grants"_s, newGrants}
                };

            self->infrastructure_->apiRequest(
                "POST"_s,
                "/api/v1/admin/administrators/"_s
                    + publicId
                    + "/access"_s,
                [self, parentWidget, detailsDialog](
                    const InfrastructureManager::ApiResult& result)
                {
                    if (!result.ok)
                    {
                        QMessageBox::warning(
                            parentWidget,
                            "Edit access",
                            "Could not update access.\n\n"
                                + result.error);

                        return;
                    }

                    if (self)
                        self->refreshAdministrators();

                    if (detailsDialog)
                        detailsDialog->done(QDialog::Accepted);

                    QMessageBox::information(
                        parentWidget,
                        "Edit access",
                        "Access updated.");
                },
                payload);
        });

    // ------------------------------------------------------------
    // Delete administrator
    // ------------------------------------------------------------

    connect(
        deleteButton,
        &QPushButton::clicked,
        &dialog,
        [self,
         parentWidget,
         detailsDialog,
         publicId,
         fullName]()
        {
            if (!self || !detailsDialog)
                return;

            const auto answer = QMessageBox::question(
                parentWidget,
                "Delete administrator",
                "Delete administrator \"" + fullName + "\"?\n\n"
                                                       "Their access will be removed and active sessions revoked. "
                                                       "The login and email will become available again.",
                QMessageBox::Yes | QMessageBox::No,
                QMessageBox::No);

            if (answer != QMessageBox::Yes)
                return;

            self->infrastructure_->apiRequest(
                "POST"_s,
                "/api/v1/admin/administrators/"_s
                    + publicId
                    + "/delete"_s,
                [self, parentWidget, detailsDialog](
                    const InfrastructureManager::ApiResult& result)
                {
                    if (!result.ok)
                    {
                        QMessageBox::warning(
                            parentWidget,
                            "Delete administrator",
                            "Could not delete administrator.\n\n"
                                + result.error);

                        return;
                    }

                    if (self)
                        self->refreshAdministrators();

                    if (detailsDialog)
                        detailsDialog->done(QDialog::Accepted);

                    QMessageBox::information(
                        parentWidget,
                        "Delete administrator",
                        "Administrator deleted.");
                },
                QJsonObject());
        });

    dialog.exec();
}

// ====================================================================
// Access editing
// ====================================================================

bool AdministratorManager::showAccessDialog(
    const QJsonObject& administrator,
    const QJsonArray& dataCenters,
    const QJsonArray& unassignedZones,
    QJsonArray& grants)
{
    QDialog dialog(dialogParent_);

    dialog.setWindowTitle("Edit access");
    dialog.setMinimumSize(650, 700);
    dialog.resize(720, 780);

    applyAdministratorStyle(&dialog);

    auto* root = new QVBoxLayout(&dialog);
    root->setContentsMargins(24, 22, 24, 20);
    root->setSpacing(14);

    auto* title = new QLabel(
        "Edit infrastructure access",
        &dialog);

    title->setObjectName("dialogTitle");

    const QString fullName =
        (administrator.value("first_name"_s).toString()
         + " "
         + administrator.value("last_name"_s).toString()).trimmed();

    auto* caption = new QLabel(
        "Configure access permissions for "
            + fullName
            + " ("
            + administrator.value("username"_s).toString()
            + ").",
        &dialog);

    caption->setObjectName("dialogSubtitle");
    caption->setWordWrap(true);

    root->addWidget(title);
    root->addWidget(caption);

    // ------------------------------------------------------------
    // Access card
    // ------------------------------------------------------------

    QVBoxLayout* accessLayout = nullptr;

    auto* accessCard = createSection(
        &dialog,
        accessLayout);

    accessLayout->addWidget(
        createSectionTitle(
            "Access permissions",
            "Select the infrastructure objects this administrator can manage.",
            accessCard)->parentWidget());

    auto* fullAccessBox = new QCheckBox(
        "Grant full access",
        accessCard);

    auto* fullAccessHint = new QLabel(
        "Full access includes every data center, zone, group and server.",
        accessCard);

    fullAccessHint->setObjectName("hintLabel");
    fullAccessHint->setWordWrap(true);

    accessLayout->addWidget(fullAccessBox);
    accessLayout->addWidget(fullAccessHint);

    auto* treeCaption = new QLabel(
        "INFRASTRUCTURE HIERARCHY",
        accessCard);

    treeCaption->setObjectName("fieldLabel");

    accessLayout->addWidget(treeCaption);

    auto* tree = new QTreeWidget(accessCard);

    tree->setHeaderLabel("Infrastructure objects");
    tree->setMinimumHeight(380);

    buildAccessTree(
        tree,
        dataCenters,
        unassignedZones);

    // ------------------------------------------------------------
    // Existing grants
    // ------------------------------------------------------------

    bool hasGlobal = false;

    for (const QJsonValue& value :
         administrator.value("access_grants"_s).toArray())
    {
        const QJsonObject grant = value.toObject();

        const QString scope =
            grant.value("scope"_s).toString();

        if (scope == "global")
        {
            hasGlobal = true;
            break;
        }

        const QString targetId =
            grant.value("target_id"_s).toString();

        for (QTreeWidgetItemIterator it(tree); *it; ++it)
        {
            if ((*it)->data(0, ScopeRole).toString() == scope
                && (*it)->data(0, PublicIdRole).toString() == targetId)
            {
                (*it)->setCheckState(0, Qt::Checked);
            }
        }
    }

    fullAccessBox->setChecked(hasGlobal);
    tree->setEnabled(!hasGlobal);

    connect(
        fullAccessBox,
        &QCheckBox::toggled,
        &dialog,
        [tree](bool checked)
        {
            tree->setEnabled(!checked);
        });

    accessLayout->addWidget(tree);

    auto* treeHint = new QLabel(
        "A checked parent object grants access to all its children.",
        accessCard);

    treeHint->setObjectName("hintLabel");
    treeHint->setWordWrap(true);

    accessLayout->addWidget(treeHint);

    root->addWidget(accessCard, 1);

    // ------------------------------------------------------------
    // Footer
    // ------------------------------------------------------------

    auto* footer = new QHBoxLayout;

    auto* cancelButton = new QPushButton(
        "Cancel",
        &dialog);

    auto* saveButton = new QPushButton(
        "Save permissions",
        &dialog);

    saveButton->setObjectName("primaryButton");
    saveButton->setDefault(true);
    saveButton->setMinimumWidth(170);

    footer->addStretch(1);
    footer->addWidget(cancelButton);
    footer->addWidget(saveButton);

    root->addLayout(footer);

    connect(
        cancelButton,
        &QPushButton::clicked,
        &dialog,
        &QDialog::reject);

    connect(
        saveButton,
        &QPushButton::clicked,
        &dialog,
        &QDialog::accept);

    if (dialog.exec() != QDialog::Accepted)
        return false;

    // ------------------------------------------------------------
    // Collect grants
    // ------------------------------------------------------------

    QJsonArray collected;

    if (fullAccessBox->isChecked())
    {
        collected.append(QJsonObject{
            {"scope"_s, "global"_s}
        });
    }
    else
    {
        for (int i = 0; i < tree->topLevelItemCount(); ++i)
            collectGrants(tree->topLevelItem(i), collected);

        if (collected.isEmpty())
        {
            QMessageBox::warning(
                dialogParent_,
                "Edit access",
                "Select at least one data center, zone, group or server, "
                "or enable full access.");

            return false;
        }
    }

    grants = collected;
    return true;
}
