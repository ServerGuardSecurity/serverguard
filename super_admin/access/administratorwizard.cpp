#include "administratorwizard.h"

#include "super_admin/workspace/workparts.h"

#include "common/uistrings.h"
#include "common/workspace.h"

#include <QApplication>
#include <algorithm>
#include <QClipboard>
#include <QComboBox>
#include <QDateTimeEdit>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QHeaderView>
#include <QJsonArray>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QRegularExpression>
#include <QTreeWidget>
#include <QVBoxLayout>
#include <QWizardPage>

using namespace WorkParts;

namespace
{

QJsonArray grantsOf(const QList<ScopeTree::Node>& nodes)
{
    QJsonArray grants;
    for (const ScopeTree::Node& node : nodes)
        grants.append(QJsonObject{{"scope"_s, node.scope}, {"target_id"_s, node.publicId}});
    return grants;
}

QString isoOf(const QDateTime& moment)
{
    return moment.toOffsetFromUtc(moment.offsetFromUtc()).toString(Qt::ISODate);
}

// A page that lets the wizard go on only when the check says so.
class CheckedPage : public QWizardPage
{
public:
    std::function<bool()> ready;
    std::function<void()> entered;
    bool isComplete() const override { return !ready || ready(); }
    void initializePage() override
    {
        if (entered)
            entered();
    }
    void changed() { emit completeChanged(); }
};

}

QJsonObject AdministratorWizard::Data::toJson() const
{
    QJsonObject body{{"first_name"_s, firstName.trimmed()}, {"last_name"_s, lastName.trimmed()},
                     {"username"_s, username.trimmed()}, {"email"_s, email.trimmed()},
                     {"role_reason"_s, reason.trimmed()}};
    body.insert("expires_in_minutes"_s, invitationMinutes > 0 ? QJsonValue(invitationMinutes) : QJsonValue());
    if (!roles.isEmpty())
    {
        const RoleChoice& main = roles.first();
        body.insert("role_code"_s, main.code);
        // A Super Administrator has everything and is made by a protected operation
        // asked for after the account: no access, end or other role is sent.
        if (main.code == "super_admin"_s)
            return body;
        body.insert("access_grants"_s, grantsOf(main.access));
        if (main.expiresAt.isValid())
            body.insert("role_expires_at"_s, isoOf(main.expiresAt));
        QJsonArray more;
        for (qsizetype index = 1; index < roles.size(); ++index)
        {
            const RoleChoice& role = roles.at(index);
            QJsonObject item{{"role_code"_s, role.code}, {"reason"_s, reason.trimmed()},
                             {"access_grants"_s, grantsOf(role.access)}};
            if (role.expiresAt.isValid())
                item.insert("expires_at"_s, isoOf(role.expiresAt));
            more.append(item);
        }
        if (!more.isEmpty())
            body.insert("additional_roles"_s, more);
    }
    QJsonArray exceptions;
    for (const ScopeTree::Node& node : denies)
        exceptions.append(QJsonObject{{"scope"_s, node.scope}, {"target_id"_s, node.publicId}});
    if (!exceptions.isEmpty())
        body.insert("denies"_s, exceptions);
    return body;
}

QStringList AdministratorWizard::Data::problems() const
{
    QStringList found;
    static const QRegularExpression login(QStringLiteral("^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$"));
    if (firstName.trimmed().isEmpty() || lastName.trimmed().isEmpty())
        found << QObject::tr("Enter the first and the last name.");
    if (!login.match(username.trimmed()).hasMatch())
        found << QObject::tr("The login is 3-64 letters, digits, dots, dashes or underscores.");
    if (!email.contains(u'@'))
        found << QObject::tr("Enter the email address.");
    if (roles.isEmpty())
        found << QObject::tr("Choose at least one role.");
    const bool super = std::any_of(roles.cbegin(), roles.cend(),
                                   [](const RoleChoice& role) { return role.code == "super_admin"_s; });
    if (super && (roles.size() > 1 || !denies.isEmpty()))
        found << QObject::tr("A Super Administrator gets no other role and no exceptions: the role gives everything.");
    for (const RoleChoice& role : roles)
        if (role.access.isEmpty() && role.code != "super_admin"_s)
            found << QObject::tr("Role %1 has no access yet.").arg(Workspace::roleName(role.code));
    if (reason.trimmed().isEmpty())
        found << QObject::tr("Say why the administrator gets these roles.");
    return found;
}

AdministratorWizard::AdministratorWizard(ApiClient* api, QWidget* parent) : QWizard(parent), api_(api)
{
    setWindowTitle(QObject::tr("New administrator"));
    setWizardStyle(QWizard::ModernStyle);
    resize(760, 620);

    // 1. The person
    auto* person = new CheckedPage;
    person->setTitle(QObject::tr("Who is it?"));
    auto* personForm = new QFormLayout(person);
    firstName_ = new QLineEdit(person);
    lastName_ = new QLineEdit(person);
    username_ = new QLineEdit(person);
    email_ = new QLineEdit(person);
    personForm->addRow(QObject::tr("First name"), firstName_);
    personForm->addRow(QObject::tr("Last name"), lastName_);
    personForm->addRow(QObject::tr("Login"), username_);
    personForm->addRow(QObject::tr("Email"), email_);
    person->ready = [this]()
    {
        return !firstName_->text().trimmed().isEmpty() && !lastName_->text().trimmed().isEmpty()
               && username_->text().trimmed().size() >= 3 && email_->text().contains(u'@');
    };
    for (QLineEdit* edit : {firstName_, lastName_, username_, email_})
        connect(edit, &QLineEdit::textChanged, person, [person]() { person->changed(); });
    addPage(person);

    // 2. Roles and their periods
    auto* rolePage = new CheckedPage;
    rolePage->setTitle(QObject::tr("Roles"));
    rolePage->setSubTitle(QObject::tr("Several roles never add up: every role acts only in its own access. "
                                      "Roles with a time limit need an end."));
    auto* roleLayout = new QVBoxLayout(rolePage);
    roles_ = new QTreeWidget(rolePage);
    roles_->setHeaderLabels({QObject::tr("Role"), QObject::tr("Ends")});
    roles_->header()->setSectionResizeMode(0, QHeaderView::Stretch);
    roleLayout->addWidget(roles_, 1);
    reason_ = new QLineEdit(rolePage);
    reason_->setPlaceholderText(QObject::tr("Why (stays in the history)"));
    roleLayout->addWidget(reason_);
    rolePage->ready = [this]()
    {
        bool any = false;
        for (int index = 0; index < roles_->topLevelItemCount(); ++index)
            any = any || roles_->topLevelItem(index)->checkState(0) == Qt::Checked;
        return any && !reason_->text().trimmed().isEmpty();
    };
    connect(roles_, &QTreeWidget::itemChanged, rolePage, [rolePage]() { rolePage->changed(); });
    connect(reason_, &QLineEdit::textChanged, rolePage, [rolePage]() { rolePage->changed(); });
    addPage(rolePage);

    // 3. Access of every role
    auto* accessPage = new CheckedPage;
    accessPage->setTitle(QObject::tr("Access of each role"));
    accessPage->setSubTitle(QObject::tr("Choose the objects for one role after the other. A checked node "
                                        "includes everything below it."));
    auto* accessLayout = new QVBoxLayout(accessPage);
    accessRole_ = new QComboBox(accessPage);
    access_ = new ScopeTree(accessPage);
    accessLayout->addWidget(accessRole_);
    accessLayout->addWidget(access_, 1);
    accessPage->entered = [this]()
    {
        collectRoles();
        QSignalBlocker blocker(accessRole_);
        accessRole_->clear();
        for (const RoleChoice& role : data_.roles)
            if (role.code != "super_admin"_s)  // has everything, nothing to choose
                accessRole_->addItem(Workspace::roleName(role.code), role.code);
        access_->setEnabled(accessRole_->count() > 0);
        accessShown_.clear();
        if (access_->topLevelItemCount() == 0)
            access_->fetch(api_, [this](bool, const QString&) { showAccessOf(accessRole_->currentData().toString()); });
        else
            showAccessOf(accessRole_->currentData().toString());
    };
    connect(accessRole_, &QComboBox::currentIndexChanged, this,
            [this]() { showAccessOf(accessRole_->currentData().toString()); });
    addPage(accessPage);

    // 4. Exceptions
    auto* denyPage = new CheckedPage;
    denyPage->setTitle(QObject::tr("Exceptions"));
    denyPage->setSubTitle(QObject::tr("Objects the administrator must not reach with any role, even inside the "
                                      "access above. Leave empty if there are none."));
    auto* denyLayout = new QVBoxLayout(denyPage);
    denies_ = new ScopeTree(denyPage);
    denyLayout->addWidget(denies_, 1);
    denyPage->entered = [this]()
    {
        saveAccessOfCurrentRole();
        if (denies_->topLevelItemCount() == 0)
            denies_->fetch(api_);
    };
    addPage(denyPage);

    // 5. A last look
    auto* reviewPage = new CheckedPage;
    reviewPage->setTitle(QObject::tr("Check and invite"));
    auto* reviewLayout = new QVBoxLayout(reviewPage);
    invitation_ = new QComboBox(reviewPage);
    invitation_->addItem(QObject::tr("The link works for 15 minutes"), 15);
    invitation_->addItem(QObject::tr("The link works for 1 hour"), 60);
    invitation_->addItem(QObject::tr("The link works for 1 day"), 1440);
    review_ = new QPlainTextEdit(reviewPage);
    review_->setReadOnly(true);
    status_ = statusLine(reviewPage);
    reviewLayout->addWidget(invitation_);
    reviewLayout->addWidget(review_, 1);
    reviewLayout->addWidget(status_);
    reviewPage->entered = [this]()
    {
        data_.denies = denies_->checkedNodes();
        showReview();
    };
    reviewPage->setFinalPage(true);
    addPage(reviewPage);

    setButtonText(QWizard::FinishButton, QObject::tr("Create and invite"));
    loadRoles();
}

void AdministratorWizard::loadRoles()
{
    QPointer<AdministratorWizard> self(this);
    api_->request("GET", "/api/v1/admin/roles"_s, [self](const ApiClient::Response& response)
                  {
                      if (!self || !response.ok)
                          return;
                      for (const auto& value : response.object.value("roles"_s).toArray())
                      {
                          const QJsonObject role = value.toObject();
                          const QString code = role.value("code"_s).toString();
                          // The Super Administrator too: the account is made without access, and
                          // after the registration the protected operation administrator.promote_super.
                          self->catalog_.insert(code, role);
                          const bool system = role.value("system"_s).toBool(true);
                          auto* item = new QTreeWidgetItem(
                              {system ? Workspace::roleName(code) : role.value("name"_s).toString()});
                          item->setData(0, Qt::UserRole, code);
                          item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
                          item->setCheckState(0, Qt::Unchecked);
                          self->roles_->addTopLevelItem(item);
                          auto* end = new QDateTimeEdit(QDateTime::currentDateTime().addDays(
                                                            qMax(1, role.value("max_days"_s).toInt(30))), self->roles_);
                          end->setCalendarPopup(true);
                          end->setEnabled(role.value("max_days"_s).toInt() > 0);
                          end->setToolTip(role.value("max_days"_s).toInt() > 0
                                              ? QObject::tr("This role must end within %n day(s).", nullptr,
                                                            role.value("max_days"_s).toInt())
                                              : QObject::tr("No end"));
                          self->roles_->setItemWidget(item, 1, end);
                      }
                  });
}

void AdministratorWizard::collectRoles()
{
    QList<RoleChoice> chosen;
    for (int index = 0; index < roles_->topLevelItemCount(); ++index)
    {
        QTreeWidgetItem* item = roles_->topLevelItem(index);
        if (item->checkState(0) != Qt::Checked)
            continue;
        RoleChoice role;
        role.code = item->data(0, Qt::UserRole).toString();
        auto* end = qobject_cast<QDateTimeEdit*>(roles_->itemWidget(item, 1));
        if (end && end->isEnabled())
            role.expiresAt = end->dateTime();
        role.access = accessByRole_.value(role.code);
        chosen << role;
    }
    data_.roles = chosen;
    data_.reason = reason_->text();
}

void AdministratorWizard::saveAccessOfCurrentRole()
{
    if (accessShown_.isEmpty())
        return;
    accessByRole_.insert(accessShown_, access_->checkedNodes());
    for (RoleChoice& role : data_.roles)
        if (role.code == accessShown_)
            role.access = accessByRole_.value(role.code);
}

void AdministratorWizard::showAccessOf(const QString& code)
{
    saveAccessOfCurrentRole();
    accessShown_ = code;
    access_->setChecked(accessByRole_.value(code));
}

void AdministratorWizard::showReview()
{
    data_.firstName = firstName_->text();
    data_.lastName = lastName_->text();
    data_.username = username_->text();
    data_.email = email_->text();
    data_.invitationMinutes = invitation_->currentData().toInt();
    QStringList lines;
    lines << QObject::tr("%1 %2, login %3, %4").arg(data_.firstName, data_.lastName, data_.username, data_.email);
    for (const RoleChoice& role : data_.roles)
    {
        QStringList names;
        for (const ScopeTree::Node& node : role.access)
            names << node.name + " ("_s + ScopeTree::scopeName(node.scope) + u')';
        lines << QString() << Workspace::roleName(role.code)
                  + (role.expiresAt.isValid() ? QObject::tr(", until %1").arg(role.expiresAt.toString("dd.MM.yyyy HH:mm"_s))
                                              : QString())
              << QObject::tr("  access: %1").arg(names.isEmpty() ? QObject::tr("none") : names.join(", "_s));
    }
    if (!data_.denies.isEmpty())
    {
        QStringList names;
        for (const ScopeTree::Node& node : data_.denies)
            names << node.name;
        lines << QString() << QObject::tr("Exceptions (no role reaches them): %1").arg(names.join(", "_s));
    }
    const QStringList problems = data_.problems();
    if (!problems.isEmpty())
        lines << QString() << QObject::tr("Before inviting:") << problems;
    review_->setPlainText(lines.join(u'\n'));
}

bool AdministratorWizard::submit()
{
    showReview();
    const QStringList problems = data_.problems();
    if (!problems.isEmpty())
    {
        showStatus(status_, problems.first(), true);
        return false;
    }
    QPointer<AdministratorWizard> self(this);
    button(QWizard::FinishButton)->setEnabled(false);
    api_->request("POST", "/api/v1/admin/invitations"_s, [self](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      self->button(QWizard::FinishButton)->setEnabled(true);
                      if (!response.ok)
                      {
                          showRefusal(self->status_, response);
                          return;
                      }
                      self->submitted_ = true;
                      self->showResult(response.object);
                      // The Super Administrator role itself is the protected operation
                      // administrator.promote_super, possible once the person has registered.
                      if (response.object.value("promotion_required"_s).toBool())
                          QMessageBox::information(
                              self->parentWidget(), QObject::tr("Super Administrator"),
                              QObject::tr("%1 is created without any access. When the person has registered, make them a Super "
                            "Administrator: open the administrator in Access and press \u00ab%2\u00bb. It needs your "
                            "security key, a second Super Administrator and 24 hours of waiting.")
                                  .arg(self->data_.firstName.trimmed() + u' ' + self->data_.lastName.trimmed(),
                                       QObject::tr("Make Super Administrator")));
                      if (self)
                          self->accept();
                  },
                  data_.toJson());
    return false;  // closed by the answer
}

void AdministratorWizard::showResult(const QJsonObject& answer)
{
    const QString link = answer.value("invitation"_s).toObject().value("link"_s).toString();
    const QString password = answer.value("temporary_password"_s).toString();
    QDialog dialog(parentWidget());
    dialog.setWindowTitle(QObject::tr("Invitation"));
    auto* layout = new QVBoxLayout(&dialog);
    auto* text = new QLabel(QObject::tr("Give the link and the temporary password to %1 by two different ways. "
                                        "They are shown only now.").arg(data_.username),
                            &dialog);
    text->setWordWrap(true);
    layout->addWidget(text);
    auto* form = new QFormLayout;
    auto* linkEdit = new QLineEdit(link, &dialog);
    linkEdit->setReadOnly(true);
    auto* passwordEdit = new QLineEdit(password, &dialog);
    passwordEdit->setReadOnly(true);
    form->addRow(QObject::tr("Link"), linkEdit);
    form->addRow(QObject::tr("Temporary password"), passwordEdit);
    layout->addLayout(form);
    auto* box = new QDialogButtonBox(QDialogButtonBox::Close, &dialog);
    auto* copyLink = box->addButton(QObject::tr("Copy link"), QDialogButtonBox::ActionRole);
    connect(copyLink, &QPushButton::clicked, &dialog, [link]() { QApplication::clipboard()->setText(link); });
    connect(box, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    layout->addWidget(box);
    dialog.exec();
}

// Finish sends the invitation first; the answer closes the wizard.
bool AdministratorWizard::validateCurrentPage()
{
    if (nextId() == -1 && !submitted_)
        return submit();
    return QWizard::validateCurrentPage();
}
