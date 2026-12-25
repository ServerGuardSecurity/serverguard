#include "emailsettingsview.h"

#include <QComboBox>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QObject>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QScrollArea>
#include <QSignalBlocker>
#include <QSpinBox>
#include <QVBoxLayout>

#include <iterator>

namespace
{

const QString kPath = QStringLiteral("/api/v1/admin/mail");
constexpr int kStartTlsPort = 587;
constexpr int kSslPort = 465;

// Services whose settings are known. The last entry of the list is any other.
struct Service
{
    const char *name;
    const char *host;
    const char *help;
};

const Service kServices[] = {
    {"Gmail", "smtp.gmail.com",
     QT_TRANSLATE_NOOP("QObject",
         "<ol><li>Use or create a Gmail mailbox for the company.</li>"
         "<li>Turn on 2-Step Verification: <a href=\"https://myaccount.google.com/security\">"
         "myaccount.google.com/security</a>.</li>"
         "<li>Create an app password: <a href=\"https://myaccount.google.com/apppasswords\">"
         "myaccount.google.com/apppasswords</a>. Google shows 16 letters once.</li>"
         "<li>Sender address and SMTP login: the full address of this mailbox.</li>"
         "<li>Paste the 16 letters into “Application password”. The usual password of the mailbox does not work."
         "</li></ol>")},
    {"Yandex", "smtp.yandex.ru",
     QT_TRANSLATE_NOOP("QObject",
         "<ol><li>In Yandex Mail open Settings → Mail programs and allow access for mail programs "
         "with app passwords.</li>"
         "<li>Create an app password for mail: <a href=\"https://id.yandex.ru/security/app-passwords\">"
         "id.yandex.ru/security/app-passwords</a>.</li>"
         "<li>Sender address and SMTP login: the full address of this mailbox.</li>"
         "<li>Paste the app password into “Application password”.</li></ol>")},
    {"Mail.ru", "smtp.mail.ru",
     QT_TRANSLATE_NOOP("QObject",
         "<ol><li>Open <a href=\"https://account.mail.ru/user/2-step-auth/passwords\">"
         "passwords for external applications</a> in the Mail.ru account.</li>"
         "<li>Create a password with access to sending mail (SMTP).</li>"
         "<li>Sender address and SMTP login: the full address of this mailbox.</li>"
         "<li>Paste this password into “Application password”.</li></ol>")},
};
constexpr int kOtherService = static_cast<int>(std::size(kServices));

const char *kOtherHelp = QT_TRANSLATE_NOOP("QObject",
    "<ol><li>Ask the mail hosting or the administrator of your domain for the SMTP host, port, encryption, "
    "login and password.</li>"
    "<li>Usually it is port 465 with SSL/TLS or port 587 with STARTTLS. Unencrypted connections are not used.</li>"
    "<li>If the service has app passwords, create one and use it instead of the usual password.</li></ol>");

const char *kHelpEnd = QT_TRANSLATE_NOOP("QObject",
    "<p>Then press “Save”, “Check connection” and “Send test message”. The test message comes to the email "
    "of your ServerGuard account.</p>");

// Names of the built-in roles; a role made by the company keeps its own name.
QString roleName(const QString& code, const QString& own)
{
    const struct { const char *code; const char *name; } names[] = {
        {"super_admin", QT_TRANSLATE_NOOP("QObject", "Super Administrator")},
        {"infrastructure_admin", QT_TRANSLATE_NOOP("QObject", "Infrastructure Administrator")},
        {"security_admin", QT_TRANSLATE_NOOP("QObject", "Security Administrator")},
        {"ot_admin", QT_TRANSLATE_NOOP("QObject", "OT Administrator")},
        {"viewer", QT_TRANSLATE_NOOP("QObject", "Viewer")},
    };
    for (const auto& known : names)
        if (code == QLatin1String(known.code))
            return QObject::tr(known.name);
    return own;
}

enum Mode { OneAdministrator, ByRole, Everyone };

QLabel *statusLabel()
{
    auto *label = new QLabel;
    label->setWordWrap(true);
    label->setTextFormat(Qt::PlainText);
    return label;
}

} // namespace

EmailSettingsView::EmailSettingsView(ApiClient *api, const QJsonObject& settings, QWidget *parent)
    : QWidget(parent), api_(api)
{
    auto *page = new QWidget;
    auto *layout = new QVBoxLayout(page);

    companyRow_ = new QWidget;
    auto *companyLayout = new QFormLayout(companyRow_);
    companyLayout->setContentsMargins(0, 0, 0, 0);
    company_ = new QComboBox;
    companyLayout->addRow(QObject::tr("Company"), company_);
    layout->addWidget(companyRow_);

    auto *server = new QGroupBox(QObject::tr("Outgoing mail server"));
    serverBox_ = server;
    auto *form = new QFormLayout(server);
    service_ = new QComboBox;
    for (const Service& service : kServices)
        service_->addItem(QString::fromLatin1(service.name));
    service_->addItem(QObject::tr("Other"));
    service_->setCurrentIndex(kOtherService);
    helpButton_ = new QPushButton(QObject::tr("How to set up"));
    helpButton_->setCheckable(true);
    auto *serviceRow = new QHBoxLayout;
    serviceRow->addWidget(service_, 1);
    serviceRow->addWidget(helpButton_);
    form->addRow(QObject::tr("Mail service"), serviceRow);
    help_ = new QLabel;
    help_->setWordWrap(true);
    help_->setTextFormat(Qt::RichText);
    help_->setOpenExternalLinks(true);
    help_->setTextInteractionFlags(Qt::TextBrowserInteraction);
    help_->setVisible(false);
    sender_ = new QLineEdit;
    sender_->setMaxLength(320);
    host_ = new QLineEdit;
    host_->setMaxLength(253);
    host_->setPlaceholderText(QStringLiteral("smtp.example.com"));
    port_ = new QSpinBox;
    port_->setRange(1, 65535);
    port_->setValue(kStartTlsPort);
    security_ = new QComboBox;
    security_->addItem(QStringLiteral("STARTTLS"), QStringLiteral("starttls"));
    security_->addItem(QStringLiteral("SSL/TLS"), QStringLiteral("ssl"));
    login_ = new QLineEdit;
    login_->setMaxLength(320);
    password_ = new QLineEdit;
    password_->setMaxLength(512);
    password_->setEchoMode(QLineEdit::Password);
    form->addRow(QObject::tr("Sender address"), sender_);
    form->addRow(QObject::tr("SMTP host"), host_);
    form->addRow(QObject::tr("Port"), port_);
    form->addRow(QObject::tr("Encryption"), security_);
    form->addRow(QObject::tr("SMTP login"), login_);
    form->addRow(QObject::tr("Application password"), password_);
    warning_ = statusLabel();
    warning_->setObjectName(QStringLiteral("mailWarning"));
    form->addRow(warning_);

    save_ = new QPushButton(QObject::tr("Save"));
    check_ = new QPushButton(QObject::tr("Check connection"));
    test_ = new QPushButton(QObject::tr("Send test message"));
    auto *buttons = new QHBoxLayout;
    buttons->addWidget(save_);
    buttons->addWidget(check_);
    buttons->addWidget(test_);
    buttons->addStretch();
    form->addRow(buttons);
    serverStatus_ = statusLabel();
    form->addRow(serverStatus_);
    // Outside the form: there a wrapped text loses its last lines.
    layout->addWidget(help_);
    layout->addWidget(server);

    auto *message = new QGroupBox(QObject::tr("Send a message"));
    messageBox_ = message;
    auto *messageForm = new QFormLayout(message);
    messageForm_ = messageForm;
    mode_ = new QComboBox;
    mode_->addItem(QObject::tr("One administrator"), OneAdministrator);
    mode_->addItem(QObject::tr("Everyone with a role"), ByRole);
    mode_->addItem(QObject::tr("All administrators"), Everyone);
    recipient_ = new QComboBox;
    chosen_ = statusLabel();
    subject_ = new QLineEdit;
    subject_->setMaxLength(200);
    body_ = new QPlainTextEdit;
    body_->setMinimumHeight(140);
    body_->setTabChangesFocus(true);
    send_ = new QPushButton(QObject::tr("Send message"));
    messageForm->addRow(QObject::tr("Send to"), mode_);
    messageForm->addRow(QObject::tr("Administrator"), recipient_);
    messageForm->addRow(chosen_);
    messageForm->addRow(QObject::tr("Subject"), subject_);
    messageForm->addRow(QObject::tr("Text"), body_);
    auto *sendRow = new QHBoxLayout;
    sendRow->addWidget(send_);
    sendRow->addStretch();
    messageForm->addRow(sendRow);
    messageStatus_ = statusLabel();
    messageForm->addRow(messageStatus_);
    layout->addWidget(message);
    layout->addStretch();

    auto *area = new QScrollArea;
    area->setWidget(page);
    area->setWidgetResizable(true);
    area->setFrameShape(QFrame::NoFrame);
    auto *outer = new QVBoxLayout(this);
    outer->setContentsMargins(0, 0, 0, 0);
    outer->addWidget(area);

    for (QLineEdit *edit : {sender_, host_, login_, password_, subject_})
        connect(edit, &QLineEdit::textChanged, this, [this]() { updateButtons(); });
    connect(body_, &QPlainTextEdit::textChanged, this, [this]() { updateButtons(); });
    connect(port_, &QSpinBox::valueChanged, this, [this]() { updateButtons(); });
    connect(recipient_, &QComboBox::currentIndexChanged, this, [this]() { updateButtons(); });
    connect(security_, &QComboBox::currentIndexChanged, this, [this]()
            {
                // The usual port follows the encryption; another one is left alone.
                const bool ssl = security_->currentData().toString() == QLatin1String("ssl");
                if (port_->value() == (ssl ? kStartTlsPort : kSslPort))
                    port_->setValue(ssl ? kSslPort : kStartTlsPort);
                updateButtons();
            });
    connect(company_, &QComboBox::currentIndexChanged, this, [this]() { load(); });
    connect(mode_, &QComboBox::currentIndexChanged, this, [this]() { showTargets(); });
    connect(helpButton_, &QPushButton::toggled, help_, &QWidget::setVisible);
    connect(service_, &QComboBox::activated, this, [this]() { applyService(); });
    // The login of the known services is the address: it follows until changed.
    connect(sender_, &QLineEdit::textEdited, this, [this](const QString& text)
            {
                if (login_->text().isEmpty() || login_->text() == previousSender_)
                    login_->setText(text.trimmed());
                previousSender_ = text.trimmed();
            });
    connect(host_, &QLineEdit::textChanged, this, [this]()
            {
                int index = 0;
                while (index < kOtherService
                       && host_->text().trimmed() != QLatin1String(kServices[index].host))
                    ++index;
                service_->setCurrentIndex(index);
                showHelp();
            });
    connect(save_, &QPushButton::clicked, this, [this]() { save(); });
    connect(check_, &QPushButton::clicked, this, [this]()
            {
                send("POST", kPath + QStringLiteral("/check"), {}, serverStatus_, QObject::tr("Connecting…"),
                     [this](const ApiClient::Response&)
                     {
                         serverStatus_->setText(
                             QObject::tr("Connection successful: the server accepted the login and password."));
                     });
            });
    connect(test_, &QPushButton::clicked, this, [this]()
            {
                send("POST", kPath + QStringLiteral("/test"), {}, serverStatus_, QObject::tr("Sending…"),
                     [this](const ApiClient::Response& response)
                     {
                         serverStatus_->setText(QObject::tr("Test message sent to %1.")
                                                    .arg(response.object.value("recipient").toString()));
                     });
            });
    connect(send_, &QPushButton::clicked, this, [this]()
            {
                const QStringList names = recipientNames();
                const QString question = QObject::tr("Send the message to %1?").arg(
                    names.mid(0, 10).join(QStringLiteral(", "))
                    + (names.size() > 10 ? QObject::tr(" and %1 more").arg(names.size() - 10) : QString()));
                if (QMessageBox::question(this, QObject::tr("Send a message"), question) != QMessageBox::Yes)
                    return;
                QJsonObject payload{{"subject", subject_->text()}, {"body", body_->toPlainText()}};
                const int mode = mode_->currentData().toInt();
                if (mode == Everyone)
                    payload.insert("everyone", true);
                else
                    payload.insert(mode == ByRole ? QStringLiteral("role") : QStringLiteral("recipient_id"),
                                   recipient_->currentData().toString());
                send("POST", kPath + QStringLiteral("/send"), payload, messageStatus_, QObject::tr("Sending…"),
                     [this](const ApiClient::Response& response)
                     {
                         const auto list = [&response](const char *key)
                         {
                             QStringList addresses;
                             for (const QJsonValue& value : response.object.value(QLatin1String(key)).toArray())
                                 addresses.append(value.toString());
                             return addresses.join(QStringLiteral(", "));
                         };
                         QString text = QObject::tr("Message sent to %1.").arg(list("sent"));
                         const QString failed = list("failed");
                         if (failed.isEmpty())
                         {
                             subject_->clear();
                             body_->clear();
                         }
                         else
                             text += QObject::tr("\nNot sent to: %1.").arg(failed);
                         messageStatus_->setText(text);
                     });
            });

    show(settings);
    showHelp();
    // Nothing saved yet: the instructions are what is needed first.
    helpButton_->setChecked(saved_.isEmpty());
    loadRecipients();
}

QString EmailSettingsView::organization() const
{
    return company_->currentData().toString();
}

QJsonObject EmailSettingsView::form() const
{
    return {{"sender_address", sender_->text().trimmed()},
            {"smtp_host", host_->text().trimmed()},
            {"smtp_port", port_->value()},
            {"security", security_->currentData().toString()},
            {"login", login_->text().trimmed()}};
}

void EmailSettingsView::show(const QJsonObject& answer)
{
    {
        const QSignalBlocker blocker(company_);
        company_->clear();
        for (const QJsonValue& value : answer.value("organizations").toArray())
            company_->addItem(value.toObject().value("name").toString(), value.toObject().value("id").toString());
        company_->setCurrentIndex(company_->findData(answer.value("organization_id").toString()));
    }
    companyRow_->setVisible(company_->count() > 1);

    const QJsonObject settings = answer.value("settings").toObject();
    sender_->setText(settings.value("sender_address").toString());
    host_->setText(settings.value("smtp_host").toString());
    login_->setText(settings.value("login").toString());
    {
        const QSignalBlocker blocker(security_);
        security_->setCurrentIndex(qMax(0, security_->findData(settings.value("security").toString())));
    }
    port_->setValue(settings.value("smtp_port").toInt(kStartTlsPort));
    previousSender_ = sender_->text();
    password_->clear();
    password_->setPlaceholderText(settings.value("password_set").toBool()
                                      ? QObject::tr("Saved. Leave empty to keep it.")
                                      : QString());
    saved_ = settings.isEmpty() ? QJsonObject() : form();
    updateButtons();
}

void EmailSettingsView::updateButtons()
{
    // Checking and sending use what Central has, not what is being typed.
    chosen_->setText(mode_->currentData().toInt() == OneAdministrator
                         ? QString()
                         : QObject::tr("Recipients: %1").arg(recipientNames().join(QStringLiteral(", "))));
    messageForm_->setRowVisible(chosen_, !chosen_->text().isEmpty());
    const bool ready = !saved_.isEmpty() && saved_ == form() && password_->text().isEmpty();
    serverBox_->setEnabled(!busy_);
    messageBox_->setEnabled(!busy_);
    company_->setEnabled(!busy_);
    check_->setEnabled(ready);
    test_->setEnabled(ready);
    send_->setEnabled(ready && recipient_->currentIndex() >= 0 && !subject_->text().trimmed().isEmpty()
                      && !body_->toPlainText().trimmed().isEmpty() && !recipientNames().isEmpty());

    // The mistakes that end in "could not connect" or "rejected the login".
    QString warning;
    if (service_->currentIndex() < kOtherService)
    {
        const bool ssl = security_->currentData().toString() == QLatin1String("ssl");
        if (port_->value() != (ssl ? kSslPort : kStartTlsPort))
            warning = QObject::tr("This service uses port 465 with SSL/TLS or port 587 with STARTTLS.");
        else if (!login_->text().trimmed().isEmpty() && !login_->text().contains('@'))
            warning = QObject::tr("For this service the SMTP login is the full email address.");
    }
    warning_->setText(warning);
    warning_->setVisible(!warning.isEmpty());
    const QString hint = ready ? QString() : QObject::tr("Save the mail settings first.");
    for (QPushButton *button : {check_, test_, send_})
        button->setToolTip(hint);
}

void EmailSettingsView::load()
{
    serverStatus_->clear();
    messageStatus_->clear();
    people_ = {};
    roles_ = {};
    showTargets();
    const QString path = kPath + QStringLiteral("/settings?organization=") + organization();
    send("GET", path, {}, serverStatus_, QObject::tr("Loading…"),
         [this](const ApiClient::Response& response)
         {
             serverStatus_->clear();
             show(response.object);
             loadRecipients();
         });
}

void EmailSettingsView::loadRecipients()
{
    const QString requested = organization();
    api_->request("GET", kPath + QStringLiteral("/recipients?organization=") + requested,
                  [self = QPointer<EmailSettingsView>(this), requested](const ApiClient::Response& response)
                  {
                      if (!self || self->organization() != requested)
                          return;
                      if (!response.ok)
                      {
                          self->messageStatus_->setText(failure(response));
                          return;
                      }
                      self->people_ = response.object.value("recipients").toArray();
                      self->roles_ = response.object.value("roles").toArray();
                      self->showTargets();
                  });
}

// The second list: administrators or roles, according to the first one.
void EmailSettingsView::showTargets()
{
    const int mode = mode_->currentData().toInt();
    {
        const QSignalBlocker blocker(recipient_);
        recipient_->clear();
        for (const QJsonValue& value : mode == ByRole ? roles_ : people_)
        {
            const QJsonObject item = value.toObject();
            if (mode == ByRole)
                recipient_->addItem(roleName(item.value("code").toString(), item.value("name").toString()),
                                    item.value("code").toString());
            else
                recipient_->addItem(QStringLiteral("%1 <%2>").arg(item.value("name").toString(),
                                                                  item.value("email").toString()),
                                    item.value("id").toString());
        }
    }
    if (auto *label = qobject_cast<QLabel *>(messageForm_->labelForField(recipient_)))
        label->setText(mode == ByRole ? QObject::tr("Role") : QObject::tr("Administrator"));
    messageForm_->setRowVisible(recipient_, mode != Everyone);
    updateButtons();
}

QStringList EmailSettingsView::recipientNames() const
{
    const int mode = mode_->currentData().toInt();
    const QString chosen = recipient_->currentData().toString();
    QStringList names;
    for (const QJsonValue& value : people_)
    {
        const QJsonObject person = value.toObject();
        if (mode == Everyone || (mode == OneAdministrator && person.value("id").toString() == chosen)
            || (mode == ByRole && person.value("roles").toArray().contains(chosen)))
            names.append(QStringLiteral("%1 <%2>").arg(person.value("name").toString(),
                                                       person.value("email").toString()));
    }
    return names;
}

void EmailSettingsView::showHelp()
{
    const int index = service_->currentIndex();
    help_->setText(QObject::tr(index < kOtherService ? kServices[index].help : kOtherHelp) + QObject::tr(kHelpEnd));
}

void EmailSettingsView::applyService()
{
    const int index = service_->currentIndex();
    if (index < kOtherService)
    {
        {
            const QSignalBlocker blocker(security_);
            security_->setCurrentIndex(security_->findData(QStringLiteral("ssl")));
        }
        port_->setValue(kSslPort);
        host_->setText(QString::fromLatin1(kServices[index].host));
    }
    showHelp();
    updateButtons();
}

void EmailSettingsView::save()
{
    QJsonObject payload = form();
    // Google shows an app password in groups: the spaces are not part of it.
    QString password = password_->text();
    if (service_->currentIndex() == 0)
        password.remove(' ');
    payload.insert("password", password);
    send("PUT", kPath + QStringLiteral("/settings"), payload, serverStatus_, QObject::tr("Saving…"),
         [this](const ApiClient::Response&)
         {
             password_->clear();
             password_->setPlaceholderText(QObject::tr("Saved. Leave empty to keep it."));
             saved_ = form();
             serverStatus_->setText(QObject::tr("Mail settings saved."));
         });
}

void EmailSettingsView::send(const QByteArray& method, const QString& path, QJsonObject payload, QLabel *status,
                             const QString& progress,
                             const std::function<void(const ApiClient::Response&)>& done)
{
    if (method != "GET")
        payload.insert("organization_id", organization());
    busy_ = true;
    status->setText(progress);
    updateButtons();
    api_->request(method, path,
                  [self = QPointer<EmailSettingsView>(this), status, done](const ApiClient::Response& response)
                  {
                      if (!self)
                          return;
                      self->busy_ = false;
                      if (response.ok)
                          done(response);
                      else
                          status->setText(failure(response));
                      self->updateButtons();
                      if (response.statusCode == 403 && self->onRefused)
                          self->onRefused();
                  },
                  payload);
}

QString EmailSettingsView::failure(const ApiClient::Response& response)
{
    const int code = response.object.value("smtp_code").toInt();
    return code > 0 ? response.error + QObject::tr(" (SMTP code %1)").arg(code) : response.error;
}
