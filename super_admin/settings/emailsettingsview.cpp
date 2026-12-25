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

namespace
{

const QString kPath = QStringLiteral("/api/v1/admin/mail");
constexpr int kStartTlsPort = 587;
constexpr int kSslPort = 465;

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
    layout->addWidget(server);

    auto *message = new QGroupBox(QObject::tr("Send a message"));
    messageBox_ = message;
    auto *messageForm = new QFormLayout(message);
    recipient_ = new QComboBox;
    subject_ = new QLineEdit;
    subject_->setMaxLength(200);
    body_ = new QPlainTextEdit;
    body_->setMinimumHeight(140);
    body_->setTabChangesFocus(true);
    send_ = new QPushButton(QObject::tr("Send message"));
    messageForm->addRow(QObject::tr("Administrator"), recipient_);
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
                const QString question = QObject::tr("Send the message to %1?").arg(recipient_->currentText());
                if (QMessageBox::question(this, QObject::tr("Send a message"), question) != QMessageBox::Yes)
                    return;
                const QJsonObject payload{{"recipient_id", recipient_->currentData().toString()},
                                          {"subject", subject_->text()},
                                          {"body", body_->toPlainText()}};
                send("POST", kPath + QStringLiteral("/send"), payload, messageStatus_, QObject::tr("Sending…"),
                     [this](const ApiClient::Response& response)
                     {
                         subject_->clear();
                         body_->clear();
                         messageStatus_->setText(QObject::tr("Message sent to %1.")
                                                     .arg(response.object.value("recipient").toString()));
                     });
            });

    show(settings);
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
    const bool ready = !saved_.isEmpty() && saved_ == form() && password_->text().isEmpty();
    serverBox_->setEnabled(!busy_);
    messageBox_->setEnabled(!busy_);
    company_->setEnabled(!busy_);
    check_->setEnabled(ready);
    test_->setEnabled(ready);
    send_->setEnabled(ready && recipient_->currentIndex() >= 0 && !subject_->text().trimmed().isEmpty()
                      && !body_->toPlainText().trimmed().isEmpty());
    const QString hint = ready ? QString() : QObject::tr("Save the mail settings first.");
    for (QPushButton *button : {check_, test_, send_})
        button->setToolTip(hint);
}

void EmailSettingsView::load()
{
    serverStatus_->clear();
    messageStatus_->clear();
    recipient_->clear();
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
                      self->recipient_->clear();
                      for (const QJsonValue& value : response.object.value("recipients").toArray())
                      {
                          const QJsonObject person = value.toObject();
                          self->recipient_->addItem(QStringLiteral("%1 <%2>").arg(person.value("name").toString(),
                                                                                  person.value("email").toString()),
                                                    person.value("id").toString());
                      }
                  });
}

void EmailSettingsView::save()
{
    QJsonObject payload = form();
    payload.insert("password", password_->text());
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
