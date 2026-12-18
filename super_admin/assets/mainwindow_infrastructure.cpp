// Infrastructure management: creation and deletion of data centers,
// network zones, server groups and managed servers (including cascade delete).
// These are MainWindow member functions, split out of mainwindow.cpp.

#include "super_admin/window/mainwindow.h"
#include "common/certificatepinning.h"

#include <QApplication>
#include <QClipboard>
#include <QCoreApplication>
#include <QDebug>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QInputDialog>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QJsonValue>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QProgressBar>
#include <QSpinBox>
#include <QStringList>
#include <QTreeWidget>
#include <QTreeWidgetItem>
#include <QUrl>
#include <QVBoxLayout>

#include <functional>

using ServerGuardNet::normalizeFingerprint;
using ServerGuardNet::certificateFingerprint;
using ServerGuardNet::configureCertificatePinning;


// ========== ADD / CREATE ==========

void MainWindow::postInfrastructureRequest(
    const QString& path,
    const QJsonObject& payload,
    const QString& operationName)
{
    if (token.isEmpty() || apiBaseUrl.isEmpty())
    {
        showError(QStringLiteral("The Central API session is not available."));
        return;
    }

    QNetworkRequest request(QUrl(apiBaseUrl + path));
    request.setHeader(
        QNetworkRequest::ContentTypeHeader,
        QStringLiteral("application/json")
        );
    request.setRawHeader(
        "Authorization",
        QByteArray("Bearer ") + token.toUtf8()
        );
    request.setRawHeader("Accept", "application/json");
    request.setTransferTimeout(15000);

    auto *manager = new QNetworkAccessManager(this);
    QNetworkReply *reply = manager->post(
        request,
        QJsonDocument(payload).toJson(QJsonDocument::Compact)
        );
    configureCertificatePinning(reply, trustedCertificateFingerprint, this);

    connect(
        reply,
        &QNetworkReply::finished,
        this,
        [this, reply, manager, operationName]()
        {
            const int statusCode = reply->attribute(
                                            QNetworkRequest::HttpStatusCodeAttribute).toInt();
            const QByteArray data = reply->readAll();
            const QString errorText = reply->errorString();
            const QString expected = normalizeFingerprint(
                reply->property("expectedCertificateFingerprint").toString());
            const QString actual = certificateFingerprint(
                reply->sslConfiguration().peerCertificate());
            const bool certificateMatches =
                !expected.isEmpty() && actual == expected;

            QJsonParseError parseError;
            const QJsonDocument document =
                QJsonDocument::fromJson(data, &parseError);
            const QJsonObject response = document.isObject()
                                             ? document.object() : QJsonObject();

            reply->deleteLater();
            manager->deleteLater();

            if (!certificateMatches)
            {
                QMessageBox::critical(
                    this,
                    operationName,
                    QStringLiteral("The Central API certificate is not trusted.")
                    );
                return;
            }

            if (reply->error() != QNetworkReply::NoError
                || statusCode < 200 || statusCode >= 300
                || response.isEmpty())
            {
                const QString message = response.value(
                                                    QStringLiteral("message")).toString(errorText);
                QMessageBox::warning(
                    this,
                    operationName,
                    operationName + QStringLiteral(" failed.\n\n") + message
                    );
                return;
            }

            if (!response.value(QStringLiteral("success")).toBool(false))
            {
                QMessageBox::warning(
                    this,
                    operationName,
                    response.value(QStringLiteral("message")).toString(
                        QStringLiteral("The operation was rejected.")
                        )
                    );
                return;
            }

            QString details = response.value(
                                          QStringLiteral("message")).toString(
                                      operationName + QStringLiteral(" completed successfully.")
                                      );
            const QJsonObject agent = response.value(
                                                  QStringLiteral("agent")).toObject();
            const QString enrollmentToken = agent.value(
                                                     QStringLiteral("enrollment_token")).toString();
            if (!enrollmentToken.isEmpty())
            {
                details += QStringLiteral(
                               "\n\nEnrollment token (copy once):\n%1"
                               ).arg(enrollmentToken);
                QApplication::clipboard()->setText(enrollmentToken);
            }

            refreshInfrastructureView();
            QMessageBox::information(this, operationName, details);
        }
        );
}


void MainWindow::createDataCenter()
{
    QDialog dialog(this);
    dialog.setWindowTitle(QStringLiteral("Create data center"));
    dialog.setMinimumWidth(480);
    QFormLayout form(&dialog);
    QLineEdit name(&dialog), code(&dialog), location(&dialog), timezone(&dialog);
    name.setPlaceholderText(QStringLiteral("Production DC"));
    code.setPlaceholderText(QStringLiteral("dc-prod"));
    location.setPlaceholderText(QStringLiteral("Kyiv / Europe"));
    timezone.setText(QStringLiteral("UTC"));
    form.addRow(QStringLiteral("Name:"), &name);
    form.addRow(QStringLiteral("Code:"), &code);
    form.addRow(QStringLiteral("Location:"), &location);
    form.addRow(QStringLiteral("Timezone:"), &timezone);
    QDialogButtonBox buttons(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
    form.addRow(&buttons);
    connect(&buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    connect(&buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    if (dialog.exec() != QDialog::Accepted || name.text().trimmed().isEmpty()) return;

    QJsonObject payload;
    payload.insert(QStringLiteral("name"), name.text().trimmed());
    payload.insert(QStringLiteral("code"), code.text().trimmed());
    payload.insert(QStringLiteral("location"), location.text().trimmed());
    payload.insert(QStringLiteral("timezone"), timezone.text().trimmed());
    postInfrastructureRequest(
        QStringLiteral("/api/v1/infrastructure/data-centers"),
        payload,
        QStringLiteral("Create data center")
        );
}


void MainWindow::createNetwork()
{
    loadInfrastructureCatalog([this](const QJsonObject& catalog)
                              {
                                  const QJsonArray centers = catalog.value(QStringLiteral("data_centers")).toArray();
                                  QStringList choices;
                                  for (const QJsonValue& value : centers)
                                  {
                                      const QJsonObject item = value.toObject();
                                      choices << QStringLiteral("%1 (ID %2)").arg(
                                                                                 item.value(QStringLiteral("name")).toString())
                                                     .arg(item.value(QStringLiteral("id")).toInt());
                                  }
                                  if (choices.isEmpty())
                                  {
                                      QMessageBox::information(this, QStringLiteral("Create network"),
                                                               QStringLiteral("Create a data center first."));
                                      return;
                                  }
                                  bool accepted = false;
                                  const QString selected = QInputDialog::getItem(
                                      this, QStringLiteral("Select data center"),
                                      QStringLiteral("Network will belong to:"), choices, 0, false, &accepted);
                                  if (!accepted) return;
                                  const int dataCenterId = selected.section(QStringLiteral("ID "), 1).section(')', 0, 0).toInt();

                                  QDialog dialog(this);
                                  dialog.setWindowTitle(QStringLiteral("Create network"));
                                  QFormLayout form(&dialog);
                                  QLineEdit name(&dialog), code(&dialog), description(&dialog);
                                  name.setText(QStringLiteral("IT Network"));
                                  code.setText(QStringLiteral("it-network"));
                                  form.addRow(QStringLiteral("Name:"), &name);
                                  form.addRow(QStringLiteral("Code:"), &code);
                                  form.addRow(QStringLiteral("Selected data center:"), new QLabel(selected, &dialog));
                                  form.addRow(QStringLiteral("Description:"), &description);
                                  QDialogButtonBox buttons(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
                                  form.addRow(&buttons);
                                  connect(&buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
                                  connect(&buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
                                  if (dialog.exec() != QDialog::Accepted || name.text().trimmed().isEmpty()) return;

                                  QJsonObject payload;
                                  payload.insert(QStringLiteral("name"), name.text().trimmed());
                                  payload.insert(QStringLiteral("code"), code.text().trimmed());
                                  payload.insert(QStringLiteral("zone_type"), QStringLiteral("IT"));
                                  payload.insert(QStringLiteral("network_scope"), QStringLiteral("LOCAL"));
                                  payload.insert(QStringLiteral("data_center_id"), dataCenterId);
                                  payload.insert(QStringLiteral("description"), description.text().trimmed());
                                  postInfrastructureRequest(QStringLiteral("/api/v1/infrastructure/networks"), payload,
                                                            QStringLiteral("Create network"));
                              });
}


void MainWindow::createServerGroup()
{
    loadInfrastructureCatalog([this](const QJsonObject& catalog)
                              {
                                  const QJsonArray centers = catalog.value(QStringLiteral("data_centers")).toArray();
                                  const QJsonArray networks = catalog.value(QStringLiteral("networks")).toArray();
                                  QStringList centerChoices;
                                  for (const QJsonValue& value : centers)
                                      centerChoices << QStringLiteral("%1 (ID %2)").arg(
                                                                                       value.toObject().value(QStringLiteral("name")).toString())
                                                           .arg(value.toObject().value(QStringLiteral("id")).toInt());
                                  bool accepted = false;
                                  const QString center = QInputDialog::getItem(
                                      this, QStringLiteral("Select data center"),
                                      QStringLiteral("Group will belong to:"), centerChoices, 0, false, &accepted);
                                  if (!accepted) return;
                                  const int centerId = center.section(QStringLiteral("ID "), 1).section(')', 0, 0).toInt();

                                  QStringList networkChoices;
                                  for (const QJsonValue& value : networks)
                                  {
                                      const QJsonObject item = value.toObject();
                                      if (item.value(QStringLiteral("data_center_id")).toInt() == centerId)
                                          networkChoices << QStringLiteral("%1 (ID %2)").arg(
                                                                                            item.value(QStringLiteral("name")).toString())
                                                                .arg(item.value(QStringLiteral("id")).toInt());
                                  }
                                  if (networkChoices.isEmpty())
                                  {
                                      QMessageBox::information(this, QStringLiteral("Create server group"),
                                                               QStringLiteral("Create a network in this data center first."));
                                      return;
                                  }
                                  const QString network = QInputDialog::getItem(
                                      this, QStringLiteral("Select network"),
                                      QStringLiteral("Group will belong to:"), networkChoices, 0, false, &accepted);
                                  if (!accepted) return;
                                  const int networkId = network.section(QStringLiteral("ID "), 1).section(')', 0, 0).toInt();

                                  QDialog dialog(this);
                                  dialog.setWindowTitle(QStringLiteral("Create server group"));
                                  QFormLayout form(&dialog);
                                  QLineEdit name(&dialog), code(&dialog), description(&dialog);
                                  name.setPlaceholderText(QStringLiteral("Application servers"));
                                  code.setPlaceholderText(QStringLiteral("app-servers"));
                                  form.addRow(QStringLiteral("Name:"), &name);
                                  form.addRow(QStringLiteral("Code:"), &code);
                                  form.addRow(QStringLiteral("Data center:"), new QLabel(center, &dialog));
                                  form.addRow(QStringLiteral("Network:"), new QLabel(network, &dialog));
                                  form.addRow(QStringLiteral("Description:"), &description);
                                  QDialogButtonBox buttons(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
                                  form.addRow(&buttons);
                                  connect(&buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
                                  connect(&buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
                                  if (dialog.exec() != QDialog::Accepted || name.text().trimmed().isEmpty()) return;

                                  QJsonObject payload;
                                  payload.insert(QStringLiteral("name"), name.text().trimmed());
                                  payload.insert(QStringLiteral("code"), code.text().trimmed());
                                  payload.insert(QStringLiteral("data_center_id"), centerId);
                                  payload.insert(QStringLiteral("network_zone_id"), networkId);
                                  payload.insert(QStringLiteral("description"), description.text().trimmed());
                                  postInfrastructureRequest(QStringLiteral("/api/v1/infrastructure/server-groups"), payload,
                                                            QStringLiteral("Create server group"));
                              });
}


void MainWindow::createManagedServer()
{
    loadInfrastructureCatalog([this](const QJsonObject& catalog)
                              {
                                  const QJsonArray centers = catalog.value(QStringLiteral("data_centers")).toArray();
                                  const QJsonArray networks = catalog.value(QStringLiteral("networks")).toArray();
                                  const QJsonArray groups = catalog.value(QStringLiteral("server_groups")).toArray();
                                  QStringList centerChoices;
                                  for (const QJsonValue& value : centers)
                                      centerChoices << QStringLiteral("%1 (ID %2)").arg(
                                                                                       value.toObject().value(QStringLiteral("name")).toString())
                                                           .arg(value.toObject().value(QStringLiteral("id")).toInt());
                                  bool accepted = false;
                                  const QString center = QInputDialog::getItem(
                                      this, QStringLiteral("Select data center"),
                                      QStringLiteral("Server will belong to:"), centerChoices, 0, false, &accepted);
                                  if (!accepted) return;
                                  const int centerId = center.section(QStringLiteral("ID "), 1).section(')', 0, 0).toInt();

                                  QStringList networkChoices;
                                  for (const QJsonValue& value : networks)
                                  {
                                      const QJsonObject item = value.toObject();
                                      if (item.value(QStringLiteral("data_center_id")).toInt() == centerId)
                                          networkChoices << QStringLiteral("%1 (ID %2)").arg(
                                                                                            item.value(QStringLiteral("name")).toString())
                                                                .arg(item.value(QStringLiteral("id")).toInt());
                                  }
                                  if (networkChoices.isEmpty())
                                  {
                                      QMessageBox::information(this, QStringLiteral("Add managed server"),
                                                               QStringLiteral("Create a network in this data center first."));
                                      return;
                                  }
                                  const QString network = QInputDialog::getItem(
                                      this, QStringLiteral("Select network"), QStringLiteral("Server network:"),
                                      networkChoices, 0, false, &accepted);
                                  if (!accepted) return;
                                  const int networkId = network.section(QStringLiteral("ID "), 1).section(')', 0, 0).toInt();

                                  QStringList groupChoices;
                                  for (const QJsonValue& value : groups)
                                  {
                                      const QJsonObject item = value.toObject();
                                      if (item.value(QStringLiteral("data_center_id")).toInt() == centerId
                                          && item.value(QStringLiteral("network_zone_id")).toInt() == networkId)
                                          groupChoices << QStringLiteral("%1 (ID %2)").arg(
                                                                                          item.value(QStringLiteral("name")).toString())
                                                              .arg(item.value(QStringLiteral("id")).toInt());
                                  }
                                  if (groupChoices.isEmpty())
                                  {
                                      QMessageBox::information(this, QStringLiteral("Add managed server"),
                                                               QStringLiteral("Create a server group in this network first."));
                                      return;
                                  }
                                  const QString group = QInputDialog::getItem(
                                      this, QStringLiteral("Select server group"), QStringLiteral("Server group:"),
                                      groupChoices, 0, false, &accepted);
                                  if (!accepted) return;
                                  const int groupId = group.section(QStringLiteral("ID "), 1).section(')', 0, 0).toInt();

                                  QDialog dialog(this);
                                  dialog.setWindowTitle(QStringLiteral("Add managed server"));
                                  dialog.setMinimumWidth(520);
                                  QFormLayout form(&dialog);
                                  QLineEdit name(&dialog), hostname(&dialog), apiUrl(&dialog), apiUsername(&dialog);
                                  QLineEdit publicIp(&dialog), description(&dialog);
                                  QSpinBox port(&dialog);
                                  port.setRange(1, 65535); port.setValue(22);
                                  name.setPlaceholderText(QStringLiteral("Ubuntu application server"));
                                  apiUrl.setPlaceholderText(QStringLiteral("https://server.example.com:8443"));
                                  apiUsername.setPlaceholderText(QStringLiteral("serverguard"));
                                  publicIp.setPlaceholderText(QStringLiteral("185.181.165.134"));
                                  form.addRow(QStringLiteral("Server name:*"), &name);
                                  form.addRow(QStringLiteral("Hostname:"), &hostname);
                                  form.addRow(QStringLiteral("API URL:*"), &apiUrl);
                                  form.addRow(QStringLiteral("API username:*"), &apiUsername);
                                  form.addRow(QStringLiteral("Public IP:*"), &publicIp);
                                  form.addRow(QStringLiteral("Management port:"), &port);
                                  form.addRow(QStringLiteral("Data center:"), new QLabel(center, &dialog));
                                  form.addRow(QStringLiteral("Network:"), new QLabel(network, &dialog));
                                  form.addRow(QStringLiteral("Server group:"), new QLabel(group, &dialog));
                                  form.addRow(QStringLiteral("Description:"), &description);
                                  auto *note = new QLabel(
                                      QStringLiteral("* Required fields. SSH connectivity will be tested before creation. "
                                                     "SSH password is requested only during agent deployment and is never stored in Central."),
                                      &dialog);
                                  note->setWordWrap(true);
                                  form.addRow(note);
                                  QDialogButtonBox buttons(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
                                  form.addRow(&buttons);
                                  connect(&buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
                                  connect(&buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
                                  if (dialog.exec() != QDialog::Accepted
                                      || name.text().trimmed().isEmpty()
                                      || apiUrl.text().trimmed().isEmpty()
                                      || apiUsername.text().trimmed().isEmpty()
                                      || publicIp.text().trimmed().isEmpty())
                                  {
                                      return;
                                  }

                                  const QString testHost = publicIp.text().trimmed();
                                  const unsigned int testPort = static_cast<unsigned int>(port.value());
                                  const QString testUser = apiUsername.text().trimmed();
                                  bool sshAccepted = false;
                                  const QString sshPassword = QInputDialog::getText(
                                      this, QStringLiteral("SSH connectivity test"),
                                      QStringLiteral("Enter SSH password for %1@%2:%3 to verify connectivity:")
                                          .arg(testUser, testHost).arg(testPort),
                                      QLineEdit::Password, QString(), &sshAccepted);
                                  if (!sshAccepted || sshPassword.isEmpty()) return;

                                  auto *testDialog = new QDialog(this);
                                  testDialog->setWindowTitle(QStringLiteral("Testing SSH connection..."));
                                  testDialog->setMinimumWidth(400);
                                  QVBoxLayout testLayout(testDialog);
                                  QLabel *testLabel = new QLabel(QStringLiteral("Connecting to %1@%2:%3...").arg(testUser, testHost).arg(testPort), testDialog);
                                  testLayout.addWidget(testLabel);
                                  QProgressBar *progress = new QProgressBar(testDialog);
                                  progress->setRange(0, 0);
                                  testLayout.addWidget(progress);
                                  testDialog->show();
                                  QCoreApplication::processEvents();

                                  QString sshError;
                                  bool sshOk = testSshConnection(testHost, testPort, testUser, sshPassword, sshError);
                                  testDialog->close();
                                  testDialog->deleteLater();

                                  if (!sshOk) {
                                      QMessageBox::critical(this, QStringLiteral("SSH test failed"),
                                                            QStringLiteral("Could not connect to %1@%2:%3.\n\n%4")
                                                                .arg(testUser, testHost).arg(testPort).arg(sshError));
                                      return;
                                  }

                                  QJsonObject payload;
                                  payload.insert(QStringLiteral("name"), name.text().trimmed());
                                  payload.insert(QStringLiteral("hostname"), hostname.text().trimmed());
                                  payload.insert(QStringLiteral("management_url"), apiUrl.text().trimmed());
                                  payload.insert(QStringLiteral("management_username"), apiUsername.text().trimmed());
                                  payload.insert(QStringLiteral("management_ip"), QString());
                                  payload.insert(QStringLiteral("public_ip"), publicIp.text().trimmed());
                                  payload.insert(QStringLiteral("management_port"), port.value());
                                  payload.insert(QStringLiteral("data_center_id"), centerId);
                                  payload.insert(QStringLiteral("network_zone_id"), networkId);
                                  payload.insert(QStringLiteral("server_group_id"), groupId);
                                  payload.insert(QStringLiteral("description"), description.text().trimmed());
                                  postInfrastructureRequest(QStringLiteral("/api/v1/infrastructure/servers"), payload,
                                                            QStringLiteral("Add managed server"));
                              });
}

/* legacy numeric-ID implementation retained below for reference
void MainWindow::createManagedServer()
{
    QDialog dialog(this);
    dialog.setWindowTitle(QStringLiteral("Add managed server"));
    dialog.setMinimumWidth(520);
    QFormLayout form(&dialog);
    QLineEdit name(&dialog), hostname(&dialog), apiUrl(&dialog), apiUsername(&dialog);
    QLineEdit managementIp(&dialog), publicIp(&dialog), description(&dialog);
    QSpinBox networkId(&dialog), groupId(&dialog), dataCenterId(&dialog), port(&dialog);
    networkId.setRange(1, 2147483647);
    groupId.setRange(1, 2147483647);
    dataCenterId.setRange(1, 2147483647);
    port.setRange(1, 65535);
    port.setValue(22);
    name.setPlaceholderText(QStringLiteral("Ubuntu application server"));
    apiUrl.setPlaceholderText(QStringLiteral("https://server.example.com:8443"));
    apiUsername.setPlaceholderText(QStringLiteral("serverguard"));
    form.addRow(QStringLiteral("Server name:"), &name);
    form.addRow(QStringLiteral("Hostname:"), &hostname);
    form.addRow(QStringLiteral("API URL:"), &apiUrl);
    form.addRow(QStringLiteral("API username:"), &apiUsername);
    form.addRow(QStringLiteral("Management IP:"), &managementIp);
    form.addRow(QStringLiteral("Public IP:"), &publicIp);
    form.addRow(QStringLiteral("Management port:"), &port);
    form.addRow(QStringLiteral("Data center ID:"), &dataCenterId);
    form.addRow(QStringLiteral("IT Network ID:"), &networkId);
    form.addRow(QStringLiteral("Server group ID:"), &groupId);
    form.addRow(QStringLiteral("Description:"), &description);

    auto *note = new QLabel(
        QStringLiteral("SSH password is entered only during agent deployment and is never stored in Central."),
        &dialog
        );
    note->setWordWrap(true);
    note->setStyleSheet(QStringLiteral("color: #7F93AA;"));
    form.addRow(note);

    QDialogButtonBox buttons(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
    form.addRow(&buttons);
    connect(&buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    connect(&buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    if (dialog.exec() != QDialog::Accepted || name.text().trimmed().isEmpty()) return;

    QJsonObject payload;
    payload.insert(QStringLiteral("name"), name.text().trimmed());
    payload.insert(QStringLiteral("hostname"), hostname.text().trimmed());
    payload.insert(QStringLiteral("management_url"), apiUrl.text().trimmed());
    payload.insert(QStringLiteral("management_username"), apiUsername.text().trimmed());
    payload.insert(QStringLiteral("management_ip"), managementIp.text().trimmed());
    payload.insert(QStringLiteral("public_ip"), publicIp.text().trimmed());
    payload.insert(QStringLiteral("management_port"), port.value());
    payload.insert(QStringLiteral("data_center_id"), dataCenterId.value());
    payload.insert(QStringLiteral("network_zone_id"), networkId.value());
    payload.insert(QStringLiteral("server_group_id"), groupId.value());
    payload.insert(QStringLiteral("description"), description.text().trimmed());
    postInfrastructureRequest(
        QStringLiteral("/api/v1/infrastructure/servers"),
        payload,
        QStringLiteral("Add managed server")
        );
}
*/


// ========== DELETE ==========

void MainWindow::deleteServer(const QString& publicId)
{
    deleteServerDirect(publicId, true);
}

void MainWindow::deleteServerDirect(const QString& publicId, bool showConfirmation)
{
    if (publicId.isEmpty())
        return;

    if (showConfirmation) {
        if (QMessageBox::question(this, QStringLiteral("Удаление сервера"),
                                  QStringLiteral("Удалить сервер %1?\nЭто действие необратимо.").arg(publicId),
                                  QMessageBox::Yes | QMessageBox::No) != QMessageBox::Yes)
            return;
    }

    QNetworkRequest request(QUrl(apiBaseUrl + QStringLiteral("/api/v1/infrastructure/servers/%1").arg(publicId)));
    request.setRawHeader("Authorization", QByteArray("Bearer ") + token.toUtf8());
    request.setRawHeader("Accept", "application/json");
    request.setTransferTimeout(15000);

    auto *manager = new QNetworkAccessManager(this);
    QNetworkReply *reply = manager->deleteResource(request);
    configureCertificatePinning(reply, trustedCertificateFingerprint, this);
    connect(reply, &QNetworkReply::finished, this, [this, reply, manager, showConfirmation]() {
        const QJsonDocument document = QJsonDocument::fromJson(reply->readAll());
        const QJsonObject root = document.isObject() ? document.object() : QJsonObject();
        if (reply->error() != QNetworkReply::NoError || !root.value(QStringLiteral("success")).toBool(false)) {
            const QString msg = root.value(QStringLiteral("message")).toString(reply->errorString());
            QMessageBox::warning(this, QStringLiteral("Удаление сервера"), QStringLiteral("Ошибка: %1").arg(msg));
        } else {
            if (showConfirmation) {
                QMessageBox::information(this, QStringLiteral("Удаление сервера"), QStringLiteral("Сервер успешно удалён."));
            }
            refreshInfrastructureView();
        }
        reply->deleteLater();
        manager->deleteLater();
    });
}

void MainWindow::deleteServerGroup(const QString& publicId)
{
    deleteServerGroupDirect(publicId, true);
}

void MainWindow::deleteServerGroupDirect(const QString& publicId, bool showConfirmation)
{
    if (publicId.isEmpty())
        return;

    if (showConfirmation) {
        if (QMessageBox::question(this, QStringLiteral("Удаление группы серверов"),
                                  QStringLiteral("Удалить группу серверов %1?\nВсе серверы должны быть удалены или перемещены.").arg(publicId),
                                  QMessageBox::Yes | QMessageBox::No) != QMessageBox::Yes)
            return;
    }

    QNetworkRequest request(QUrl(apiBaseUrl + QStringLiteral("/api/v1/infrastructure/server-groups/%1").arg(publicId)));
    request.setRawHeader("Authorization", QByteArray("Bearer ") + token.toUtf8());
    request.setRawHeader("Accept", "application/json");
    request.setTransferTimeout(15000);

    auto *manager = new QNetworkAccessManager(this);
    QNetworkReply *reply = manager->deleteResource(request);
    configureCertificatePinning(reply, trustedCertificateFingerprint, this);
    connect(reply, &QNetworkReply::finished, this, [this, reply, manager, showConfirmation]() {
        const QJsonDocument document = QJsonDocument::fromJson(reply->readAll());
        const QJsonObject root = document.isObject() ? document.object() : QJsonObject();
        if (reply->error() != QNetworkReply::NoError || !root.value(QStringLiteral("success")).toBool(false)) {
            const QString msg = root.value(QStringLiteral("message")).toString(reply->errorString());
            QMessageBox::warning(this, QStringLiteral("Удаление группы"), QStringLiteral("Ошибка: %1").arg(msg));
        } else {
            if (showConfirmation) {
                QMessageBox::information(this, QStringLiteral("Удаление группы"), QStringLiteral("Группа серверов успешно удалена."));
            }
            refreshInfrastructureView();
        }
        reply->deleteLater();
        manager->deleteLater();
    });
}

void MainWindow::deleteNetwork(const QString& publicId)
{
    deleteNetworkDirect(publicId, true);
}

void MainWindow::deleteNetworkDirect(const QString& publicId, bool showConfirmation)
{
    if (publicId.isEmpty())
        return;

    if (showConfirmation) {
        if (QMessageBox::question(this, QStringLiteral("Удаление зоны"),
                                  QStringLiteral("Удалить зону %1?\nВсе группы серверов должны быть удалены.").arg(publicId),
                                  QMessageBox::Yes | QMessageBox::No) != QMessageBox::Yes)
            return;
    }

    QNetworkRequest request(QUrl(apiBaseUrl + QStringLiteral("/api/v1/infrastructure/networks/%1").arg(publicId)));
    request.setRawHeader("Authorization", QByteArray("Bearer ") + token.toUtf8());
    request.setRawHeader("Accept", "application/json");
    request.setTransferTimeout(15000);

    auto *manager = new QNetworkAccessManager(this);
    QNetworkReply *reply = manager->deleteResource(request);
    configureCertificatePinning(reply, trustedCertificateFingerprint, this);
    connect(reply, &QNetworkReply::finished, this, [this, reply, manager, showConfirmation]() {
        const QJsonDocument document = QJsonDocument::fromJson(reply->readAll());
        const QJsonObject root = document.isObject() ? document.object() : QJsonObject();
        if (reply->error() != QNetworkReply::NoError || !root.value(QStringLiteral("success")).toBool(false)) {
            const QString msg = root.value(QStringLiteral("message")).toString(reply->errorString());
            QMessageBox::warning(this, QStringLiteral("Удаление зоны"), QStringLiteral("Ошибка: %1").arg(msg));
        } else {
            if (showConfirmation) {
                QMessageBox::information(this, QStringLiteral("Удаление зоны"), QStringLiteral("Зона успешно удалена."));
            }
            refreshInfrastructureView();
        }
        reply->deleteLater();
        manager->deleteLater();
    });
}

void MainWindow::deleteDataCenter(const QString& publicId)
{
    deleteDataCenterDirect(publicId, true);
}

void MainWindow::deleteDataCenterDirect(const QString& publicId, bool showConfirmation)
{
    if (publicId.isEmpty())
        return;

    if (showConfirmation) {
        if (QMessageBox::question(this, QStringLiteral("Удаление дата-центра"),
                                  QStringLiteral("Удалить дата-центр %1?\nВсе зоны должны быть удалены.").arg(publicId),
                                  QMessageBox::Yes | QMessageBox::No) != QMessageBox::Yes)
            return;
    }

    QNetworkRequest request(QUrl(apiBaseUrl + QStringLiteral("/api/v1/infrastructure/data-centers/%1").arg(publicId)));
    request.setRawHeader("Authorization", QByteArray("Bearer ") + token.toUtf8());
    request.setRawHeader("Accept", "application/json");
    request.setTransferTimeout(15000);

    auto *manager = new QNetworkAccessManager(this);
    QNetworkReply *reply = manager->deleteResource(request);
    configureCertificatePinning(reply, trustedCertificateFingerprint, this);
    connect(reply, &QNetworkReply::finished, this, [this, reply, manager, showConfirmation]() {
        const QJsonDocument document = QJsonDocument::fromJson(reply->readAll());
        const QJsonObject root = document.isObject() ? document.object() : QJsonObject();
        if (reply->error() != QNetworkReply::NoError || !root.value(QStringLiteral("success")).toBool(false)) {
            const QString msg = root.value(QStringLiteral("message")).toString(reply->errorString());
            QMessageBox::warning(this, QStringLiteral("Удаление дата-центра"), QStringLiteral("Ошибка: %1").arg(msg));
        } else {
            if (showConfirmation) {
                QMessageBox::information(this, QStringLiteral("Удаление дата-центра"), QStringLiteral("Дата-центр успешно удалён."));
            }
            refreshInfrastructureView();
        }
        reply->deleteLater();
        manager->deleteLater();
    });
}

// ========== CASCADE DELETE (with confirmation dialogs) ==========

void MainWindow::cascadeDeleteServer()
{
    QTreeWidgetItem *item = lastSelectedInfrastructureItem;
    if (!item || item->text(0) != QStringLiteral("Server")) {
        QMessageBox::information(this, QStringLiteral("Выбор"), QStringLiteral("Сначала выберите сервер в дереве."));
        return;
    }
    const QString publicId = item->data(0, Qt::UserRole + 5).toString();
    if (publicId.isEmpty()) return;

    if (QMessageBox::question(this, QStringLiteral("Удаление сервера"),
                              QStringLiteral("Удалить сервер %1?\nЭто действие необратимо.").arg(item->text(1)),
                              QMessageBox::Yes | QMessageBox::No) != QMessageBox::Yes)
        return;

    deleteServerDirect(publicId, false);
}

void MainWindow::cascadeDeleteGroup()
{
    QTreeWidgetItem *item = lastSelectedInfrastructureItem;
    if (!item || item->text(0) != QStringLiteral("Server group")) {
        QMessageBox::information(this, QStringLiteral("Выбор"), QStringLiteral("Сначала выберите группу серверов в дереве."));
        return;
    }
    const QString publicId = item->data(0, Qt::UserRole + 5).toString();
    if (publicId.isEmpty()) {
        QMessageBox::warning(this, QStringLiteral("Ошибка"), QStringLiteral("Не найден public_id группы."));
        return;
    }

    if (QMessageBox::question(this, QStringLiteral("Каскадное удаление группы"),
                              QStringLiteral("Удалить группу \"%1\" и ВСЕ серверы в ней?\n\n"
                                             "Все серверы этой группы будут удалены безвозвратно.")
                                  .arg(item->text(1)),
                              QMessageBox::Yes | QMessageBox::No) != QMessageBox::Yes)
        return;

    // First get all servers in this group, then delete them, then delete group
    QNetworkRequest request(QUrl(apiBaseUrl + QStringLiteral("/api/v1/infrastructure/server-groups/%1/servers").arg(publicId)));
    request.setRawHeader("Authorization", QByteArray("Bearer ") + token.toUtf8());
    request.setRawHeader("Accept", "application/json");
    request.setTransferTimeout(15000);

    auto *manager = new QNetworkAccessManager(this);
    QNetworkReply *reply = manager->get(request);
    configureCertificatePinning(reply, trustedCertificateFingerprint, this);
    connect(reply, &QNetworkReply::finished, this, [this, reply, manager, publicId]() {
        const QJsonDocument document = QJsonDocument::fromJson(reply->readAll());
        const QJsonObject root = document.isObject() ? document.object() : QJsonObject();
        reply->deleteLater();
        manager->deleteLater();

        bool apiOk = (reply->error() == QNetworkReply::NoError && root.value(QStringLiteral("success")).toBool(false));
        QJsonArray servers;
        if (apiOk) {
            servers = root.value(QStringLiteral("servers")).toArray();
        } else {
            // Fallback: try to delete group directly (maybe no servers or API error)
            servers = QJsonArray();
            qWarning() << "cascadeDeleteGroup: failed to get servers list, trying direct group delete";
        }

        std::function<void(int)> deleteNextServer = [this, servers, publicId, &deleteNextServer](int index) {
            if (index >= servers.size()) {
                // All servers deleted, now delete the group (no confirmation, already confirmed)
                deleteServerGroupDirect(publicId, false);
                return;
            }
            QJsonObject server = servers[index].toObject();
            QString serverPublicId = server.value(QStringLiteral("public_id")).toString();
            if (serverPublicId.isEmpty()) {
                deleteNextServer(index + 1);
                return;
            }

            QNetworkRequest req(QUrl(apiBaseUrl + QStringLiteral("/api/v1/infrastructure/servers/%1").arg(serverPublicId)));
            req.setRawHeader("Authorization", QByteArray("Bearer ") + token.toUtf8());
            req.setRawHeader("Accept", "application/json");
            req.setTransferTimeout(15000);

            auto *mgr = new QNetworkAccessManager(this);
            QNetworkReply *r = mgr->deleteResource(req);
            configureCertificatePinning(r, trustedCertificateFingerprint, this);
            connect(r, &QNetworkReply::finished, this, [this, r, mgr, &deleteNextServer, index, serverPublicId]() {
                const QJsonDocument doc = QJsonDocument::fromJson(r->readAll());
                const QJsonObject root = doc.isObject() ? doc.object() : QJsonObject();
                r->deleteLater();
                mgr->deleteLater();
                if (r->error() != QNetworkReply::NoError || !root.value(QStringLiteral("success")).toBool(false)) {
                    const QString msg = root.value(QStringLiteral("message")).toString(r->errorString());
                    QMessageBox::warning(this, QStringLiteral("Ошибка удаления сервера"),
                                         QStringLiteral("Сервер %1: %2").arg(serverPublicId).arg(msg));
                    return;
                }
                deleteNextServer(index + 1);
            });
        };

        deleteNextServer(0);
    });
}

void MainWindow::cascadeDeleteNetwork()
{
    QTreeWidgetItem *item = lastSelectedInfrastructureItem;
    if (!item || item->text(0) != QStringLiteral("Network")) {
        QMessageBox::information(this, QStringLiteral("Выбор"), QStringLiteral("Сначала выберите зону (Network) в дереве."));
        return;
    }
    const QString publicId = item->data(0, Qt::UserRole + 5).toString();
    if (publicId.isEmpty()) return;

    if (QMessageBox::question(this, QStringLiteral("Каскадное удаление зоны"),
                              QStringLiteral("Удалить зону \"%1\", ВСЕ группы и ВСЕ серверы в ней?\n\n"
                                             "Это действие удалит всю иерархию внутри зоны безвозвратно.")
                                  .arg(item->text(1)),
                              QMessageBox::Yes | QMessageBox::No) != QMessageBox::Yes)
        return;

    // Get all server groups in this network, then cascade delete each
    QNetworkRequest request(QUrl(apiBaseUrl + QStringLiteral("/api/v1/infrastructure/networks/%1/server-groups").arg(publicId)));
    request.setRawHeader("Authorization", QByteArray("Bearer ") + token.toUtf8());
    request.setRawHeader("Accept", "application/json");
    request.setTransferTimeout(15000);

    auto *manager = new QNetworkAccessManager(this);
    QNetworkReply *reply = manager->get(request);
    configureCertificatePinning(reply, trustedCertificateFingerprint, this);
    connect(reply, &QNetworkReply::finished, this, [this, reply, manager, publicId]() {
        const QJsonDocument document = QJsonDocument::fromJson(reply->readAll());
        const QJsonObject root = document.isObject() ? document.object() : QJsonObject();
        reply->deleteLater();
        manager->deleteLater();

        if (reply->error() != QNetworkReply::NoError || !root.value(QStringLiteral("success")).toBool(false)) {
            QMessageBox::warning(this, QStringLiteral("Ошибка"), QStringLiteral("Не удалось получить список групп."));
            return;
        }

        QJsonArray groups = root.value(QStringLiteral("server_groups")).toArray();

        std::function<void(int)> deleteNextGroup = [this, groups, publicId, &deleteNextGroup](int index) {
            if (index >= groups.size()) {
                // All groups deleted, now delete the network (no confirmation, already confirmed)
                deleteNetworkDirect(publicId, false);
                return;
            }
            QJsonObject group = groups[index].toObject();
            QString groupPublicId = group.value(QStringLiteral("public_id")).toString();
            if (groupPublicId.isEmpty()) {
                deleteNextGroup(index + 1);
                return;
            }

            // Cascade delete this group (which deletes its servers)
            QNetworkRequest req(QUrl(apiBaseUrl + QStringLiteral("/api/v1/infrastructure/server-groups/%1/servers").arg(groupPublicId)));
            req.setRawHeader("Authorization", QByteArray("Bearer ") + token.toUtf8());
            req.setRawHeader("Accept", "application/json");
            req.setTransferTimeout(15000);

            auto *mgr = new QNetworkAccessManager(this);
            QNetworkReply *r = mgr->get(req);
            configureCertificatePinning(r, trustedCertificateFingerprint, this);
            connect(r, &QNetworkReply::finished, this, [this, r, mgr, groupPublicId, &deleteNextGroup, index]() {
                const QJsonDocument doc = QJsonDocument::fromJson(r->readAll());
                const QJsonObject root = doc.isObject() ? doc.object() : QJsonObject();
                r->deleteLater();
                mgr->deleteLater();

                QJsonArray servers = root.value(QStringLiteral("servers")).toArray();

                std::function<void(int)> deleteNextServer = [this, servers, groupPublicId, &deleteNextGroup, &deleteNextServer, index](int sIndex) {
                    if (sIndex >= servers.size()) {
                        // All servers in this group deleted, delete the group
                        QNetworkRequest req2(QUrl(apiBaseUrl + QStringLiteral("/api/v1/infrastructure/server-groups/%1").arg(groupPublicId)));
                        req2.setRawHeader("Authorization", QByteArray("Bearer ") + token.toUtf8());
                        req2.setRawHeader("Accept", "application/json");
                        req2.setTransferTimeout(15000);

                        auto *mgr2 = new QNetworkAccessManager(this);
                        QNetworkReply *r2 = mgr2->deleteResource(req2);
                        configureCertificatePinning(r2, trustedCertificateFingerprint, this);
                        connect(r2, &QNetworkReply::finished, this, [this, r2, mgr2, &deleteNextGroup, index, groupPublicId]() {
                            const QJsonDocument doc = QJsonDocument::fromJson(r2->readAll());
                            const QJsonObject root = doc.isObject() ? doc.object() : QJsonObject();
                            r2->deleteLater();
                            mgr2->deleteLater();
                            if (r2->error() != QNetworkReply::NoError || !root.value(QStringLiteral("success")).toBool(false)) {
                                const QString msg = root.value(QStringLiteral("message")).toString(r2->errorString());
                                QMessageBox::warning(this, QStringLiteral("Ошибка удаления группы"),
                                                     QStringLiteral("Группа %1: %2").arg(groupPublicId).arg(msg));
                                return;
                            }
                            deleteNextGroup(index + 1);
                        });
                        return;
                    }
                    QJsonObject server = servers[sIndex].toObject();
                    QString serverPublicId = server.value(QStringLiteral("public_id")).toString();
                    if (serverPublicId.isEmpty()) {
                        deleteNextServer(sIndex + 1);
                        return;
                    }

                    QNetworkRequest req3(QUrl(apiBaseUrl + QStringLiteral("/api/v1/infrastructure/servers/%1").arg(serverPublicId)));
                    req3.setRawHeader("Authorization", QByteArray("Bearer ") + token.toUtf8());
                    req3.setRawHeader("Accept", "application/json");
                    req3.setTransferTimeout(15000);

                    auto *mgr3 = new QNetworkAccessManager(this);
                    QNetworkReply *r3 = mgr3->deleteResource(req3);
                    configureCertificatePinning(r3, trustedCertificateFingerprint, this);
                    connect(r3, &QNetworkReply::finished, this, [this, r3, mgr3, &deleteNextServer, sIndex, serverPublicId]() {
                        const QJsonDocument doc = QJsonDocument::fromJson(r3->readAll());
                        const QJsonObject root = doc.isObject() ? doc.object() : QJsonObject();
                        r3->deleteLater();
                        mgr3->deleteLater();
                        if (r3->error() != QNetworkReply::NoError || !root.value(QStringLiteral("success")).toBool(false)) {
                            const QString msg = root.value(QStringLiteral("message")).toString(r3->errorString());
                            QMessageBox::warning(this, QStringLiteral("Ошибка удаления сервера"),
                                                 QStringLiteral("Сервер %1: %2").arg(serverPublicId).arg(msg));
                            return;
                        }
                        deleteNextServer(sIndex + 1);
                    });
                };

                deleteNextServer(0);
            });
        };

        deleteNextGroup(0);
    });
}

void MainWindow::cascadeDeleteDataCenter()
{
    QTreeWidgetItem *item = lastSelectedInfrastructureItem;
    if (!item || item->text(0) != QStringLiteral("Data center")) {
        QMessageBox::information(this, QStringLiteral("Выбор"), QStringLiteral("Сначала выберите дата-центр в дереве."));
        return;
    }
    const QString publicId = item->data(0, Qt::UserRole + 5).toString();
    if (publicId.isEmpty()) return;

    if (QMessageBox::question(this, QStringLiteral("ПОЛНОЕ УДАЛЕНИЕ ДАТА-ЦЕНТРА"),
                              QStringLiteral("Удалить дата-центр \"%1\", ВСЕ зоны, ВСЕ группы и ВСЕ серверы?\n\n"
                                             "⚠️ ЭТО УДАЛИТ ВСЮ ИЕРАРХИЮ ВНУТРИ ДАТА-ЦЕНТРА БЕЗВОЗВРАТНО.\n"
                                             "Подтверждаете полное уничтожение?")
                                  .arg(item->text(1)),
                              QMessageBox::Yes | QMessageBox::No) != QMessageBox::Yes)
        return;

    // Get all networks in this data center
    QNetworkRequest request(QUrl(apiBaseUrl + QStringLiteral("/api/v1/infrastructure/data-centers/%1/networks").arg(publicId)));
    request.setRawHeader("Authorization", QByteArray("Bearer ") + token.toUtf8());
    request.setRawHeader("Accept", "application/json");
    request.setTransferTimeout(15000);

    auto *manager = new QNetworkAccessManager(this);
    QNetworkReply *reply = manager->get(request);
    configureCertificatePinning(reply, trustedCertificateFingerprint, this);
    connect(reply, &QNetworkReply::finished, this, [this, reply, manager, publicId]() {
        const QJsonDocument document = QJsonDocument::fromJson(reply->readAll());
        const QJsonObject root = document.isObject() ? document.object() : QJsonObject();
        reply->deleteLater();
        manager->deleteLater();

        if (reply->error() != QNetworkReply::NoError || !root.value(QStringLiteral("success")).toBool(false)) {
            QMessageBox::warning(this, QStringLiteral("Ошибка"), QStringLiteral("Не удалось получить список зон."));
            return;
        }

        QJsonArray networks = root.value(QStringLiteral("networks")).toArray();

        std::function<void(int)> deleteNextNetwork = [this, networks, publicId, &deleteNextNetwork](int index) {
            if (index >= networks.size()) {
                // All networks deleted, now delete the data center (no confirmation, already confirmed)
                deleteDataCenterDirect(publicId, false);
                return;
            }
            QJsonObject network = networks[index].toObject();
            QString networkPublicId = network.value(QStringLiteral("public_id")).toString();
            if (networkPublicId.isEmpty()) {
                deleteNextNetwork(index + 1);
                return;
            }

            // Use cascadeDeleteNetwork logic for this network
            QNetworkRequest req(QUrl(apiBaseUrl + QStringLiteral("/api/v1/infrastructure/networks/%1/server-groups").arg(networkPublicId)));
            req.setRawHeader("Authorization", QByteArray("Bearer ") + token.toUtf8());
            req.setRawHeader("Accept", "application/json");
            req.setTransferTimeout(15000);

            auto *mgr = new QNetworkAccessManager(this);
            QNetworkReply *r = mgr->get(req);
            configureCertificatePinning(r, trustedCertificateFingerprint, this);
            connect(r, &QNetworkReply::finished, this, [this, r, mgr, networkPublicId, &deleteNextNetwork, index]() {
                const QJsonDocument doc = QJsonDocument::fromJson(r->readAll());
                const QJsonObject root = doc.isObject() ? doc.object() : QJsonObject();
                r->deleteLater();
                mgr->deleteLater();

                QJsonArray groups = root.value(QStringLiteral("server_groups")).toArray();

                std::function<void(int)> deleteNextGroup = [this, groups, networkPublicId, &deleteNextNetwork, &deleteNextGroup, index](int gIndex) {
                    if (gIndex >= groups.size()) {
                        // All groups in this network deleted, delete the network
                        QNetworkRequest req2(QUrl(apiBaseUrl + QStringLiteral("/api/v1/infrastructure/networks/%1").arg(networkPublicId)));
                        req2.setRawHeader("Authorization", QByteArray("Bearer ") + token.toUtf8());
                        req2.setRawHeader("Accept", "application/json");
                        req2.setTransferTimeout(15000);

                        auto *mgr2 = new QNetworkAccessManager(this);
                        QNetworkReply *r2 = mgr2->deleteResource(req2);
                        configureCertificatePinning(r2, trustedCertificateFingerprint, this);
                        connect(r2, &QNetworkReply::finished, this, [this, r2, mgr2, &deleteNextNetwork, index, networkPublicId]() {
                            const QJsonDocument doc = QJsonDocument::fromJson(r2->readAll());
                            const QJsonObject root = doc.isObject() ? doc.object() : QJsonObject();
                            r2->deleteLater();
                            mgr2->deleteLater();
                            if (r2->error() != QNetworkReply::NoError || !root.value(QStringLiteral("success")).toBool(false)) {
                                const QString msg = root.value(QStringLiteral("message")).toString(r2->errorString());
                                QMessageBox::warning(this, QStringLiteral("Ошибка удаления зоны"),
                                                     QStringLiteral("Зона %1: %2").arg(networkPublicId).arg(msg));
                                return;
                            }
                            deleteNextNetwork(index + 1);
                        });
                        return;
                    }
                    QJsonObject group = groups[gIndex].toObject();
                    QString groupPublicId = group.value(QStringLiteral("public_id")).toString();
                    if (groupPublicId.isEmpty()) {
                        deleteNextGroup(gIndex + 1);
                        return;
                    }

                    // Get servers in this group
                    QNetworkRequest req3(QUrl(apiBaseUrl + QStringLiteral("/api/v1/infrastructure/server-groups/%1/servers").arg(groupPublicId)));
                    req3.setRawHeader("Authorization", QByteArray("Bearer ") + token.toUtf8());
                    req3.setRawHeader("Accept", "application/json");
                    req3.setTransferTimeout(15000);

                    auto *mgr3 = new QNetworkAccessManager(this);
                    QNetworkReply *r3 = mgr3->get(req3);
                    configureCertificatePinning(r3, trustedCertificateFingerprint, this);
                    connect(r3, &QNetworkReply::finished, this, [this, r3, mgr3, groupPublicId, &deleteNextGroup, gIndex]() {
                        const QJsonDocument doc = QJsonDocument::fromJson(r3->readAll());
                        const QJsonObject root = doc.isObject() ? doc.object() : QJsonObject();
                        r3->deleteLater();
                        mgr3->deleteLater();

                        QJsonArray servers = root.value(QStringLiteral("servers")).toArray();

                        std::function<void(int)> deleteNextServer = [this, servers, groupPublicId, &deleteNextGroup, &deleteNextServer, gIndex](int sIndex) {
                            if (sIndex >= servers.size()) {
                                // All servers deleted, delete the group
                                QNetworkRequest req4(QUrl(apiBaseUrl + QStringLiteral("/api/v1/infrastructure/server-groups/%1").arg(groupPublicId)));
                                req4.setRawHeader("Authorization", QByteArray("Bearer ") + token.toUtf8());
                                req4.setRawHeader("Accept", "application/json");
                                req4.setTransferTimeout(15000);

                                auto *mgr4 = new QNetworkAccessManager(this);
                                QNetworkReply *r4 = mgr4->deleteResource(req4);
                                configureCertificatePinning(r4, trustedCertificateFingerprint, this);
                                connect(r4, &QNetworkReply::finished, this, [this, r4, mgr4, &deleteNextGroup, gIndex, groupPublicId]() {
                                    const QJsonDocument doc = QJsonDocument::fromJson(r4->readAll());
                                    const QJsonObject root = doc.isObject() ? doc.object() : QJsonObject();
                                    r4->deleteLater();
                                    mgr4->deleteLater();
                                    if (r4->error() != QNetworkReply::NoError || !root.value(QStringLiteral("success")).toBool(false)) {
                                        const QString msg = root.value(QStringLiteral("message")).toString(r4->errorString());
                                        QMessageBox::warning(this, QStringLiteral("Ошибка удаления группы"),
                                                             QStringLiteral("Группа %1: %2").arg(groupPublicId).arg(msg));
                                        return;
                                    }
                                    deleteNextGroup(gIndex + 1);
                                });
                                return;
                            }
                            QJsonObject server = servers[sIndex].toObject();
                            QString serverPublicId = server.value(QStringLiteral("public_id")).toString();
                            if (serverPublicId.isEmpty()) {
                                deleteNextServer(sIndex + 1);
                                return;
                            }

                            QNetworkRequest req5(QUrl(apiBaseUrl + QStringLiteral("/api/v1/infrastructure/servers/%1").arg(serverPublicId)));
                            req5.setRawHeader("Authorization", QByteArray("Bearer ") + token.toUtf8());
                            req5.setRawHeader("Accept", "application/json");
                            req5.setTransferTimeout(15000);

                            auto *mgr5 = new QNetworkAccessManager(this);
                            QNetworkReply *r5 = mgr5->deleteResource(req5);
                            configureCertificatePinning(r5, trustedCertificateFingerprint, this);
                            connect(r5, &QNetworkReply::finished, this, [this, r5, mgr5, &deleteNextServer, sIndex, serverPublicId]() {
                                const QJsonDocument doc = QJsonDocument::fromJson(r5->readAll());
                                const QJsonObject root = doc.isObject() ? doc.object() : QJsonObject();
                                r5->deleteLater();
                                mgr5->deleteLater();
                                if (r5->error() != QNetworkReply::NoError || !root.value(QStringLiteral("success")).toBool(false)) {
                                    const QString msg = root.value(QStringLiteral("message")).toString(r5->errorString());
                                    QMessageBox::warning(this, QStringLiteral("Ошибка удаления сервера"),
                                                         QStringLiteral("Сервер %1: %2").arg(serverPublicId).arg(msg));
                                    return;
                                }
                                deleteNextServer(sIndex + 1);
                            });
                        };

                        deleteNextServer(0);
                    });
                };

                deleteNextGroup(0);
            });
        };

        deleteNextNetwork(0);
    });
}