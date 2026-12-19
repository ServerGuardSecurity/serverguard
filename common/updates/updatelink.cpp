#include "updatelink.h"

#include <QApplication>
#include <QDebug>
#include <QLocalServer>
#include <QLocalSocket>
#include <QTimer>
#include <QWidget>

#include <windows.h>

namespace
{

// As long as the window has to live before the new version counts as working.
constexpr int kHealthyAfterMs = 5000;

bool isBusy()
{
    // Set while a server is being installed over SSH: interrupting that would leave it half done.
    const QWidgetList windows = QApplication::topLevelWidgets();
    return std::any_of(windows.begin(), windows.end(), [](const QWidget *window) { return window->property("busy").toBool(); });
}

void answer(QLocalSocket *socket)
{
    if (!socket->canReadLine())
        return;
    const bool quit = socket->readLine().trimmed() == "quit" && !isBusy();
    socket->write(quit ? "closing\n" : "busy\n");
    socket->flush();
    if (quit)
    {
        qInfo() << "Closing for an update";
        QTimer::singleShot(200, qApp, &QCoreApplication::quit);
    }
}

} // namespace

void UpdateLink::start(QApplication& app)
{
    auto *server = new QLocalServer(&app);
    server->setSocketOptions(QLocalServer::UserAccessOption);  // nobody else on this computer
    QObject::connect(server, &QLocalServer::newConnection, server, [server]()
                     {
                         while (QLocalSocket *socket = server->nextPendingConnection())
                         {
                             QObject::connect(socket, &QLocalSocket::disconnected, socket, &QObject::deleteLater);
                             QObject::connect(socket, &QLocalSocket::readyRead, socket, [socket]() { answer(socket); });
                             answer(socket);
                         }
                     });
    if (!server->listen(QStringLiteral("ServerGuardCentral-%1").arg(QCoreApplication::applicationPid())))
        qWarning() << "The updater cannot reach this program:" << server->errorString();

    const QStringList arguments = QCoreApplication::arguments();
    const qsizetype position = arguments.indexOf(QStringLiteral("--update-check"));
    if (position < 0 || position + 1 >= arguments.size())
        return;
    const std::wstring name = L"Local\\ServerGuardUpdate-" + arguments.at(position + 1).toStdWString();
    QTimer::singleShot(kHealthyAfterMs, &app, [name]()
                       {
                           if (const HANDLE event = OpenEventW(EVENT_MODIFY_STATE, FALSE, name.c_str()))
                           {
                               SetEvent(event);
                               CloseHandle(event);
                           }
                       });
}
