#include "auth/startup/startwindow.h"
#include "common/i18n/language.h"
#include "common/theme/theme.h"
#include "super_admin/updates/programupdate.h"

#include <QApplication>
#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QMutex>
#include <QMutexLocker>
#include <QTextStream>

namespace
{

// Пишет все сообщения Qt (qDebug, qWarning, qCritical) в файл
// %TEMP%\serverguard_client.log. Нужен, потому что в Windows
// вывод qDebug не виден в Qt Creator при обычном запуске.
// Размер ограничен: при превышении остаётся один предыдущий файл (.old).
constexpr qint64 kMaxLogSize = 2 * 1024 * 1024;

void fileLogHandler(QtMsgType type,
                    const QMessageLogContext &,
                    const QString &message)
{
    static QMutex mutex;
    static QFile file(
        QDir::tempPath() + QStringLiteral("/serverguard_client.log"));
    static const bool opened =
        file.open(QIODevice::Append | QIODevice::Text);

    if (!opened)
        return;

    const char *level = "DEBUG";

    switch (type)
    {
    case QtInfoMsg:
        level = "INFO";
        break;
    case QtWarningMsg:
        level = "WARN";
        break;
    case QtCriticalMsg:
        level = "ERROR";
        break;
    case QtFatalMsg:
        level = "FATAL";
        break;
    default:
        break;
    }

    QMutexLocker locker(&mutex);

    if (file.size() > kMaxLogSize)
    {
        const QString name = file.fileName();
        file.close();
        QFile::remove(name + QStringLiteral(".old"));
        QFile::rename(name, name + QStringLiteral(".old"));
        if (!file.open(QIODevice::Append | QIODevice::Text))
            return;
    }

    QTextStream out(&file);
    out << QDateTime::currentDateTime().toString(
        QStringLiteral("yyyy-MM-dd HH:mm:ss.zzz"))
        << " [" << level << "] " << message << Qt::endl;

    // Сбрасываем буфер сразу, чтобы лог сохранился даже при падении.
    out.flush();
    file.flush();
}

} // namespace

int main(int argc, char *argv[])
{
    qInstallMessageHandler(fileLogHandler);
    qInfo() << "main() started";

    QApplication app(argc, argv);

    QCoreApplication::setOrganizationName(
        "ServerGuard"
        );

    QCoreApplication::setApplicationName(
        "ServerGuard"
        );

    Theme::install(app);
    Language::install();

    qInfo() << "QApplication created";

    StartWindow startWindow;
    startWindow.show();

    qInfo() << "StartWindow shown, entering event loop";
    app.setQuitOnLastWindowClosed(false);
    ProgramUpdate::started(app.arguments());
    const int result = app.exec();

    qInfo() << "Event loop finished with code" << result;

    return result;
}