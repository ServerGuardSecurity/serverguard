#include "programupdate.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMessageBox>
#include <QObject>
#include <QProcess>
#include <QRegularExpression>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QVersionNumber>

#include <memory>

#ifdef Q_OS_WIN
#include <windows.h>
#endif

namespace
{

const QString kArchive = QStringLiteral("ServerGuard.zip");

#ifdef Q_OS_WIN

// Waits for the program to end and exchanges the directories. The new version
// reports by creating the file $Started. If it does not, the old one comes back.
const char *kExchangeScript = R"ps(param([int]$Id, [string]$Root, [string]$Started)
$ErrorActionPreference = 'Stop'
Set-Location $env:TEMP
$old = "$Root.old"
$new = "$Root.new"
function Move-Directory($From, $To) {
    for ($i = 0; ; $i++) {
        try { Move-Item -LiteralPath $From -Destination $To; return }
        catch { if ($i -ge 20) { throw }; Start-Sleep -Milliseconds 500 }
    }
}
function Start-Program([string[]]$List) {
    Start-Process -FilePath "$Root\bin\Server.exe" -WorkingDirectory "$Root\bin" -ArgumentList $List -PassThru
}
for ($i = 0; $i -lt 120 -and (Get-Process -Id $Id -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Milliseconds 500 }
$moved = $false
try {
    if (Test-Path -LiteralPath $old) { Remove-Item -LiteralPath $old -Recurse -Force }
    Move-Directory $Root $old
    $moved = $true
    Move-Directory $new $Root
    $process = Start-Program @('--updated', ('"' + $Started + '"'))
    # A virus scanner may look at the new files for a while before they start.
    for ($i = 0; $i -lt 240 -and -not (Test-Path -LiteralPath $Started) -and -not $process.HasExited; $i++) { Start-Sleep -Milliseconds 500 }
    if (-not (Test-Path -LiteralPath $Started)) {
        Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 1
        throw 'The new version did not start.'
    }
}
catch {
    if ($moved) {
        if (Test-Path -LiteralPath $Root) { Move-Directory $Root $new }
        Move-Directory $old $Root
    }
    Start-Program @('--update-failed') | Out-Null
}
)ps";

#endif // Q_OS_WIN

void hideConsole(QProcess& process)
{
#ifdef Q_OS_WIN
    process.setCreateProcessArgumentsModifier([](QProcess::CreateProcessArguments *arguments)
                                              { arguments->flags |= CREATE_NO_WINDOW; });
#else
    Q_UNUSED(process);  // no console window to hide
#endif
}

QString findGh()
{
    const QString path = QStandardPaths::findExecutable(QStringLiteral("gh"));
    if (!path.isEmpty())
        return path;
#ifdef Q_OS_WIN
    const QString usual = QStringLiteral("C:/Program Files/GitHub CLI/gh.exe");
    return QFileInfo::exists(usual) ? usual : QString();
#else
    return {};
#endif
}

using Finished = std::function<void(bool ok, const QByteArray& output, const QString& error)>;

void run(const QString& program, const QStringList& arguments, QObject *receiver, const Finished& done)
{
    auto *process = new QProcess(receiver);
    hideConsole(*process);
    QObject::connect(process, &QProcess::errorOccurred, receiver, [process, done](QProcess::ProcessError error)
                     {
                         if (error != QProcess::FailedToStart)
                             return;  // "finished" follows
                         process->deleteLater();
                         done(false, {}, process->errorString());
                     });
    QObject::connect(process, &QProcess::finished, receiver, [process, done](int code, QProcess::ExitStatus status)
                     {
                         process->deleteLater();
                         done(status == QProcess::NormalExit && code == 0, process->readAllStandardOutput(),
                              QString::fromUtf8(process->readAllStandardError()).trimmed());
                     });
    process->start(program, arguments);
    process->closeWriteChannel();
}

QString explain(const QString& error)
{
    if (error.contains(QLatin1String("release not found")))
        return QObject::tr("There are no releases yet.");
    if (error.contains(QLatin1String("gh auth login")) || error.contains(QLatin1String("401")))
        return QObject::tr("Not signed in to GitHub. Run in a terminal: gh auth login");
    if (error.contains(QLatin1String("Could not resolve to a Repository")))
        return QObject::tr("Your GitHub account does not have access to the project repository.");
    return QObject::tr("GitHub did not answer: ") + error.left(300);
}

#ifdef Q_OS_WIN

// <root>/bin/Server.exe, as release.ps1 packs it. Empty for a program that runs
// from a build directory: the sources are there, it must not be exchanged.
QString packageRoot()
{
    const QDir bin(QCoreApplication::applicationDirPath());
    if (bin.dirName().compare(QLatin1String("bin"), Qt::CaseInsensitive) != 0 || !bin.exists(QStringLiteral("qt.conf"))
        || !bin.exists(QStringLiteral("installer/fastapi/auth_api.py")))
        return {};
    return QDir::cleanPath(bin.filePath(QStringLiteral("..")));
}

QString sha256(const QString& path)
{
    QFile file(path);
    QCryptographicHash hash(QCryptographicHash::Sha256);
    return file.open(QIODevice::ReadOnly) && hash.addData(&file) ? QString::fromLatin1(hash.result().toHex()) : QString();
}

#endif // Q_OS_WIN

} // namespace

QString ProgramUpdate::currentVersion()
{
    return QStringLiteral(SERVERGUARD_VERSION);
}

bool ProgramUpdate::isNewer(const QString& version)
{
    return QVersionNumber::fromString(version) > QVersionNumber::fromString(currentVersion());
}

void ProgramUpdate::look(QObject *receiver, const std::function<void(const Release&)>& done)
{
    const QString gh = findGh();
    if (gh.isEmpty())
    {
        Release none;
        none.error = QObject::tr("GitHub CLI (gh) is not installed: https://cli.github.com");
        done(none);
        return;
    }
    run(gh, {QStringLiteral("release"), QStringLiteral("view"), QStringLiteral("-R"), QStringLiteral(SERVERGUARD_RELEASES),
             QStringLiteral("--json"), QStringLiteral("tagName,body,assets")}, receiver,
        [done](bool ok, const QByteArray& output, const QString& error)
        {
            Release found;
            const QJsonObject answer = QJsonDocument::fromJson(output).object();
            const QString tag = answer.value(QStringLiteral("tagName")).toString();
            static const QRegularExpression valid(QStringLiteral("^v[0-9]+\\.[0-9]+\\.[0-9]+$"));
            for (const QJsonValue& value : answer.value(QStringLiteral("assets")).toArray())
            {
                const QJsonObject asset = value.toObject();
                if (asset.value(QStringLiteral("name")).toString() != kArchive)
                    continue;
                found.size = static_cast<qint64>(asset.value(QStringLiteral("size")).toDouble());
                found.sha256 = asset.value(QStringLiteral("digest")).toString().section(':', 1).toLower();
            }
            if (!ok)
                found.error = explain(error);
            else if (!valid.match(tag).hasMatch() || found.sha256.size() != 64)
                found.error = QObject::tr("The latest release on GitHub was not made with release.cmd.");
            else
            {
                found.version = tag.mid(1);
                found.notes = answer.value(QStringLiteral("body")).toString().trimmed();
            }
            done(found);
        });
}

void ProgramUpdate::install(const Release& release, QObject *receiver, const std::function<void(const QString&)>& done)
{
#ifndef Q_OS_WIN
    // The package for Linux and the exchange of its files come later, see docs/CROSS_PLATFORM_PLAN.md.
    Q_UNUSED(release);
    Q_UNUSED(receiver);
    done(QObject::tr("On this system the program cannot update itself yet. Download the new version from GitHub "
                     "Releases and replace the program folder."));
#else
    const QString root = packageRoot();
    if (root.isEmpty())
    {
        done(QObject::tr("The program is running from the build folder and cannot update itself there. Download "
                         "ServerGuard.zip from GitHub Releases, unpack it and run bin\\Server.exe from there."));
        return;
    }
    const QString fresh = root + QStringLiteral(".new");
    if ((QFileInfo::exists(fresh) && !QDir(fresh).removeRecursively()) || !QDir().mkpath(fresh))
    {
        done(QObject::tr("No permission to change the folder %1. Move the program, for example, to Documents.")
                 .arg(QDir::toNativeSeparators(QFileInfo(root).path())));
        return;
    }
    const auto temporary = std::make_shared<QTemporaryDir>();
    const QString archive = temporary->filePath(kArchive);

    run(findGh(), {QStringLiteral("release"), QStringLiteral("download"), QStringLiteral("v") + release.version, QStringLiteral("-R"),
                   QStringLiteral(SERVERGUARD_RELEASES), QStringLiteral("-p"), kArchive, QStringLiteral("-D"), temporary->path()}, receiver,
        [=](bool ok, const QByteArray&, const QString& error)
        {
            if (!ok)
                return done(explain(error));
            if (sha256(archive) != release.sha256)
                return done(QObject::tr("The archive was downloaded with an error. Try again."));
            run(qEnvironmentVariable("SystemRoot", QStringLiteral("C:/Windows")) + QStringLiteral("/System32/tar.exe"),
                {QStringLiteral("-xf"), archive, QStringLiteral("-C"), fresh}, receiver,
                [=](bool unpacked, const QByteArray&, const QString& problem)
                {
                    (void)temporary;  // the archive is needed until here
                    if (!unpacked || !QFileInfo::exists(fresh + QStringLiteral("/bin/Server.exe")))
                        return done(QObject::tr("The archive was not unpacked: ") + problem);

                    const QString script = QDir::temp().filePath(QStringLiteral("serverguard_update.ps1"));
                    const QString mark = QDir::temp().filePath(QStringLiteral("serverguard_update_started"));
                    QFile::remove(mark);
                    QFile file(script);
                    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate) || file.write(kExchangeScript) < 0)
                        return done(QObject::tr("Cannot write to the temporary folder."));
                    file.close();

                    QProcess process;
                    hideConsole(process);
                    process.setProgram(qEnvironmentVariable("SystemRoot", QStringLiteral("C:/Windows"))
                                       + QStringLiteral("/System32/WindowsPowerShell/v1.0/powershell.exe"));
                    process.setArguments({QStringLiteral("-NoProfile"), QStringLiteral("-ExecutionPolicy"), QStringLiteral("Bypass"),
                                          QStringLiteral("-File"), QDir::toNativeSeparators(script),
                                          QStringLiteral("-Id"), QString::number(QCoreApplication::applicationPid()),
                                          QStringLiteral("-Root"), QDir::toNativeSeparators(root),
                                          QStringLiteral("-Started"), QDir::toNativeSeparators(mark)});
                    process.setWorkingDirectory(QDir::tempPath());
                    done(process.startDetached() ? QString() : QObject::tr("Replacing the files did not start."));
                });
        });
#endif
}

void ProgramUpdate::started(const QStringList& arguments)
{
    const qsizetype place = arguments.indexOf(QStringLiteral("--updated"));
    if (place > 0 && place + 1 < arguments.size())
    {
        QFile mark(arguments.at(place + 1));
        if (mark.open(QIODevice::WriteOnly))
            mark.write("ok");
    }
    if (arguments.contains(QStringLiteral("--update-failed")))
        QMessageBox::warning(nullptr, QStringLiteral("ServerGuard"),
                             QObject::tr("The new version did not start. The previous one, %1, was restored.").arg(currentVersion()));
}
