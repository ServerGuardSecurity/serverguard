#ifndef CENTRALBUILD_H
#define CENTRALBUILD_H

#include <QByteArray>
#include <QCryptographicHash>
#include <QDir>
#include <QDirIterator>
#include <QFile>
#include <QString>
#include <QStringList>

// A fingerprint of the files of Central. The update stores it on Central
// (fastapi/build.txt), so that changed files are offered even when the version
// number is the same. Line endings do not count.
inline QString centralBuild(const QString& fastapiDirectory)
{
    const QDir root(fastapiDirectory);
    QStringList names;
    QDirIterator iterator(root.path(), {QStringLiteral("*.py"), QStringLiteral("*.sql"), QStringLiteral("*.sh")},
                          QDir::Files, QDirIterator::Subdirectories);
    while (iterator.hasNext())
    {
        const QString name = root.relativeFilePath(iterator.next());
        const QStringList parts = name.split('/');
        if (!parts.contains(QStringLiteral("__pycache__")) && !parts.contains(QStringLiteral(".venv")))
            names.append(name);
    }
    if (names.isEmpty())
        return {};
    names.sort();

    QCryptographicHash hash(QCryptographicHash::Sha256);
    for (const QString& name : std::as_const(names))
    {
        QFile file(root.filePath(name));
        if (!file.open(QIODevice::ReadOnly))
            return {};
        QByteArray content = file.readAll();
        content.replace("\r\n", "\n");
        hash.addData(name.toUtf8() + '\0' + content + '\0');
    }
    return QString::fromLatin1(hash.result().toHex());
}

#endif // CENTRALBUILD_H
