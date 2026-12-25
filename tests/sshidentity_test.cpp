// The SSH key of this computer (common/sshidentity.*): storage and the commands
// that change authorized_keys on a server.
//
// The commands are run by a real POSIX shell when one is found (Git for
// Windows, WSL is not needed), in a temporary HOME.
//
//   cmake -DSERVERGUARD_TESTS=ON ... && sshidentity_test

#include "common/keyprotector.h"
#include "common/sshaccess.h"
#include "common/sshidentity.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QProcess>
#include <QProcessEnvironment>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QTest>

class SshIdentityTest : public QObject
{
    Q_OBJECT

private:
    QTemporaryDir directory_;
    QString keyPath() const { return directory_.filePath(QStringLiteral("keys/ssh_identity.dat")); }

    static QString shell()
    {
        const QString found = QStandardPaths::findExecutable(QStringLiteral("sh"));
        if (!found.isEmpty())
            return found;
        const QString git = QStringLiteral("C:/Program Files/Git/usr/bin/sh.exe");
        return QFile::exists(git) ? git : QString();
    }

    // Runs a command with HOME set to home; returns its output.
    static QString run(const QString& home, const QByteArray& command, int* exitCode = nullptr)
    {
        QProcess process;
        QProcessEnvironment environment = QProcessEnvironment::systemEnvironment();
        environment.insert(QStringLiteral("HOME"), home);
        // awk, grep, mktemp and tail come with the shell (Git for Windows keeps them next to sh.exe).
        environment.insert(QStringLiteral("PATH"), QFileInfo(shell()).absolutePath() + QDir::listSeparator()
                                                       + environment.value(QStringLiteral("PATH")));
        process.setProcessEnvironment(environment);
        process.start(shell(), {QStringLiteral("-c"), QString::fromLatin1(command)});
        process.waitForFinished(30000);
        if (exitCode)
            *exitCode = process.exitCode();
        return QString::fromUtf8(process.readAllStandardOutput() + process.readAllStandardError());
    }

    static QStringList keyLines(const QString& home)
    {
        QFile file(home + QStringLiteral("/.ssh/authorized_keys"));
        if (!file.open(QIODevice::ReadOnly))
            return {};
        return QString::fromLatin1(file.readAll()).split(QLatin1Char('\n'), Qt::SkipEmptyParts);
    }

    SshIdentity::Info identity()
    {
        SshIdentity::Info info;
        QString error;
        if (!SshIdentity::exists(keyPath()))
            [&] { QVERIFY2(SshIdentity::create(error, keyPath()), qPrintable(error)); }();
        [&] { QVERIFY2(SshIdentity::info(info, error, keyPath()), qPrintable(error)); }();
        return info;
    }

private slots:
    void initTestCase()
    {
        QVERIFY(directory_.isValid());
#ifndef Q_OS_WIN
        KeyProtector::useTestProtector(true);  // no keyring of the user yet, see keyprotector.h
#endif
    }

    void keyIsCreatedAndReadBack()
    {
        QString error;
        QVERIFY(!SshIdentity::exists(keyPath()));
        QVERIFY2(SshIdentity::create(error, keyPath()), qPrintable(error));

        SshIdentity::Info first;
        QVERIFY2(SshIdentity::info(first, error, keyPath()), qPrintable(error));
        QVERIFY(first.publicKey.startsWith(QStringLiteral("ssh-ed25519 AAAA")));
        QVERIFY(first.publicKey.contains(QStringLiteral(" serverguard@")));
        QVERIFY(first.fingerprint.startsWith(QStringLiteral("SHA256:")));

        SshIdentity::Key key;
        QVERIFY2(SshIdentity::load(key, error, keyPath()), qPrintable(error));
        QVERIFY(ssh_key_is_private(key.get()));

        SshIdentity::Info again;
        QVERIFY(SshIdentity::info(again, error, keyPath()));
        QCOMPARE(again.publicKey, first.publicKey);
    }

    void privateKeyIsNeverStoredInClear()
    {
        identity();
        QFile file(keyPath());
        QVERIFY(file.open(QIODevice::ReadOnly));
        const QByteArray stored = file.readAll();
        QVERIFY(!stored.contains("PRIVATE KEY"));
        QVERIFY(!stored.contains("openssh-key-v1"));
    }

    void changedFileIsRefused()
    {
        identity();
        const QString copy = directory_.filePath(QStringLiteral("changed.dat"));
        QFile::remove(copy);
        QVERIFY(QFile::copy(keyPath(), copy));
        QFile file(copy);
        QVERIFY(file.open(QIODevice::ReadWrite));
        QByteArray data = file.readAll();
        data[data.size() - 5] = static_cast<char>(data[data.size() - 5] ^ 0x01);
        file.seek(0);
        file.write(data);
        file.close();

        SshIdentity::Key key;
        QString error;
        QVERIFY(!SshIdentity::load(key, error, copy));
        QVERIFY(!key);
        QVERIFY(!error.isEmpty());
    }

    void replacingGivesAnotherKey()
    {
        const QString before = identity().publicKey;
        QString error;
        QVERIFY(SshIdentity::create(error, keyPath()));
        QVERIFY(identity().publicKey != before);
    }

    void removedKeyIsGone()
    {
        const QString path = directory_.filePath(QStringLiteral("removed/ssh_identity.dat"));
        QString error;
        QVERIFY(SshIdentity::create(error, path));
        QVERIFY(SshIdentity::remove(error, path));
        QVERIFY(!SshIdentity::exists(path));
        QVERIFY(SshIdentity::remove(error, path));  // nothing to delete is fine
        SshIdentity::Key key;
        QVERIFY(!SshIdentity::load(key, error, path));
    }

    void openSshAcceptsTheKeyAndAgreesOnTheFingerprint()
    {
        QString keygen = QStandardPaths::findExecutable(QStringLiteral("ssh-keygen"));
        if (keygen.isEmpty() && QFile::exists(QStringLiteral("C:/Program Files/Git/usr/bin/ssh-keygen.exe")))
            keygen = QStringLiteral("C:/Program Files/Git/usr/bin/ssh-keygen.exe");
        if (keygen.isEmpty())
            QSKIP("ssh-keygen (OpenSSH) not found");

        const SshIdentity::Info info = identity();
        QTemporaryDir work;
        QFile file(work.filePath(QStringLiteral("key.pub")));
        QVERIFY(file.open(QIODevice::WriteOnly));
        file.write(info.publicKey.toLatin1() + '\n');
        file.close();

        QProcess process;
        process.start(keygen, {QStringLiteral("-l"), QStringLiteral("-E"), QStringLiteral("sha256"), QStringLiteral("-f"),
                               file.fileName()});
        QVERIFY(process.waitForFinished(30000));
        const QString output = QString::fromLatin1(process.readAllStandardOutput());
        QCOMPARE(process.exitCode(), 0);
        QVERIFY2(output.contains(info.fingerprint) && output.contains(QStringLiteral("(ED25519)")), qPrintable(output));
    }

    void foreignTextNeverBecomesACommand()
    {
        const QString key = identity().publicKey;
        for (const QString& bad : {key + QStringLiteral("'; rm -rf ~; '"), key + QStringLiteral(" $(id)"),
                                   QStringLiteral("ssh-ed25519 AAAA'x comment"), QString(),
                                   QStringLiteral("ssh-dss AAAAB3 comment")})
        {
            QVERIFY2(SshIdentity::authorizeCommand(bad).isEmpty(), qPrintable(bad));
            QVERIFY2(SshIdentity::revokeCommand(bad).isEmpty(), qPrintable(bad));
        }
    }

    void keyIsAddedOnceWithRestrictionsAndRemovedAlone()
    {
        if (shell().isEmpty())
            QSKIP("No POSIX shell (Git for Windows) found");

        QTemporaryDir home;
        QVERIFY(QDir(home.path()).mkpath(QStringLiteral(".ssh")));
        // Another key of the administrator, without a final newline.
        const QByteArray other = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOtherKeyOfTheAdministrator admin@laptop";
        QFile existing(home.filePath(QStringLiteral(".ssh/authorized_keys")));
        QVERIFY(existing.open(QIODevice::WriteOnly));
        existing.write(other);
        existing.close();

        const QString key = identity().publicKey;
        int exitCode = -1;
        QString output = run(home.path(), SshIdentity::authorizeCommand(key), &exitCode);
        QCOMPARE(exitCode, 0);
        QVERIFY2(output.contains(QLatin1String(SshIdentity::KeyAddedMarker)), qPrintable(output));
        run(home.path(), SshIdentity::authorizeCommand(key));  // a second time changes nothing

        QStringList lines = keyLines(home.path());
        QCOMPARE(lines.size(), 2);
        QCOMPARE(lines.at(0).toLatin1(), other);  // not joined to the new line
        QCOMPARE(lines.at(1), QLatin1String(SshIdentity::AuthorizedKeyOptions) + QLatin1Char(' ') + key);

        output = run(home.path(), SshIdentity::revokeCommand(key), &exitCode);
        QCOMPARE(exitCode, 0);
        QVERIFY2(output.contains(QLatin1String(SshIdentity::KeyRemovedMarker)), qPrintable(output));
        lines = keyLines(home.path());
        QCOMPARE(lines, QStringList{QString::fromLatin1(other)});
        QVERIFY(QDir(home.filePath(QStringLiteral(".ssh"))).entryList({QStringLiteral(".serverguard.*")},
                                                                      QDir::Files | QDir::Hidden).isEmpty());
    }

    void keyWithOtherOptionsIsStillRecognized()
    {
        if (shell().isEmpty())
            QSKIP("No POSIX shell (Git for Windows) found");

        QTemporaryDir home;
        QVERIFY(QDir(home.path()).mkpath(QStringLiteral(".ssh")));
        const QString key = identity().publicKey;
        // Added by hand by an administrator, with another comment.
        const QString blob = key.section(QLatin1Char(' '), 1, 1);
        QFile file(home.filePath(QStringLiteral(".ssh/authorized_keys")));
        QVERIFY(file.open(QIODevice::WriteOnly));
        file.write(("from=\"10.0.0.0/8\" ssh-ed25519 " + blob + " added-by-hand\n").toLatin1());
        file.close();

        run(home.path(), SshIdentity::authorizeCommand(key));
        QCOMPARE(keyLines(home.path()).size(), 1);  // already there: not added twice
        run(home.path(), SshIdentity::revokeCommand(key));
        QVERIFY(keyLines(home.path()).isEmpty());
    }

    void removingFromAServerWithoutKeysSucceeds()
    {
        if (shell().isEmpty())
            QSKIP("No POSIX shell (Git for Windows) found");
        QTemporaryDir home;
        int exitCode = -1;
        const QString output = run(home.path(), SshIdentity::revokeCommand(identity().publicKey), &exitCode);
        QCOMPARE(exitCode, 0);
        QVERIFY(output.contains(QLatin1String(SshIdentity::KeyRemovedMarker)));
    }

    // ---- SshAccess: the way to sign in, for every server ----

    void everyServerKeepsItsOwnAccess()
    {
        using SshAccess::Method;
        const QString path = directory_.filePath(QStringLiteral("access/ssh_access.dat"));
        const QString host = QStringLiteral("Server.example");
        const QString root = QStringLiteral("root");
        const QString key = QStringLiteral("D:/keys/\u043a\u043b\u044e\u0447");
        QString error;
        SshAccess::Choice choice;

        QVERIFY(SshAccess::load(host, 22, root, choice, error, path));  // no file yet
        QCOMPARE(choice.method, Method::Automatic);

        QVERIFY2(SshAccess::save(host, 22, root, {Method::KeyFile, key}, error, path), qPrintable(error));
        QVERIFY2(SshAccess::save(host, 2222, root, {Method::Password, {}}, error, path), qPrintable(error));

        QVERIFY(SshAccess::load(host.toLower(), 22, root, choice, error, path));
        QCOMPARE(choice.method, Method::KeyFile);
        QCOMPARE(choice.keyFile, key);
        QVERIFY(SshAccess::load(host, 2222, root, choice, error, path));
        QCOMPARE(choice.method, Method::Password);
        QVERIFY(SshAccess::load(host, 22, QStringLiteral("admin"), choice, error, path));
        QCOMPARE(choice.method, Method::Automatic);

        QVERIFY(SshAccess::save(host, 22, root, {}, error, path));
        QVERIFY(SshAccess::load(host, 22, root, choice, error, path));
        QCOMPARE(choice.method, Method::Automatic);
    }

    void userOfCentralIsRemembered()
    {
        const QString path = directory_.filePath(QStringLiteral("account/ssh_access.dat"));
        const QString host = QStringLiteral("Central.example.com");
        SshAccess::Account account{QStringLiteral("root"), 22};
        QString error;
        QVERIFY(SshAccess::loadAccount(host, account, error, path));
        QCOMPARE(account.user, QStringLiteral("root"));  // nothing remembered: unchanged

        QVERIFY2(SshAccess::saveAccount(host, {QStringLiteral("admin"), 2222}, error, path), qPrintable(error));
        QVERIFY(SshAccess::save(host, 2222, QStringLiteral("admin"), {SshAccess::Method::Password, {}}, error, path));
        QVERIFY(SshAccess::loadAccount(host.toLower(), account, error, path));
        QCOMPARE(account.user, QStringLiteral("admin"));
        QCOMPARE(account.port, 2222u);
        SshAccess::Choice choice;
        QVERIFY(SshAccess::load(host, 2222, account.user, choice, error, path));
        QCOMPARE(choice.method, SshAccess::Method::Password);
    }

    void sudoRuleIsPlacedOnlyAfterItsCheck()
    {
        if (shell().isEmpty())
            QSKIP("No POSIX shell was found");
        for (const char* bad : {"", "a b", "a.b", "-a", "a;id", "a\n", "a'b", "$(id)"})
            QVERIFY2(SshAccess::allowSudoCommand(QString::fromLatin1(bad)).isEmpty(), bad);

        QTemporaryDir home;
        const QString user = QStringLiteral("deploy");
        const QString rule = home.filePath(QStringLiteral("serverguard-deploy"));
        // The folder of sudo is replaced with a temporary one, visudo with its answer.
        const auto change = [&](QByteArray command, const char* visudo)
        {
            [&] { QVERIFY(!command.isEmpty() && !command.contains('\'')); }();
            command.replace("/etc/sudoers.d", "$HOME");
            int exitCode = -1;
            run(home.path(), QByteArray("visudo() { ") + visudo + "; }; " + command, &exitCode);
            return exitCode;
        };

        QVERIFY(change(SshAccess::allowSudoCommand(user), "return 1") != 0);
        QVERIFY(QDir(home.path()).entryList(QDir::Files | QDir::Hidden).isEmpty());

        QCOMPARE(change(SshAccess::allowSudoCommand(user), "return 0"), 0);
        QCOMPARE(QDir(home.path()).entryList(QDir::Files | QDir::Hidden).size(), 1);
        QFile file(rule);
        QVERIFY(file.open(QIODevice::ReadOnly));
        QCOMPARE(file.readAll(), QByteArray("deploy ALL=(root) NOPASSWD: ALL\n"));
        file.close();

        QFile::setPermissions(rule, QFile::ReadOwner | QFile::WriteOwner);
        QCOMPARE(change(SshAccess::forbidSudoCommand(user), "return 0"), 0);
        QVERIFY(!QFile::exists(rule));
    }

    void otherFilesAreNotTakenForAKey_data()
    {
        QTest::addColumn<QByteArray>("content");
        QTest::newRow("public") << QByteArray("ssh-ed25519 AAAA me@pc\n");
        QTest::newRow("putty") << QByteArray("PuTTY-User-Key-File-3: ssh-ed25519\r\nEncryption: none\r\n");
        QTest::newRow("text") << QByteArray("hello");
        QTest::newRow("empty") << QByteArray();
    }

    void otherFilesAreNotTakenForAKey()
    {
        QFETCH(QByteArray, content);
        const QString path = directory_.filePath(QStringLiteral("not_a_key"));
        QFile file(path);
        QVERIFY(file.open(QIODevice::WriteOnly | QIODevice::Truncate));
        file.write(content);
        file.close();
        QString error;
        QVERIFY(!SshAccess::checkKeyFile(path, error));
        QVERIFY(!error.isEmpty());
        QVERIFY(!SshAccess::checkKeyFile(directory_.filePath(QStringLiteral("missing")), error));
        QVERIFY(!SshAccess::checkKeyFile(directory_.path(), error));
    }

    void keyFilesOfOpenSshAreRead_data()
    {
        QTest::addColumn<QStringList>("options");
        QTest::addColumn<QString>("passphrase");
        const QString secret = QStringLiteral("correct horse");
        QTest::newRow("ed25519") << QStringList{"-t", "ed25519"} << QString();
        QTest::newRow("ed25519 passphrase") << QStringList{"-t", "ed25519"} << secret;
        QTest::newRow("rsa pem") << QStringList{"-t", "rsa", "-b", "2048", "-m", "PEM"} << QString();
        QTest::newRow("rsa pem passphrase") << QStringList{"-t", "rsa", "-b", "2048", "-m", "PEM"} << secret;
        QTest::newRow("ecdsa pkcs8 passphrase") << QStringList{"-t", "ecdsa", "-m", "PKCS8"} << secret;
    }

    void keyFilesOfOpenSshAreRead()
    {
        QFETCH(QStringList, options);
        QFETCH(QString, passphrase);
        QString keygen = QStandardPaths::findExecutable(QStringLiteral("ssh-keygen"));
        if (keygen.isEmpty() && QFile::exists(QStringLiteral("C:/Program Files/Git/usr/bin/ssh-keygen.exe")))
            keygen = QStringLiteral("C:/Program Files/Git/usr/bin/ssh-keygen.exe");
        if (keygen.isEmpty())
            QSKIP("ssh-keygen was not found");

        const QString made = directory_.filePath(QStringLiteral("made"));
        QFile::remove(made);
        QFile::remove(made + QStringLiteral(".pub"));
        QCOMPARE(QProcess::execute(keygen, options + QStringList{"-q", "-N", passphrase, "-f", made}), 0);
        // A folder with Cyrillic letters, as in the home folder of many people.
        const QString folder = directory_.filePath(QStringLiteral("\u043a\u043b\u044e\u0447\u0438"));
        QVERIFY(QDir().mkpath(folder));
        const QString path = folder + QStringLiteral("/id");
        QFile::remove(path);
        QVERIFY(QFile::rename(made, path));

        QString error;
        QVERIFY2(SshAccess::checkKeyFile(path, error), qPrintable(error));

        // The first answer is wrong: the question is asked again.
        int asked = 0;
        SshIdentity::Key key;
        const auto ask = [&](bool wrongBefore, QString& typed)
        {
            [&] { QCOMPARE(wrongBefore, asked > 0); }();
            typed = asked++ == 0 ? QStringLiteral("wrong") : passphrase;
            return true;
        };
        QVERIFY2(SshAccess::loadKeyFile(path, ask, key, error), qPrintable(error));
        QVERIFY(ssh_key_is_private(key.get()));
        QCOMPARE(asked, passphrase.isEmpty() ? 0 : 2);

        if (!passphrase.isEmpty())
        {
            QVERIFY(!SshAccess::loadKeyFile(path, [](bool, QString&) { return false; }, key, error));
            QVERIFY(!key);
        }
    }
};

QTEST_GUILESS_MAIN(SshIdentityTest)
#include "sshidentity_test.moc"
