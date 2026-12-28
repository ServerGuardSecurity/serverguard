// The SSH terminal of the Desktop (stage 6).
//
// Without a network: the screen of TerminalWidget (libvterm), the keys it
// sends, the scrollback and the selection.
//
// With an SSH server for tests (never a real one):
//     SERVERGUARD_TEST_SSH=user@127.0.0.1:2222:/path/to/private_key terminal_test
// a real shell with a PTY through SshPtyChannel: a command, a resize, the end;
// the same server as its own bastion (SshJump). With
// sign-in with an SSH certificate (SERVERGUARD_TEST_SSH_CA, see the test).

#include "common/ssh/sshcertificate.h"
#include "common/ssh/sshjump.h"
#include "common/ssh/sshptychannel.h"
#include "common/terminal/terminalwidget.h"

#include <libssh/libssh.h>

#include <QApplication>
#include <QElapsedTimer>
#include <QFile>
#include <QProcess>
#include <QTemporaryDir>
#include <QKeyEvent>
#include <QTest>

namespace
{

struct Target
{
    QString user, host;
    int port = 22;
    QByteArray keyFile;
};

bool target(Target& result)
{
    const QString text = qEnvironmentVariable("SERVERGUARD_TEST_SSH");
    if (text.isEmpty())
        return false;
    result.user = text.section(u'@', 0, 0);
    result.host = text.section(u'@', 1).section(u':', 0, 0);
    result.port = text.section(u'@', 1).section(u':', 1, 1).toInt();
    result.keyFile = text.section(u'@', 1).section(u':', 2).toUtf8();
    return true;
}

// A libssh session to the test server; with socket: through it (the jump).
ssh_session connectTo(const Target& target, socket_t socket = SSH_INVALID_SOCKET)
{
    ssh_session session = ssh_new();
    const QByteArray host = target.host.toUtf8(), user = target.user.toUtf8();
    ssh_options_set(session, SSH_OPTIONS_HOST, host.constData());
    ssh_options_set(session, SSH_OPTIONS_PORT, &target.port);
    ssh_options_set(session, SSH_OPTIONS_USER, user.constData());
    if (socket != SSH_INVALID_SOCKET)
        ssh_options_set(session, SSH_OPTIONS_FD, &socket);
    if (ssh_connect(session) != SSH_OK)
    {
        ssh_free(session);
        return nullptr;
    }
    return session;
}

int signIn(ssh_session session, const QByteArray& keyFile, const QByteArray& certificate = QByteArray())
{
    ssh_key key = nullptr;
    if (ssh_pki_import_privkey_file(keyFile.constData(), nullptr, nullptr, nullptr, &key) != SSH_OK)
        return -100;
    if (!certificate.isEmpty() && !SshCertificate::attach(key, certificate))
    {
        ssh_key_free(key);
        return -200;
    }
    const int result = ssh_userauth_publickey(session, nullptr, key);
    ssh_key_free(key);
    return result;
}

bool waitFor(const std::function<bool()>& done, int milliseconds = 8000)
{
    QElapsedTimer timer;
    timer.start();
    while (!done() && timer.elapsed() < milliseconds)
        QTest::qWait(20);
    return done();
}

}

class TerminalTest : public QObject
{
    Q_OBJECT

private slots:
    void screenShowsTextAndColours()
    {
        TerminalWidget terminal;
        terminal.resize(800, 400);
        terminal.feed("hello\r\n\x1b[31mred\x1b[0m \xd0\xbf\xd1\x80\xd0\xb8\xd0\xb2\xd0\xb5\xd1\x82\r\n");
        QCOMPARE(terminal.screenText(), QString::fromUtf8("hello\nred привет"));
        terminal.feed("\x1b[2J\x1b[H");  // clear the screen
        QVERIFY(terminal.screenText().isEmpty());
    }

    void keysBecomeBytes()
    {
        TerminalWidget terminal;
        terminal.resize(800, 400);
        QByteArray sent;
        terminal.send = [&sent](const QByteArray& bytes) { sent += bytes; };
        QTest::keyClicks(&terminal, "ls");
        QTest::keyClick(&terminal, Qt::Key_Return);
        QTest::keyClick(&terminal, Qt::Key_Up);
        QTest::keyClick(&terminal, Qt::Key_C, Qt::ControlModifier);
        QTest::keyClick(&terminal, Qt::Key_Tab);
        QTest::keyClick(&terminal, Qt::Key_Backspace);
        QCOMPARE(sent, QByteArray("ls\r\x1b[A\x03\t\x7f"));
        sent.clear();
        terminal.setReadOnly(true);
        QTest::keyClicks(&terminal, "x");
        QVERIFY(sent.isEmpty());  // after the end of the session nothing is sent
    }

    void scrollbackKeepsWhatScrolledAway()
    {
        TerminalWidget terminal;
        terminal.resize(800, 200);
        const int rows = terminal.rows();
        for (int line = 0; line < rows + 30; ++line)
            terminal.feed(QByteArray("line ") + QByteArray::number(line) + "\r\n");
        QVERIFY(terminal.scrollbackLines() >= 30);
        QVERIFY(terminal.screenText().contains(QString("line %1").arg(rows + 29)));
        QVERIFY(!terminal.screenText().contains(QStringLiteral("line 0\n")));
    }

    void resizeTellsThePty()
    {
        TerminalWidget terminal;
        int columns = 0, rows = 0;
        terminal.resized = [&](int c, int r) { columns = c; rows = r; };
        terminal.resize(600, 300);
        terminal.show();
        QVERIFY(waitFor([&]() { return columns > 0; }, 1000));
        terminal.resize(1000, 500);
        QVERIFY(waitFor([&]() { return columns == terminal.columns() && columns > 80; }, 1000));
        QCOMPARE(rows, terminal.rows());
    }

    void realShellOverSsh()
    {
        const QString target = qEnvironmentVariable("SERVERGUARD_TEST_SSH");
        if (target.isEmpty())
            QSKIP("SERVERGUARD_TEST_SSH is not set");
        const QString user = target.section(u'@', 0, 0);
        const QString host = target.section(u'@', 1).section(u':', 0, 0);
        const int port = target.section(u'@', 1).section(u':', 1, 1).toInt();
        const QByteArray keyFile = target.section(u'@', 1).section(u':', 2).toUtf8();

        ssh_session session = ssh_new();
        const QByteArray hostBytes = host.toUtf8(), userBytes = user.toUtf8();
        ssh_options_set(session, SSH_OPTIONS_HOST, hostBytes.constData());
        ssh_options_set(session, SSH_OPTIONS_PORT, &port);
        ssh_options_set(session, SSH_OPTIONS_USER, userBytes.constData());
        QCOMPARE(ssh_connect(session), SSH_OK);
        ssh_key key = nullptr;
        QCOMPARE(ssh_pki_import_privkey_file(keyFile.constData(), nullptr, nullptr, nullptr, &key), SSH_OK);
        QCOMPARE(ssh_userauth_publickey(session, nullptr, key), static_cast<int>(SSH_AUTH_SUCCESS));
        ssh_key_free(key);

        TerminalWidget terminal;
        terminal.resize(900, 400);
        SshPtyChannel channel;
        bool closed = false;
        terminal.send = [&channel](const QByteArray& bytes) { channel.write(bytes); };
        terminal.resized = [&channel](int columns, int rows) { channel.resize(columns, rows); };
        channel.received = [&terminal](const QByteArray& bytes) { terminal.feed(bytes); };
        channel.closed = [&closed](int, const QString&) { closed = true; };
        QString error;
        QVERIFY2(channel.start(session, terminal.columns(), terminal.rows(), error), qPrintable(error));

        QTest::keyClicks(&terminal, "echo SG_$((6*7)); echo $TERM");
        QTest::keyClick(&terminal, Qt::Key_Return);
        QVERIFY2(waitFor([&]() { return terminal.screenText().contains(QStringLiteral("SG_42")); }),
                 qPrintable(terminal.screenText()));
        QVERIFY(waitFor([&]() { return terminal.screenText().contains(QStringLiteral("xterm-256color")); }));

        channel.resize(100, 30);
        QTest::keyClicks(&terminal, "stty size");
        QTest::keyClick(&terminal, Qt::Key_Return);
        QVERIFY2(waitFor([&]() { return terminal.screenText().contains(QStringLiteral("30 100")); }),
                 qPrintable(terminal.screenText()));
        QVERIFY(channel.bytesIn() > 0 && channel.bytesOut() > 0);
        const QString pictures = qEnvironmentVariable("SERVERGUARD_TEST_PICTURES");
        if (!pictures.isEmpty())
        {
            QTest::keyClicks(&terminal, "printf '\\033[1;32mgreen bold\\033[0m \\033[41m red bg \\033[0m\\n'; ls -la --color=always /");
            QTest::keyClick(&terminal, Qt::Key_Return);
            waitFor([&]() { return terminal.screenText().contains(QStringLiteral("usr")); });
            terminal.show();
            terminal.setFocus();
            QTest::qWait(300);
            terminal.grab().save(pictures + QStringLiteral("/terminal.png"));
        }

        QTest::keyClicks(&terminal, "exit");
        QTest::keyClick(&terminal, Qt::Key_Return);
        QVERIFY(waitFor([&]() { return closed; }));
        QVERIFY(!channel.isOpen());
        ssh_disconnect(session);
        ssh_free(session);
    }

    void throughABastion()
    {
        Target server;
        if (!target(server))
            QSKIP("SERVERGUARD_TEST_SSH is not set");
        ssh_session bastion = connectTo(server);
        QVERIFY(bastion);
        QCOMPARE(signIn(bastion, server.keyFile), static_cast<int>(SSH_AUTH_SUCCESS));
        SshJump jump;
        QString error;
        // The test server is its own bastion: a channel from it to 127.0.0.1:<port>.
        QVERIFY2(jump.open(bastion, server.host, static_cast<unsigned int>(server.port), error), qPrintable(error));
        ssh_session through = connectTo(server, jump.targetSocket());
        QVERIFY(through);
        QCOMPARE(signIn(through, server.keyFile), static_cast<int>(SSH_AUTH_SUCCESS));

        TerminalWidget terminal;
        terminal.resize(900, 300);
        SshPtyChannel channel;
        terminal.send = [&channel](const QByteArray& bytes) { channel.write(bytes); };
        channel.received = [&terminal](const QByteArray& bytes) { terminal.feed(bytes); };
        QVERIFY2(channel.start(through, terminal.columns(), terminal.rows(), error), qPrintable(error));
        QTest::keyClicks(&terminal, "echo JUMP_$((2*21)) $SSH_CONNECTION");
        QTest::keyClick(&terminal, Qt::Key_Return);
        QVERIFY2(waitFor([&]() { return terminal.screenText().contains(QStringLiteral("JUMP_42 127.0.0.1")); }),
                 qPrintable(terminal.screenText()));
        channel.close();
        ssh_disconnect(through);
        ssh_free(through);
        jump.close();
        QVERIFY(!jump.running());
        ssh_disconnect(bastion);
        ssh_free(bastion);
    }

    void signInWithACertificate()
    {
        // SERVERGUARD_TEST_SSH_CA: the private key of a test CA the test sshd trusts,
        // for the principal sg-test-<user>.
        Target server;
        const QString ca = qEnvironmentVariable("SERVERGUARD_TEST_SSH_CA");
        if (!target(server) || ca.isEmpty())
            QSKIP("SERVERGUARD_TEST_SSH and SERVERGUARD_TEST_SSH_CA are not set");
        QTemporaryDir folder;
        auto certify = [&](const QByteArray& publicLine, const QString& principal)
        {
            const QString path = folder.filePath(principal + QStringLiteral(".pub"));
            QFile file(path);
            file.open(QIODevice::WriteOnly);
            file.write(publicLine + '\n');
            file.close();
            QProcess keygen;
            keygen.start(QStringLiteral("ssh-keygen"), {QStringLiteral("-q"), QStringLiteral("-s"), ca,
                                                         QStringLiteral("-I"), QStringLiteral("test"),
                                                         QStringLiteral("-n"), principal, QStringLiteral("-V"),
                                                         QStringLiteral("-1m:+5m"), path});
            keygen.waitForFinished(10000);
            QFile certificate(folder.filePath(principal + QStringLiteral("-cert.pub")));
            return certificate.open(QIODevice::ReadOnly) ? certificate.readAll() : QByteArray();
        };
        auto signInWith = [&](const QByteArray& certificate, SshCertificate::Key key)
        {
            ssh_session session = connectTo(server);
            if (!certificate.isEmpty() && !SshCertificate::attach(key.get(), certificate))
            {
                ssh_free(session);
                return -200;
            }
            const int result = ssh_userauth_publickey(session, nullptr, key.get());
            ssh_disconnect(session);
            ssh_free(session);
            return result;
        };

        SshCertificate::Key key;
        QByteArray publicLine;
        QVERIFY(SshCertificate::generate(key, publicLine));
        QVERIFY(publicLine.startsWith("ecdsa-sha2-nistp256 "));
        const QByteArray right = certify(publicLine, QStringLiteral("sg-test-") + server.user);
        QVERIFY(right.startsWith("ecdsa-sha2-nistp256-cert-v01@openssh.com "));

        // A key made now is nowhere on the server: alone it is refused.
        SshCertificate::Key other;
        QByteArray otherLine;
        QVERIFY(SshCertificate::generate(other, otherLine));
        QCOMPARE(signInWith(QByteArray(), std::move(other)), static_cast<int>(SSH_AUTH_DENIED));
        // With a certificate for another principal the server refuses it.
        SshCertificate::Key second;
        QByteArray secondLine;
        QVERIFY(SshCertificate::generate(second, secondLine));
        const QByteArray secondWrong = certify(secondLine, QStringLiteral("sg-other2-") + server.user);
        QCOMPARE(signInWith(secondWrong, std::move(second)), static_cast<int>(SSH_AUTH_DENIED));
        // A certificate of another key does not fit.
        SshCertificate::Key third;
        QByteArray thirdLine;
        QVERIFY(SshCertificate::generate(third, thirdLine));
        QCOMPARE(signInWith(right, std::move(third)), -200);
        // The right certificate on its own key: signed in.
        QCOMPARE(signInWith(right, std::move(key)), static_cast<int>(SSH_AUTH_SUCCESS));
    }
};

QTEST_MAIN(TerminalTest)
#include "terminal_test.moc"
