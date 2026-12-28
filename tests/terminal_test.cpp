// The SSH terminal of the Desktop (stage 6).
//
// Without a network: the screen of TerminalWidget (libvterm), the keys it
// sends, the scrollback and the selection.
//
// With an SSH server for tests (never a real one):
//     SERVERGUARD_TEST_SSH=user@127.0.0.1:2222:/path/to/private_key terminal_test
// a real shell with a PTY through SshPtyChannel: a command, a resize, the end.

#include "common/ssh/sshptychannel.h"
#include "common/terminal/terminalwidget.h"

#include <libssh/libssh.h>

#include <QApplication>
#include <QElapsedTimer>
#include <QKeyEvent>
#include <QTest>

namespace
{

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
};

QTEST_MAIN(TerminalTest)
#include "terminal_test.moc"
