// Clipboard clearing and the reasons to lock.
#include "ClipboardGuard.h"
#include "LockWatcher.h"

#include <QClipboard>
#include <QGuiApplication>
#include <QMimeData>
#include <QSignalSpy>
#include <QTest>
#include <QWindow>

using namespace Qt::StringLiterals;

class GuardTest : public QObject
{
    Q_OBJECT
private Q_SLOTS:
    void secretIsMarkedAndCleared()
    {
        QClipboard* c = QGuiApplication::clipboard();
        ClipboardGuard g(c);
        g.copySecret(u"hunter2"_s, 1);
        QCOMPARE(c->text(), u"hunter2"_s);
        QCOMPARE(c->mimeData()->data(u"x-kde-passwordManagerHint"_s), QByteArray("secret"));
        QTRY_COMPARE_WITH_TIMEOUT(c->text(), QString(), 3000);
    }
    void laterCopyIsLeftAlone()
    {
        QClipboard* c = QGuiApplication::clipboard();
        ClipboardGuard g(c);
        g.copySecret(u"hunter2"_s, 1);
        c->setText(u"something else"_s);
        QTest::qWait(1300);
        QCOMPARE(c->text(), u"something else"_s);
        g.copySecret(u"hunter2"_s, 1);
        g.copyPlain(u"user name"_s);
        QVERIFY(!c->mimeData()->hasFormat(u"x-kde-passwordManagerHint"_s));
        QTest::qWait(1300);
        QCOMPARE(c->text(), u"user name"_s);
    }
    void lockingClearsEverythingFromThisApp()
    {
        QClipboard* c = QGuiApplication::clipboard();
        ClipboardGuard g(c);
        g.copyPlain(u"user name"_s);
        g.clearAll();
        QCOMPARE(c->text(), QString());
        g.copySecret(u"hunter2"_s, 60);
        g.clearAll();
        QCOMPARE(c->text(), QString());
        // Copied with the keyboard in one of our fields; the test platform cannot tell whose it is.
        c->setText(u"hunter2"_s);
        g.owns = [](QClipboard::Mode mode) { return mode == QClipboard::Clipboard; };
        g.clearAll();
        QCOMPARE(c->text(), QString());
        c->setText(u"from another app"_s);
        g.owns = [](QClipboard::Mode) { return false; };
        g.clearAll();
        QCOMPARE(c->text(), u"from another app"_s);
        c->clear();
    }
    void quittingClears()
    {
        QClipboard* c = QGuiApplication::clipboard();
        {
            ClipboardGuard g(c);
            g.copySecret(u"hunter2"_s, 60);
        }
        QCOMPARE(c->text(), QString());
    }
    void locksAfterInactivity()
    {
        LockWatcher w;
        QDateTime now = QDateTime::currentDateTimeUtc();
        w.clock = [&] { return now; };
        w.setTimeoutMinutes(5);
        w.touch();
        QSignalSpy spy(&w, &LockWatcher::lockRequested);
        now = now.addSecs(299);
        w.check();
        QCOMPARE(spy.count(), 0);
        QWindow window;
        window.installEventFilter(&w);
        QTest::keyClick(&window, Qt::Key_A);
        now = now.addSecs(299);
        w.check();
        QCOMPARE(spy.count(), 0);
        now = now.addSecs(2);
        w.check();
        QCOMPARE(spy.count(), 1);
    }
    void locksForSleepScreenLockAndSession()
    {
        LockWatcher w;
        QSignalSpy lock(&w, &LockWatcher::lockRequested), resumed(&w, &LockWatcher::resumed);
        w.prepareForSleep(true);
        QCOMPARE(lock.count(), 1);
        w.prepareForSleep(false);
        QCOMPARE(resumed.count(), 1);
        const auto before = lock.count();
        w.screenSaverChanged(false);
        QCOMPARE(lock.count(), before);
        w.screenSaverChanged(true);
        w.sessionLocked();
        QCOMPARE(lock.count(), before + 2);
    }
};
QTEST_MAIN(GuardTest)
#include "GuardTest.moc"
