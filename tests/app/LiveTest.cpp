// Signs in to a disposable loopback server through the real screens. Run by scripts/test-server.sh,
// after the core's `register_for_ui` test has made the account.
#include "UiRig.h"

#include <QDir>
#include <QJsonDocument>
#include <QJsonObject>

class LiveTest : public QObject
{
    Q_OBJECT
    // The account's server is on every main screen. KY_SHOTS=<folder> also writes pictures.
    static void look(UiRig& r, const QString& name)
    {
        QTest::qWait(250);
        const QStringList bad = r.audit();
        QVERIFY2(bad.isEmpty(), qPrintable(bad.join(u'\n')));
        const QString dir = qEnvironmentVariable("KY_SHOTS");
        if (!dir.isEmpty())
            QVERIFY(r.window->grabWindow().save(dir + u"/vault-account-"_s + name + u".png"_s));
    }
    static bool showsServer(UiRig& r)
    {
        const QQuickItem* i = r.find(u"accountServer"_s);
        return i && i->property("text").toString().contains(r.vault.server()) && r.vault.server().startsWith(qEnvironmentVariable("KY_TEST_SERVER"));
    }
    // The stored session is refused by the server. The vault locks, the copy stays and asks for a sign-in.
    static void endedSession(const UiRig& r)
    {
        const QString file = u"data/vault.cache"_s, permission = u"data/vault.offline"_s;
        for (const QString& then : {u"sign in"_s, u"leave"_s, u"no keyring"_s, u"late keyring"_s}) {
            UiRig e;
            QDir(e.dir.path()).mkpath(u"data"_s);
            for (const QString& f : {file, permission})
                QVERIFY(QFile::copy(r.dir.filePath(f), e.dir.filePath(f)));
            QJsonObject session = QJsonDocument::fromJson(r.store.value).object();
            session.insert(u"refresh_token"_s, u"refused"_s);
            e.store.value = QJsonDocument(session).toJson();
            for (const QString& key : {u"lastServer"_s, u"lastEmail"_s})
                e.settings.setValue(key, r.settings.value(key));
            e.size(360, 720);
            e.vault.start();
            QTRY_VERIFY(e.find(u"unlock"_s));
            QVERIFY(!e.vault.ended() && !e.vault.unconfirmed());
            e.store.available = then != u"no keyring"_s;
            e.store.hold = then == u"late keyring"_s;
            if (e.store.hold)
                e.vault.setKeyringDeadline(std::chrono::milliseconds(200));
            QVERIFY(e.type(u"unlockPassword"_s, u"correct horse battery staple"_s));
            QVERIFY(e.click(e.find(u"unlock"_s))); // opens offline, then asks the server
            QTRY_VERIFY_WITH_TIMEOUT(e.find(u"ended"_s), 30000);
            QCOMPARE(e.vault.phase(), u"locked"_s);
            QVERIFY(QFile::exists(e.dir.filePath(file)));
            if (!e.store.available) {
                // The keyring took nothing, so its entry still says "active". The disk knows better.
                QVERIFY(!QJsonDocument::fromJson(e.store.value).object().value(u"ended"_s).toBool());
                e.store.available = true;
                e.vault.giveUp();
                VaultController again(e.dir.filePath(u"data"_s), &e.store, &e.settings);
                again.start();
                QTRY_COMPARE(again.phase(), u"locked"_s);
                QVERIFY(again.unconfirmed() && !again.ended());
                again.run(u"unlock"_s, {{u"password"_s, u"correct horse battery staple"_s}});
                QTRY_VERIFY_WITH_TIMEOUT(again.ended(), 30000);
                QCOMPARE(again.phase(), u"locked"_s);
                QVERIFY(QFile::exists(e.dir.filePath(file)));
                continue;
            }
            if (e.store.hold) {
                // It has not answered by the time the person signed in again. Then it does, and takes the newest.
                QTRY_VERIFY(e.vault.memoryOnly());
                QVERIFY(e.type(u"password"_s, u"correct horse battery staple"_s));
                QVERIFY(e.click(e.find(u"signIn"_s)));
                QTRY_COMPARE_WITH_TIMEOUT(e.vault.phase(), u"unlocked"_s, 30000);
                QCOMPARE(e.store.held.size(), 1u);
                const auto late = e.store.held.front();
                e.store.held.clear();
                e.store.hold = false;
                late();
                QTRY_VERIFY(!e.vault.memoryOnly());
                const QJsonObject now = QJsonDocument::fromJson(e.store.value).object();
                QVERIFY(!now.value(u"ended"_s).toBool() && now.value(u"key_id"_s) != session.value(u"key_id"_s));
                QTRY_VERIFY(QJsonDocument::fromJson(e.store.value).object().value(u"old"_s).isNull());
                continue;
            }
            QVERIFY(QJsonDocument::fromJson(e.store.value).object().value(u"ended"_s).toBool());
            QVERIFY(!e.find(u"unlock"_s) && !e.find(u"tryDemo"_s) && !e.find(u"signInBack"_s));
            look(e, u"ended-360x720-light"_s);
            if (then == u"sign in"_s) {
                QVERIFY(e.type(u"password"_s, u"wrong password here"_s));
                QVERIFY(e.click(e.find(u"signIn"_s)));
                QTRY_VERIFY_WITH_TIMEOUT(e.find(u"signIn"_s)->isEnabled(), 30000);
                QVERIFY(e.vault.ended() && QFile::exists(e.dir.filePath(file)));
                QVERIFY(e.type(u"password"_s, u"correct horse battery staple"_s));
                QVERIFY(e.click(e.find(u"signIn"_s)));
                QTRY_COMPARE_WITH_TIMEOUT(e.vault.phase(), u"unlocked"_s, 30000);
                QCOMPARE(e.vault.items()->count(), 1);
                QTRY_VERIFY(!QJsonDocument::fromJson(e.store.value).object().value(u"ended"_s).toBool());
                e.vault.lock();
                QTRY_VERIFY(e.find(u"unlock"_s));
            } else {
                QVERIFY(e.click(e.find(u"signOut"_s)));
                QVERIFY(e.click(e.find(u"dialogAction"_s)));
                QCOMPARE(e.vault.phase(), u"signed_out"_s);
                QVERIFY(e.store.value.isEmpty() && !QFile::exists(e.dir.filePath(file)));
                QTRY_COMPARE(e.holding(u"ui@example.com"_s), QStringList());
                QVERIFY(e.find(u"tryDemo"_s));
            }
        }
    }
    // The copy without the permission to open it offline: said on the lock screen, and the server decides.
    static void unconfirmedCopy(const UiRig& r)
    {
        const QString file = u"data/vault.cache"_s;
        UiRig u;
        QDir(u.dir.path()).mkpath(u"data"_s);
        QVERIFY(QFile::copy(r.dir.filePath(file), u.dir.filePath(file)));
        u.store.value = r.store.value;
        u.vault.start();
        QTRY_VERIFY(u.find(u"unlock"_s));
        QVERIFY(u.vault.unconfirmed());
        for (const auto& [w, h, scheme] : {std::tuple{360, 720, u"light"_s}, {720, 360, u"dark"_s}, {1280, 800, u"light"_s}}) {
            u.theme.setScheme(scheme);
            u.size(w, h);
            QVERIFY(u.find(u"unconfirmed"_s));
            look(u, u"unconfirmed-%1x%2-%3"_s.arg(w).arg(h).arg(scheme));
        }
        QVERIFY(u.type(u"unlockPassword"_s, u"correct horse battery staple"_s));
        QVERIFY(u.click(u.find(u"unlock"_s)));
        QTRY_COMPARE_WITH_TIMEOUT(u.vault.phase(), u"unlocked"_s, 30000);
        QVERIFY(!u.vault.unconfirmed());
        QTRY_VERIFY(QFile::exists(u.dir.filePath(u"data/vault.offline"_s)));
    }
    // A slow keyring that ends the newest request first must not bring the first account back.
    static void slowKeyring()
    {
        UiRig r;
        const auto signIn = [&r](const QString& email) {
            r.vault.run(u"sign_in"_s, {{u"server"_s, qEnvironmentVariable("KY_TEST_SERVER")}, {u"email"_s, email}, {u"password"_s, u"correct horse battery staple"_s}});
            QTRY_COMPARE_WITH_TIMEOUT(r.vault.phase(), u"unlocked"_s, 30000);
        };
        r.vault.start();
        QTRY_COMPARE(r.vault.phase(), u"signed_out"_s);
        r.store.hold = true;
        signIn(u"ui@example.com"_s);
        QTRY_VERIFY(!r.store.held.empty());
        r.vault.run(u"sign_out"_s, {});
        QCOMPARE(r.vault.phase(), u"signed_out"_s);
        signIn(u"second@example.com"_s);
        QTest::qWait(300);
        QVERIFY(!QFile::exists(r.dir.filePath(u"data/vault.cache"_s))); // nothing before the keyring has the key
        r.store.finishNewestFirst();
        r.store.hold = false;
        QTRY_VERIFY(QFile::exists(r.dir.filePath(u"data/vault.offline"_s)));
        r.store.finishNewestFirst();
        QVERIFY(r.store.value.contains("second@example.com") && !r.store.value.contains("ui@example.com"));
        QVERIFY(!r.vault.memoryOnly());
        r.vault.giveUp();
        VaultController again(r.dir.filePath(u"data"_s), &r.store, &r.settings);
        again.start();
        QTRY_COMPARE(again.phase(), u"locked"_s);
        QCOMPARE(again.email(), u"second@example.com"_s);
    }
private Q_SLOTS:
    void signInWriteSyncAndReopen()
    {
        const QString server = qEnvironmentVariable("KY_TEST_SERVER");
        UiRig r;
        r.size(360, 720);
        QVERIFY(QTest::qWaitForWindowExposed(r.window));
        r.vault.start();
        QTRY_COMPARE(r.vault.phase(), u"signed_out"_s);
#if KY_BRAND_KROTRI
        QVERIFY(r.click(r.find(u"useSelfHosted"_s)));
#endif
        QVERIFY(r.type(u"server"_s, server));
        QVERIFY(r.type(u"email"_s, u"ui@example.com"_s));
        QVERIFY(r.type(u"password"_s, u"wrong password here"_s));
        QVERIFY(r.click(r.find(u"signIn"_s)));
        QTRY_VERIFY_WITH_TIMEOUT(r.find(u"signIn"_s)->isEnabled(), 30000);
        QCOMPARE(r.vault.phase(), u"signed_out"_s);
        QVERIFY(r.type(u"password"_s, u"correct horse battery staple"_s));
        QVERIFY(r.click(r.find(u"signIn"_s)));
        QTRY_COMPARE_WITH_TIMEOUT(r.vault.phase(), u"unlocked"_s, 30000);
        QVERIFY(!r.vault.demo());
        QVERIFY(!r.vault.memoryOnly());

        QVERIFY(r.click(r.find(u"add"_s)));
        QVERIFY(r.type(u"name"_s, u"Over the wire"_s));
        QVERIFY(r.click(r.find(u"save"_s)));
        QTRY_VERIFY_WITH_TIMEOUT(!r.find(u"save"_s), 15000);
        r.vault.sync(true);
        QTRY_VERIFY_WITH_TIMEOUT(!r.vault.syncing(), 15000);
        QCOMPARE(r.vault.items()->count(), 1);
        QVERIFY(!r.vault.offline());

        QTest::keyClick(r.window, Qt::Key_Escape); // from the new item back to the list
        QTest::qWait(200);
        for (const auto& [w, h, scheme] : {std::tuple{360, 720, u"light"_s}, {360, 720, u"dark"_s}, {1280, 800, u"light"_s}, {1280, 800, u"dark"_s}}) {
            const QString tag = u"-%1x%2-%3"_s.arg(w).arg(h).arg(scheme);
            r.theme.setScheme(scheme);
            r.size(w, h);
            if (w < 960) {
                QVERIFY(r.click(r.find(u"menu"_s)));
                QTest::qWait(400);
            }
            QVERIFY(showsServer(r));
            look(r, (w < 960 ? u"menu"_s : u"list"_s) + tag);
            if (w < 960) {
                QTest::keyClick(r.window, Qt::Key_Escape);
                QTest::qWait(400);
            }
            QVERIFY(r.click(w < 960 ? r.find(u"nav-settings"_s) : r.find({}, u"Settings"_s)));
            look(r, u"settings"_s + tag);
            r.vault.lock();
            QTRY_COMPARE(r.vault.phase(), u"locked"_s);
            QTRY_VERIFY(showsServer(r));
            look(r, u"locked"_s + tag);
            QVERIFY(r.type(u"unlockPassword"_s, u"correct horse battery staple"_s));
            QVERIFY(r.click(r.find(u"unlock"_s)));
            QTRY_COMPARE_WITH_TIMEOUT(r.vault.phase(), u"unlocked"_s, 30000);
        }

        // A disk that takes nothing more: the vault goes on, and the app says so.
        const QString data = r.dir.filePath(u"data"_s);
        QTRY_VERIFY_WITH_TIMEOUT(!r.vault.syncing(), 15000); // the one after the unlock
        QVERIFY(QFile::setPermissions(data, QFile::ReadOwner | QFile::ExeOwner));
        r.vault.sync(true);
        QTRY_VERIFY_WITH_TIMEOUT(r.vault.copyFailed(), 15000);
        QVERIFY(QFile::setPermissions(data, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));
        QCOMPARE(r.vault.phase(), u"unlocked"_s);
        for (const auto& [w, h] : {std::pair{360, 720}, {720, 360}}) {
            r.size(w, h);
            if (w < 640)
                QVERIFY(r.click(r.find(u"nav-vault"_s)));
            QVERIFY(r.find(u"copyFailed"_s));
            r.theme.setScheme(u"light"_s);
            look(r, u"copy-failed-%1x%2-light"_s.arg(w).arg(h));
        }
        QTRY_VERIFY_WITH_TIMEOUT(!r.vault.syncing(), 15000);
        r.vault.sync(true);
        QTRY_VERIFY_WITH_TIMEOUT(!r.vault.copyFailed(), 15000);

        // Closing and opening the app: locked, and the password opens the stored copy.
        QTRY_VERIFY(QFile::exists(r.dir.filePath(u"data/vault.cache"_s)));
        QVERIFY(!r.store.value.isEmpty());
        QVERIFY(!r.store.value.contains("correct horse"));
        // The keyring knows which copy is the newest, so that an older one is noticed.
        QVERIFY(QJsonDocument::fromJson(r.store.value).object().value(u"cache_version"_s).toInt() > 1);
        // The first app goes on, so this one gets the folder as it is now: two never share one.
        QTemporaryDir copy;
        for (const QString& name : {u"vault.cache"_s, u"vault.offline"_s})
            QVERIFY(QFile::copy(data + u'/' + name, copy.filePath(name)));
        VaultController again(copy.path(), &r.store, &r.settings);
        again.start();
        QTRY_COMPARE(again.phase(), u"locked"_s);
        again.run(u"unlock"_s, {{u"password"_s, u"correct horse battery staple"_s}});
        QTRY_COMPARE_WITH_TIMEOUT(again.phase(), u"unlocked"_s, 30000);
        QCOMPARE(again.items()->count(), 1);
        endedSession(r);
        if (QTest::currentTestFailed())
            return;
        unconfirmedCopy(r);
        if (QTest::currentTestFailed())
            return;
        slowKeyring();
        if (QTest::currentTestFailed())
            return;
        again.run(u"sign_out"_s, {});
        QTRY_COMPARE(again.phase(), u"signed_out"_s);
        QVERIFY(r.store.value.isEmpty());
        QVERIFY(!QFile::exists(copy.filePath(u"vault.cache"_s)));

        // Another account on the same app: nothing of the first one is left.
        QCOMPARE(r.vault.phase(), u"unlocked"_s);
        r.vault.run(u"sign_out"_s, {});
        QVERIFY(!QFile::exists(data + u"/vault.cache"_s));
        QTest::qWait(300);
        for (const QString& trace : {u"ui@example.com"_s, u"Over the wire"_s})
            QCOMPARE(r.holding(trace), QStringList());
#if KY_BRAND_KROTRI
        QVERIFY(r.click(r.find(u"useSelfHosted"_s)));
#endif
        QVERIFY(r.type(u"email"_s, u"second@example.com"_s));
        QVERIFY(r.type(u"password"_s, u"correct horse battery staple"_s));
        QVERIFY(r.click(r.find(u"signIn"_s))); // the server's address is remembered, the email is not
        QTRY_COMPARE_WITH_TIMEOUT(r.vault.phase(), u"unlocked"_s, 30000);
        QCOMPARE(r.vault.items()->count(), 0);
        for (const QString& trace : {u"ui@example.com"_s, u"Over the wire"_s})
            QCOMPARE(r.holding(trace), QStringList());
        QVERIFY(r.store.value.contains("second@example.com") && !r.store.value.contains("ui@example.com"));
        QVERIFY2(uiWarnings.isEmpty(), qPrintable(uiWarnings.join(u'\n')));
    }
};
int main(int argc, char** argv)
{
    if (!qEnvironmentVariableIsSet("KY_TEST_SERVER"))
        return 77;
    qInstallMessageHandler(collectWarnings);
    QGuiApplication app(argc, argv);
    KLocalizedString::setApplicationDomain("kyvault");
    QQuickStyle::setStyle(u"Basic"_s);
    loadFonts();
    LiveTest test;
    return QTest::qExec(&test, argc, argv);
}
#include "LiveTest.moc"
