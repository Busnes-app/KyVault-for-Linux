// The controller over the real core, on demo data and with a fake keyring.
#include "Brand.h"
#include "FakeStore.h"
#include "KeyringQueue.h"
#include "VaultController.h"

#include <QClipboard>
#include <QDir>
#include <QGuiApplication>
#include <QJSEngine>
#include <QSignalSpy>
#include <QTemporaryDir>
#include <QTest>

using namespace Qt::StringLiterals;

class ControllerTest : public QObject
{
    Q_OBJECT
    struct Rig
    {
        QTemporaryDir dir;
        FakeStore store;
        QSettings settings{dir.filePath(u"settings.ini"_s), QSettings::IniFormat};
        VaultController vault{dir.filePath(u"data"_s), &store, &settings};
        void demo()
        {
            vault.start();
            vault.run(u"start_demo"_s, {});
            QTRY_COMPARE(vault.phase(), u"unlocked"_s);
        }
    };
    static QString idOf(VaultController& v, const QString& type)
    {
        for (int i = 0; i < v.items()->rowCount(); ++i)
            if (v.items()->data(v.items()->index(i), ItemModel::TypeRole) == type)
                return v.items()->data(v.items()->index(i), ItemModel::IdRole).toString();
        return {};
    }

private Q_SLOTS:
    void demoLeavesNothingBehind()
    {
        Rig r;
        QCOMPARE(r.vault.phase(), u"starting"_s);
        r.demo();
        QVERIFY(r.vault.demo());
        QVERIFY(r.vault.items()->count() > 0);
        const QString card = idOf(r.vault, u"card"_s);
        const auto item = [&] { return r.vault.get(u"item"_s, {{u"id"_s, card}}).value(u"value"_s).toMap(); };
        r.vault.run(u"set_favorite"_s, {{u"id"_s, card}, {u"base"_s, item().value(u"base"_s)}, {u"on"_s, true}});
        QTRY_VERIFY(item().value(u"favorite"_s).toBool());
        r.vault.lock();
        QCOMPARE(r.vault.phase(), u"locked"_s);
        QCOMPARE(r.vault.items()->count(), 0);
        QVERIFY(r.store.value.isEmpty());
        QVERIFY(!QFile::exists(r.dir.filePath(u"data/vault.cache"_s)));
        QCOMPARE(r.settings.allKeys(), QStringList());
    }
    void lockClearsTheClipboardAndNeedsThePassword()
    {
        Rig r;
        r.demo();
        r.vault.copyField(idOf(r.vault, u"login"_s), u"password"_s);
        QVERIFY(!QGuiApplication::clipboard()->text().isEmpty());
        r.vault.lockWatcher()->prepareForSleep(true);
        QCOMPARE(r.vault.phase(), u"locked"_s);
        QCOMPARE(QGuiApplication::clipboard()->text(), QString());
        QCOMPARE(r.vault.get(u"list"_s).value(u"code"_s), u"locked"_s);
        QSignalSpy spy(&r.vault, &VaultController::statusChanged);
        r.vault.run(u"unlock"_s, {{u"password"_s, u"wrong"_s}});
        QVERIFY(spy.wait(20000));
        QCOMPARE(r.vault.phase(), u"locked"_s);
        r.vault.run(u"unlock"_s, {{u"password"_s, u"demo"_s}});
        QTRY_COMPARE_WITH_TIMEOUT(r.vault.phase(), u"unlocked"_s, 20000);
    }
    void signingOutLeavesNothingForTheNextAccount()
    {
        Rig r;
        r.settings.setValue(u"lastEmail"_s, u"first@example.com"_s);
        r.demo();
        const int all = r.vault.items()->count();
        r.vault.filter(u"all"_s, {}, u"shop"_s);
        QCOMPARE(r.vault.items()->count(), 1);
        for (const bool secret : {true, false}) {
            secret ? r.vault.copyField(idOf(r.vault, u"login"_s), u"password"_s) : r.vault.copyPlain(u"robin@example.com"_s);
            QVERIFY(!QGuiApplication::clipboard()->text().isEmpty());
            QSignalSpy forgotten(&r.vault, &VaultController::forgotten);
            r.vault.run(u"sign_out"_s, {});
            QCOMPARE(r.vault.phase(), u"signed_out"_s); // at once, not after the network
            QCOMPARE(forgotten.count(), 1);
            QCOMPARE(QGuiApplication::clipboard()->text(), QString());
            QCOMPARE(r.vault.items()->count(), 0);
            QVERIFY(r.vault.sections().isEmpty());
            QCOMPARE(r.vault.lastEmail(), QString());
            r.vault.run(u"start_demo"_s, {});
            QTRY_COMPARE_WITH_TIMEOUT(r.vault.phase(), u"unlocked"_s, 20000);
            QCOMPARE(r.vault.items()->count(), all); // not the last account's search
        }
    }
    void lateRepliesAreNotShown_data()
    {
        QTest::addColumn<bool>("signOut");
        QTest::newRow("after a lock") << false;
        QTest::newRow("after a sign-out") << true;
    }
    void lateRepliesAreNotShown()
    {
        QFETCH(bool, signOut);
        Rig r;
        QJSEngine js;
        QJSEngine::setObjectOwnership(&r.vault, QJSEngine::CppOwnership);
        js.globalObject().setProperty(u"vault"_s, js.newQObject(&r.vault));
        const QJSValue seen = js.evaluate(u"var n = 0; (function(reply) { n++ })"_s);
        r.demo();
        r.vault.run(u"save_folder"_s, {{u"name"_s, u"In time"_s}}, seen);
        QTRY_COMPARE(js.evaluate(u"n"_s).toInt(), 1);
        r.vault.run(u"save_folder"_s, {{u"name"_s, u"Too late"_s}}, seen);
        signOut ? r.vault.run(u"sign_out"_s, {}) : r.vault.lock(); // before the reply can arrive
        QTest::qWait(500);
        QCOMPARE(js.evaluate(u"n"_s).toInt(), 1);
    }
    void lockWinsOverARunningUnlock()
    {
        Rig r;
        r.demo();
        r.vault.lock();
        r.vault.run(u"unlock"_s, {{u"password"_s, u"demo"_s}});
        r.vault.lockWatcher()->sessionLocked();
        QTest::qWait(1500);
        QCOMPARE(r.vault.phase(), u"locked"_s);
    }
    void rowsCarryNoSecrets()
    {
        Rig r;
        r.demo();
        const auto roles = r.vault.items()->roleNames().values();
        QCOMPARE(QSet<QByteArray>(roles.begin(), roles.end()),
                 (QSet<QByteArray>{"itemId", "name", "subtitle", "itemType", "favorite", "shared", "hasPassword", "hasTotp"}));
        const QVariantMap item = r.vault.get(u"item"_s, {{u"id"_s, idOf(r.vault, u"login"_s)}});
        QVERIFY(item.value(u"ok"_s).toBool());
        QVERIFY(!item.value(u"value"_s).toMap().contains(u"password"_s));
    }
    void settingsAreClamped()
    {
        Rig r;
        r.settings.setValue(u"lockMinutes"_s, 0);
        QCOMPARE(r.vault.lockMinutes(), 1);
        r.settings.setValue(u"lockMinutes"_s, 99999);
        QCOMPARE(r.vault.lockMinutes(), 240);
        r.settings.setValue(u"clipboardSeconds"_s, -1);
        QCOMPARE(r.vault.clipboardSeconds(), 10);
    }
    void onlyWebAddressesAreOpened()
    {
        Rig r;
        for (const QString& bad : {u"file:///etc/passwd"_s, u"javascript:alert(1)"_s, u"androidapp://x"_s, u"smb://host/x"_s, QString()})
            QVERIFY2(!r.vault.openUrl(bad), qPrintable(bad));
    }
    void plainHttpAndKrotriAddressesAreRefused()
    {
        Rig r;
        r.vault.start();
        const auto code = [&](const QString& server) {
            return r.vault.get(u"sign_in"_s, {{u"server"_s, server}, {u"email"_s, u"a@example.com"_s}, {u"password"_s, u"x"_s}}).value(u"code"_s).toString();
        };
        QCOMPARE(code(u"http://example.com"_s), u"bad_address"_s);
#if KY_BRAND_KROTRI
        QCOMPARE(code(u"http://127.0.0.1:9"_s), u"bad_address"_s); // the loopback test path is not in this build
        QCOMPARE(code(u"https://krotri.app"_s), u"krotri_address"_s);
#endif
    }
    void silentKeyringCanBeSkipped()
    {
        Rig r;
        r.store.silent = true;
        r.vault.start();
        QCOMPARE(r.vault.phase(), u"starting"_s);
        r.vault.continueWithoutKeyring();
        QCOMPARE(r.vault.phase(), u"signed_out"_s);
    }
    void brokenStoredSessionIsDropped()
    {
        Rig r;
        r.store.value = "{\"nonsense\":1}";
        r.vault.start();
        QTRY_COMPARE(r.vault.phase(), u"signed_out"_s);
        QVERIFY(r.store.value.isEmpty());
    }
    void keyringChangesKeepTheirOrder()
    {
        FakeStore store;
        KeyringQueue queue(&store);
        QStringList told;
        const auto tell = [&](const QString& name) { return [&told, name](SecretStore::Result) { told << name; }; };
        store.hold = true;
        queue.write("first", tell(u"first"_s));
        queue.remove(tell(u"removed"_s));
        queue.write("second", tell(u"second"_s));
        queue.write("third", tell(u"third"_s));
        QCOMPARE(store.held.size(), 1u); // one at a time, or the order is the keyring's
        store.finishNewestFirst();
        QCOMPARE(store.value, QByteArray("third"));
        QCOMPARE(told, QStringList{u"third"_s}); // nobody acts on an entry that is not there any more

        queue.write("fourth", tell(u"fourth"_s));
        queue.remove(tell(u"removed"_s));
        store.finishNewestFirst();
        QCOMPARE(store.value, QByteArray());
        QCOMPARE(told, (QStringList{u"third"_s, u"removed"_s}));
        QVERIFY(!queue.stored());
        store.available = false;
        queue.write("fifth", tell(u"fifth"_s));
        store.finishNewestFirst();
        QCOMPARE(told.last(), u"fifth"_s); // a failure is told too, and the next one is made
        QVERIFY(!queue.stored());
        store.available = true;
        queue.write("sixth", tell(u"sixth"_s));
        store.finishNewestFirst();
        QCOMPARE(store.value, QByteArray("sixth"));
        QVERIFY(queue.stored());
    }
    void anEntryTheKeyringKeepsIsReported()
    {
        Rig r;
        r.store.value = "{\"nonsense\":1}";
        r.vault.start();
        r.store.available = false; // after it was read, before it is removed
        QTRY_COMPARE(r.vault.phase(), u"signed_out"_s);
        QVERIFY(!r.store.value.isEmpty());
        QVERIFY(r.vault.keyringRemains());

        r.store.available = true;
        VaultController again(r.dir.filePath(u"data"_s), &r.store, &r.settings);
        again.start();
        QTRY_COMPARE(again.phase(), u"signed_out"_s);
        QVERIFY(r.store.value.isEmpty()); // tried again
        QVERIFY(!again.keyringRemains());

        Rig none; // a computer without a keyring has nothing to delete
        none.store.available = false;
        none.demo();
        none.vault.run(u"sign_out"_s, {});
        QCOMPARE(none.vault.phase(), u"signed_out"_s);
        QVERIFY(!none.vault.keyringRemains());
    }
    // A folder that cannot be trusted just now says nothing about the copy in it.
    void aCopyOutOfReachIsKept()
    {
        Rig r;
        const QString data = r.dir.filePath(u"data"_s), file = data + u"/vault.cache"_s;
        QVERIFY(QDir().mkpath(data));
        QFile f(file);
        QVERIFY(f.open(QIODevice::WriteOnly) && f.write("sealed") > 0);
        f.close();
        QVERIFY(QFile::setPermissions(file, QFile::ReadOwner | QFile::WriteOwner));
        const QByteArray entry = R"({"server":"https://vault.example.org/","email":"a@example.org","device_id":"d","refresh_token":"r","cache_key":"k","user_id":"u","cache_version":1})";
        r.store.value = entry;
        const auto all = QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner;
        QVERIFY(QFile::setPermissions(r.dir.path(), all | QFile::ReadOther | QFile::WriteOther | QFile::ExeOther));
        r.vault.start();
        QTRY_COMPARE(r.vault.phase(), u"signed_out"_s);
        QCOMPARE(r.store.value, entry);
        QVERIFY(QFile::exists(file));
        // In reach again, this one does not open with its key: of no use, and deleted.
        QVERIFY(QFile::setPermissions(r.dir.path(), all));
        VaultController again(data, &r.store, &r.settings);
        again.start();
        QTRY_VERIFY(!QFile::exists(file));
        QVERIFY(r.store.value.isEmpty());
    }
    // A copy whose key is gone is of no use. One whose keyring only does not answer is still wanted.
    void anUnreadableCopyIsDeletedOrReported()
    {
        const auto leftover = [](Rig& r) {
            QDir().mkpath(r.dir.filePath(u"data"_s));
            QFile f(r.dir.filePath(u"data/vault.cache"_s));
            return f.open(QIODevice::WriteOnly) && f.write("sealed") > 0;
        };
        const auto left = [](const Rig& r) { return QFile::exists(r.dir.filePath(u"data/vault.cache"_s)); };
        Rig gone;
        QVERIFY(leftover(gone));
        gone.vault.start();
        QVERIFY(!left(gone));
        QCOMPARE(gone.vault.remains(), QString());

        Rig broken;
        QVERIFY(leftover(broken));
        broken.store.value = "{\"nonsense\":1}";
        broken.vault.start();
        QTRY_VERIFY(!left(broken));

        Rig silent;
        QVERIFY(leftover(silent));
        silent.store.available = false;
        silent.vault.start();
        QVERIFY(left(silent));

        Rig stuck;
        QVERIFY(leftover(stuck));
        const QString data = stuck.dir.filePath(u"data"_s);
        QVERIFY(QFile::setPermissions(data, QFile::ReadOwner | QFile::ExeOwner));
        stuck.vault.start();
        QFile::setPermissions(data, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
        QVERIFY(left(stuck));
        QCOMPARE(stuck.vault.remains(), data);
    }
};
QTEST_MAIN(ControllerTest)
#include "ControllerTest.moc"
