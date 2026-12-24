// The controller over the real core, on demo data and with a fake keyring.
#include "Brand.h"
#include "FakeStore.h"
#include "KeyringQueue.h"
#include "VaultController.h"

#include <QClipboard>
#include <QDir>
#include <QGuiApplication>
#include <QJSEngine>
#include <QPointer>
#include <QRegularExpression>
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
    // The callback can hold everything that was typed into the page, and the answer can take a minute.
    void aLockDropsWhatWaitsForAnAnswer_data()
    {
        lateRepliesAreNotShown_data();
    }
    void aLockDropsWhatWaitsForAnAnswer()
    {
        QFETCH(bool, signOut);
        Rig r;
        QJSEngine js;
        r.demo();
        const QPointer<QObject> typed = new QObject;
        {
            const QJSValue hold = js.evaluate(u"(function(typed) { return function(reply) { return typed } })"_s);
            r.vault.run(u"save_folder"_s, {{u"name"_s, u"Slow"_s}}, hold.call({js.newQObject(typed)}));
        }
        const auto held = [&] {
            js.collectGarbage();
            QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
            return !typed.isNull();
        };
        QVERIFY(held()); // the answer is not read before the event loop runs
        signOut ? r.vault.run(u"sign_out"_s, {}) : r.vault.lock();
        QVERIFY(!held());
    }
    // What was typed is for the core alone. A handler that keeps it keeps it until the answer comes.
    void noHandlerKeepsWhatWasTyped()
    {
        QFile f(QStringLiteral(KY_BRAND_DIR "/../../app/VaultController.cpp"));
        QVERIFY(f.open(QIODevice::ReadOnly));
        const QString source = QString::fromUtf8(f.readAll());
        static const QRegularExpression calls(u"m_core\\.call\\([^;]*?\\[([^\\]]*)\\]\\s*\\("_s);
        static const QRegularExpression typed(u"[=&]\\s*(,|$)|\\b(p|params|callback)\\b"_s);
        int seen = 0;
        for (auto it = calls.globalMatch(source); it.hasNext(); ++seen) {
            const QString captures = it.next().captured(1);
            QVERIFY2(!captures.contains(typed), qPrintable(captures));
        }
        QCOMPARE(seen, source.count(u"m_core.call("_s));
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
    // A master password counts for the page it was given for. The client sends which one that is.
    void aPasswordForAClosedPageOpensNothing()
    {
        Rig r;
        QJSEngine js;
        QJSEngine::setObjectOwnership(&r.vault, QJSEngine::CppOwnership);
        const QJSValue seen = js.evaluate(u"var got = []; (function(reply) { got.push(reply.ok ? 'ok' : reply.code) })"_s);
        const auto got = [&] { return js.evaluate(u"got.join()"_s).toString(); };
        js.globalObject().setProperty(u"vault"_s, js.newQObject(&r.vault));
        r.demo();
        r.vault.filter(u"all"_s, {}, u"Project board"_s);
        const QVariantMap item{{u"id"_s, idOf(r.vault, u"login"_s)}};
        const auto closed = [&] { return r.vault.get(u"edit_form"_s, item).value(u"code"_s) == u"reprompt"_s; };
        const auto verify = [&](const QString& password) { r.vault.run(u"verify"_s, {{u"id"_s, item.value(u"id"_s)}, {u"password"_s, password}}, seen); };
        QVERIFY(closed());
        // The page closes while the check waits or runs.
        verify(u"demo"_s);
        r.vault.get(u"close_item"_s);
        QTRY_VERIFY_WITH_TIMEOUT(!got().isEmpty(), 20000);
        QVERIFY(closed());
        // The next page is known at once, without a new status in between.
        r.vault.get(u"close_item"_s);
        verify(u"demo"_s);
        QTRY_VERIFY_WITH_TIMEOUT(got().endsWith(u",ok"_s), 20000);
        QVERIFY(!closed());
        r.vault.get(u"close_item"_s);
        QVERIFY(closed());
        verify(u"wrong"_s);
        QTRY_VERIFY_WITH_TIMEOUT(got().endsWith(u",wrong_password"_s), 20000);
        QVERIFY(closed());
        // The same after a lock, and for the next account.
        for (const bool leave : {false, true}) {
            leave ? r.vault.run(u"sign_out"_s, {}) : r.vault.lock();
            leave ? r.vault.run(u"start_demo"_s, {}) : r.vault.run(u"unlock"_s, {{u"password"_s, u"demo"_s}});
            QTRY_COMPARE_WITH_TIMEOUT(r.vault.phase(), u"unlocked"_s, 20000);
            r.vault.filter(u"all"_s, {}, u"Project board"_s);
            const QVariantMap again{{u"id"_s, idOf(r.vault, u"login"_s)}, {u"password"_s, u"demo"_s}};
            QCOMPARE(r.vault.get(u"edit_form"_s, again).value(u"code"_s), u"reprompt"_s);
            r.vault.run(u"verify"_s, again, seen);
            QTRY_VERIFY_WITH_TIMEOUT(r.vault.get(u"edit_form"_s, again).value(u"ok"_s).toBool(), 20000);
        }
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
        QCOMPARE(r.store.givenUp, 1); // the next request does not wait behind this one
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
        r.vault.giveUp();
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
    // Two of these are about a change that was made in part, or perhaps. None may say that nothing was done.
    void whatHappenedIsSaidExactly()
    {
        Rig r;
        const auto text = [&](const QString& code) {
            CoreClient::Reply reply;
            reply.error = code;
            return r.vault.errorText(reply);
        };
        QCOMPARE(text(u"collections_not_changed"_s), u"The item was saved. Its collections were not changed."_s);
        QVERIFY(text(u"collections_unsure"_s).startsWith(u"The item was saved, but perhaps"_s));
        QVERIFY(text(u"unsure"_s).contains(u"may have been made or not"_s));
        QCOMPARE(text(u"app_too_old"_s), u"This version of the app is too old for your account. Update it."_s);
        // Agreed with Vault for Android, word for word. No advice that the web vault does not offer.
        const QString choose = u"This app can't open an account with these encryption key settings. In the web vault, open Settings, Security, Keys and choose "_s;
        QCOMPARE(text(u"kdf_argon2id"_s), choose + u"16 to 1024 MB of memory, 2 to 10 iterations and a parallelism of 1 to 16."_s);
        QCOMPARE(text(u"kdf_pbkdf2"_s), choose + u"600,000 to 2,000,000 iterations."_s);
        // The sign-in was sent before this can be noticed, and nothing has to be changed.
        const QString two = text(u"kdf_contradiction"_s);
        QVERIFY(two.contains(u"two different answers"_s) && two.contains(u"not signed in"_s));
        QVERIFY(!two.contains(u"nothing"_s) && !two.contains(u"web vault"_s));
    }
    // Nobody asked for most syncs, and none works before the settings are changed: so it stays to be read.
    void settingsThatStopEverySyncStayOnTheScreen()
    {
        Rig r;
        r.demo();
        QSignalSpy toasts(&r.vault, &VaultController::toast);
        CoreClient::Reply no, fine;
        for (const QString& code : {u"kdf_argon2id"_s, u"kdf_pbkdf2"_s}) {
            for (const bool asked : {false, true}) {
                no.error = code;
                r.vault.synced(no, asked);
                QCOMPARE(r.vault.syncProblem(), r.vault.errorText(no));
                QVERIFY(r.vault.syncProblem().startsWith(u"This app can't open an account"_s));
                QCOMPARE(r.vault.phase(), u"unlocked"_s);
            }
        }
        QCOMPARE(toasts.count(), 0);
        no.error = u"offline"_s;
        r.vault.synced(no, false);
        QVERIFY(r.vault.offline() && !r.vault.syncProblem().isEmpty());
        r.vault.synced(fine, true);
        QVERIFY(!r.vault.offline() && r.vault.syncProblem().isEmpty());
        QCOMPARE(toasts.count(), 1);
        no.error = u"kdf_pbkdf2"_s;
        r.vault.synced(no, false);
        r.vault.run(u"sign_out"_s, {});
        QCOMPARE(r.vault.phase(), u"signed_out"_s);
        QVERIFY(r.vault.syncProblem().isEmpty()); // it was about that account
    }
    void aKeyringThatNeverAnswersHoldsNothingUp()
    {
        FakeStore store;
        KeyringQueue queue(&store);
        queue.setDeadline(std::chrono::milliseconds(50));
        QStringList told;
        const auto tell = [&](const QString& name) {
            return [&told, name](SecretStore::Result r) { told << name + (r == SecretStore::Result::Ok ? u" done"_s : u" failed"_s); };
        };
        store.hold = true;
        queue.write("session", tell(u"write"_s));
        QTRY_COMPARE(told, QStringList{u"write failed"_s});
        QCOMPARE(store.givenUp, 1);
        QVERIFY(!queue.busy());
        QVERIFY(queue.stored()); // it may be there now, or soon
        // Signing out does not wait behind it.
        queue.remove(tell(u"remove"_s));
        QCOMPARE(store.held.size(), 2u);
        QTRY_COMPARE(told.size(), 2);
        QCOMPARE(told.last(), u"remove failed"_s);
        QVERIFY(queue.stored());

        // The removal is made after all: told again, and nothing is left.
        const auto write = store.held.front(), remove = store.held.back();
        store.held.clear();
        remove();
        QCOMPARE(told.last(), u"remove done"_s);
        QVERIFY(!queue.stored());
        // Only now comes the older write. It is undone.
        store.hold = false;
        write();
        QCOMPARE(told.size(), 4);
        QCOMPARE(store.value, QByteArray());
        QVERIFY(!queue.stored());
        QVERIFY(!queue.busy());
    }
    void anOldChangeMadeLateDoesNotStayOnTop()
    {
        FakeStore store;
        KeyringQueue queue(&store);
        queue.setDeadline(std::chrono::milliseconds(50));
        int told = 0;
        store.hold = true;
        queue.write("old", [](SecretStore::Result) {});
        QTRY_VERIFY(!queue.busy());
        queue.write("new", [&](SecretStore::Result r) { told += r == SecretStore::Result::Ok; });
        const auto late = store.held.front(), now = store.held.back();
        store.held.clear();
        late(); // while the new one is being made
        QCOMPARE(store.value, QByteArray("old"));
        now();
        QCOMPARE(store.held.size(), 1u); // which made first is the keyring's secret, so once more
        store.finishNewestFirst();
        QCOMPARE(store.value, QByteArray("new"));
        QCOMPARE(told, 1);
        QTest::qWait(120); // no deadline is left running
        QVERIFY(queue.stored() && !queue.busy());
        QCOMPARE(told, 1);
    }
    void whatIsNotSafeIsNotOpened()
    {
        const QByteArray entry = R"({"server":"https://vault.example.org/"})";
        Rig r;
        r.store.value = entry;
        // The same folder a second time, also for a second program.
        VaultController second(r.dir.filePath(u"data"_s), &r.store, &r.settings);
        QCOMPARE(second.phase(), u"blocked"_s);
        QVERIFY(second.blocked().contains(QStringLiteral(KY_BRAND_NAME)));
        r.store.silent = true;
        second.start();
        QCOMPARE(r.store.reads, 0);
        second.lock();
        second.sync(true);
        second.run(u"sign_out"_s, {});
        QCOMPARE(second.phase(), u"blocked"_s);
        QCOMPARE(second.get(u"status"_s).value(u"code"_s), u"in_use"_s);
        QCOMPARE(r.store.value, entry);
        QCOMPARE(r.vault.blocked(), QString());
        r.vault.giveUp();
        QCOMPARE(r.vault.phase(), u"blocked"_s);
        VaultController third(r.dir.filePath(u"data"_s), &r.store, &r.settings);
        QCOMPARE(third.phase(), u"starting"_s); // and the folder is free

        const auto all = QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner;
        Rig open;
        const QString odd = open.dir.filePath(u"it's open"_s);
        QVERIFY(QDir().mkpath(odd) && QFile::setPermissions(odd, all | QFile::ReadOther | QFile::WriteOther | QFile::ExeOther));
        VaultController no(odd + u"/data"_s, &open.store, &open.settings);
        QCOMPARE(no.phase(), u"blocked"_s);
        QVERIFY2(no.blocked().contains(odd) && no.blocked().contains(u"chmod o-w '"_s + open.dir.filePath(u"it'\\''s open'"_s)), qPrintable(no.blocked()));
    }
    // A folder that cannot be trusted just now says nothing about the copy in it.
    void aCopyOutOfReachIsKept()
    {
        QTemporaryDir dir;
        FakeStore store;
        QSettings settings{dir.filePath(u"settings.ini"_s), QSettings::IniFormat};
        const QString data = dir.filePath(u"data"_s), file = data + u"/vault.cache"_s;
        QVERIFY(QDir().mkpath(data));
        QFile f(file);
        QVERIFY(f.open(QIODevice::WriteOnly) && f.write("one\nsealed") > 0);
        f.close();
        QVERIFY(QFile::setPermissions(file, QFile::ReadOwner | QFile::WriteOwner));
        const QByteArray entry = R"({"server":"https://vault.example.org/","email":"a@example.org","device_id":"d","refresh_token":"r","cache_key":"k","key_id":"one","user_id":"u","cache_version":1})";
        store.value = entry;
        const auto all = QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner;
        QVERIFY(QFile::setPermissions(dir.path(), all | QFile::ReadOther | QFile::WriteOther | QFile::ExeOther));
        {
            VaultController vault(data, &store, &settings);
            vault.start();
            QCOMPARE(vault.phase(), u"blocked"_s);
            QCOMPARE(store.value, entry);
            QVERIFY(QFile::exists(file));
        }
        // In reach again, this one does not open with its key: of no use, deleted, and the person hears of it.
        QVERIFY(QFile::setPermissions(dir.path(), all));
        VaultController again(data, &store, &settings);
        again.start();
        QTRY_VERIFY(!QFile::exists(file));
        QTRY_VERIFY(again.dropped());
        QVERIFY(store.value.isEmpty());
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
        QVERIFY(gone.vault.dropped());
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
        QVERIFY(!stuck.vault.dropped()); // it is still there
        QFile::setPermissions(data, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
        QVERIFY(left(stuck));
        QCOMPARE(stuck.vault.remains(), data);
    }
};
QTEST_MAIN(ControllerTest)
#include "ControllerTest.moc"
