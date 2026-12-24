// Walks every screen at desktop, phone and rotated-phone sizes on demo data.
// KY_SHOTS=<folder> also writes the pictures.
#include "AppIds.h"
#include "UiRig.h"

#include <QClipboard>
#include <QDir>
#include <QStandardPaths>

class UiTest : public QObject
{
    Q_OBJECT
    QString m_tag;
    void look(UiRig& r, const QString& name)
    {
        QTest::qWait(250);
        const QStringList bad = r.audit();
        const QString dir = qEnvironmentVariable("KY_SHOTS");
        if (!dir.isEmpty()) {
            QDir().mkpath(dir);
            QVERIFY(r.window->grabWindow().save(dir + u"/vault-"_s + name + u'-' + m_tag + u".png"_s));
        }
        QVERIFY2(bad.isEmpty(), qPrintable(name + u' ' + m_tag + u":\n  "_s + bad.join(u"\n  "_s)));
    }

    // Types into the open editor of "Example Shop" while the same item changes elsewhere, then saves.
    QString editBothWays(UiRig& r)
    {
        const QString id = r.open(u"Example Shop"_s);
        QVariantMap theirs = r.value(u"edit_form"_s, {{u"id"_s, id}});
        r.click(r.find(u"edit"_s));
        r.type(u"name"_s, u"Mine"_s);
        r.type(u"username"_s, u"typed here"_s);
        QVariantMap login = theirs.value(u"login"_s).toMap();
        login.insert(u"password"_s, u"newer"_s);
        login.insert(u"username"_s, u"changed there"_s);
        theirs.insert(u"login"_s, login);
        r.vault.run(u"save"_s, {{u"form"_s, theirs}});
        QTest::qWait(300);
        r.click(r.find(u"save"_s));
        QTest::qWait(300);
        return id;
    }

private Q_SLOTS:
    void cleanup()
    {
        const QStringList w = std::exchange(uiWarnings, {});
        QVERIFY2(w.isEmpty(), qPrintable(w.join(u'\n')));
    }
    // First: the engine decides once per process.
    void noScreenIsKeptForTheNextVersion()
    {
        QDir cache(QStandardPaths::writableLocation(QStandardPaths::CacheLocation) + u"/qmlcache"_s);
        cache.removeRecursively();
        UiRig r;
        r.vault.start();
        QTRY_COMPARE(r.vault.phase(), u"signed_out"_s);
        QTest::qWait(500);
        QCOMPARE(QDir(cache.path()).entryList(QDir::Files), QStringList());
    }
    void anEntryTheKeyringKeepsIsNamed()
    {
        UiRig r;
        r.store.value = "{\"nonsense\":1}";
        r.vault.start();
        r.store.available = false;
        QTRY_VERIFY(r.vault.keyringRemains());
        for (const auto& [w, h] : {std::pair{360, 720}, {720, 360}}) {
            m_tag = u"%1x%2-light"_s.arg(w).arg(h);
            r.size(w, h);
            QQuickItem* banner = r.find(u"keyringRemains"_s);
            QVERIFY(banner && banner->property("text").toString().contains(thisApp.id));
            look(r, u"keyring-remains"_s);
        }
    }
    // What the app says when a start may not go on, when it deleted a copy, and after half a save.
    void whatDidNotWorkIsSaid()
    {
        QTemporaryDir place;
        const QString open = place.filePath(u"shared by a group"_s);
        const auto all = QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner;
        const auto show = [&](UiRig& u, const QString& object, const QString& shot, const QStringList& words) {
            for (const auto& [w, h, scheme] : {std::tuple{360, 720, u"light"_s}, {720, 360, u"dark"_s}, {1280, 800, u"light"_s}}) {
                m_tag = u"%1x%2-%3"_s.arg(w).arg(h).arg(scheme);
                u.theme.setScheme(scheme);
                u.size(w, h);
                QTRY_VERIFY(u.find(object));
                for (const QString& word : words)
                    QVERIFY2(u.find(object)->property("text").toString().contains(word), qPrintable(word));
                look(u, shot);
            }
        };
        // One after the other: the screens find their controller by its name, so there is one at a time.
        {
            UiRig second;
            second.vault.giveUp();
            show(second, u"blocked"_s, u"blocked"_s, {QStringLiteral(KY_BRAND_NAME)});
            QVERIFY(second.find(u"close"_s) && !second.find(u"signIn"_s) && !second.find(u"unlock"_s));
        }
        QVERIFY(QDir().mkpath(open) && QFile::setPermissions(open, all | QFile::ReadOther | QFile::WriteOther | QFile::ExeOther));
        {
            UiRig unsafe(open + u"/data"_s);
            show(unsafe, u"blocked"_s, u"blocked-folder"_s, {open, u"chmod o-w '"_s + open + u'\''});
        }

        UiRig r;
        QFile f(r.dir.filePath(u"data/vault.cache"_s));
        QVERIFY(f.open(QIODevice::WriteOnly) && f.write("one\nsealed") > 0);
        f.close();
        r.vault.start();
        show(r, u"dropped"_s, u"dropped"_s, {});
        r.vault.run(u"start_demo"_s, {});
        QTRY_COMPARE_WITH_TIMEOUT(r.vault.phase(), u"unlocked"_s, 20000);
        for (const QString& code : {u"kdf_argon2id"_s, u"kdf_pbkdf2"_s}) {
            CoreClient::Reply no;
            no.error = code;
            r.vault.synced(no, false);
            show(r, u"syncProblem"_s, code, {r.vault.errorText(no)});
            // On a phone held sideways too: the message is seen first, and there is room for the items.
            r.size(720, 360);
            auto* list = r.find(u"itemList"_s);
            QTRY_VERIFY(r.find(u"syncProblem"_s)->mapToItem(list, QPointF()).y() >= 0);
            QVERIFY(list->height() >= 150);
            // Somebody further down is not taken away from there.
            const auto top = [&] { return list->property("contentY").toDouble() - list->property("originY").toDouble() < 1; };
            r.vault.synced({}, false);
            list->setProperty("currentIndex", 0);
            QTRY_VERIFY(!r.find(u"syncProblem"_s) && top());
            list->forceActiveFocus();
            for (int i = 0; i < 6; ++i)
                QTest::keyClick(r.window, Qt::Key_Down);
            double there = 0;
            const auto still = [&] { // the list glides after the keys for about a second
                const double before = std::exchange(there, list->property("contentY").toDouble());
                return qFuzzyCompare(before + 1, there + 1);
            };
            QTRY_VERIFY(!top());
            QTRY_VERIFY((QTest::qWait(150), still()));
            r.vault.synced(no, false);
            QTest::qWait(300);
            QCOMPARE(list->property("contentY").toDouble(), there); // the items did not move
            r.vault.synced({}, false);
            QMetaObject::invokeMethod(list, "positionViewAtBeginning");
            list->setProperty("resting", true); // as after scrolling back
            QTest::qWait(100);
            r.vault.synced(no, false);
            QTRY_VERIFY(r.find(u"syncProblem"_s) && top());
        }
        r.vault.synced({}, false);
        QTRY_VERIFY(!r.find(u"syncProblem"_s));
        r.open(u"Home Wi-Fi"_s);
        auto* shell = qvariant_cast<QQuickItem*>(r.find(u"view"_s)->property("item"));
        const QString words = u"The item was saved. Its collections were not changed."_s;
        QVERIFY(shell->setProperty("notice", words));
        show(r, u"notice"_s, u"notice"_s, {words});
        r.open(u"Example Shop"_s);
        QVERIFY(!r.find(u"notice"_s)); // it was about the other one
    }
    void everyScreen_data()
    {
        QTest::addColumn<int>("w");
        QTest::addColumn<int>("h");
        QTest::addColumn<QString>("scheme");
        for (const char* s : {"light", "dark"}) {
            QTest::addRow("1280x800-%s", s) << 1280 << 800 << QString::fromLatin1(s);
            QTest::addRow("360x720-%s", s) << 360 << 720 << QString::fromLatin1(s);
        }
        QTest::addRow("720x360-light") << 720 << 360 << u"light"_s;
        QTest::addRow("800x1280-dark") << 800 << 1280 << u"dark"_s;
    }
    void everyScreen()
    {
        QFETCH(int, w);
        QFETCH(int, h);
        QFETCH(QString, scheme);
        m_tag = QString::fromLatin1(QTest::currentDataTag());
        UiRig r;
        QVERIFY(r.window);
        r.theme.setScheme(scheme);
        r.size(w, h);
        QVERIFY(QTest::qWaitForWindowExposed(r.window));
        look(r, u"starting"_s);
        r.vault.start();
        QTRY_COMPARE(r.vault.phase(), u"signed_out"_s);
        look(r, u"signin"_s);
        QCOMPARE(r.find(u"hostedSignIn"_s) != nullptr, bool(KY_BRAND_KROTRI));
        QCOMPARE(r.find(u"server"_s) == nullptr, bool(KY_BRAND_KROTRI));
#if KY_BRAND_KROTRI
        QVERIFY(!r.find(u"signIn"_s));
        QVERIFY(r.find(u"hostedSignIn"_s)->mapToScene({}).y() < r.find(u"useSelfHosted"_s)->mapToScene({}).y());
        QVERIFY(r.click(r.find(u"useSelfHosted"_s)));
        look(r, u"selfhosted"_s);
        QVERIFY(!r.find(u"hostedSignIn"_s));
        QVERIFY(r.type(u"server"_s, u"Vault.Krotri.app."_s));
        look(r, u"krotri-address"_s);
        QVERIFY(r.click(r.find(u"signInBack"_s)));
#endif
        QVERIFY(r.click(r.find(u"tryDemo"_s)));
        QTRY_COMPARE_WITH_TIMEOUT(r.vault.phase(), u"unlocked"_s, 20000);
        look(r, u"list"_s);

        const bool wide = w >= 960, phone = w < 640;
        if (!wide) {
            QVERIFY(r.click(r.find(u"menu"_s)));
            QTest::qWait(400);
            look(r, u"menu"_s);
            QTest::keyClick(r.window, Qt::Key_Escape);
            QTest::qWait(400);
            QVERIFY(!r.find({}, u"Lock now"_s)); // the menu closed
        }
        for (const auto& [type, shot] : {std::pair{u"login"_s, u"login"_s}, {u"card"_s, u"card"_s}, {u"identity"_s, u"identity"_s}, {u"note"_s, u"note"_s}}) {
            QString id;
            for (int i = 0; i < r.vault.items()->rowCount(); ++i)
                if (r.vault.items()->data(r.vault.items()->index(i), ItemModel::TypeRole) == type) {
                    id = r.vault.items()->data(r.vault.items()->index(i), ItemModel::IdRole).toString();
                    break;
                }
            QVERIFY(!id.isEmpty());
            auto* shell = qvariant_cast<QQuickItem*>(r.find(u"view"_s)->property("item"));
            QVERIFY(QMetaObject::invokeMethod(shell, "openItem", QVariant(id)));
            look(r, shot);
            if (r.find(u"edit"_s)) {
                QVERIFY(r.click(r.find(u"edit"_s)));
                look(r, u"edit-"_s + shot);
                QVERIFY(r.type(u"name"_s, u"Changed"_s));
                QTest::keyClick(r.window, Qt::Key_Escape);
                QTest::qWait(250);
                if (type == u"login"_s)
                    look(r, u"discard"_s);
                QVERIFY(r.click(r.find({}, u"Discard"_s)));
                QTest::qWait(300);
            }
            if (phone)
                QTest::keyClick(r.window, Qt::Key_Escape);
        }
        // An item that asks for the master password first, and one that changed while it was edited.
        r.open(u"Project board"_s);
        look(r, u"protected"_s);
        if (phone)
            QTest::keyClick(r.window, Qt::Key_Escape);
        editBothWays(r);
        look(r, u"conflict"_s);
        QTest::keyClick(r.window, Qt::Key_Escape);
        QTest::qWait(250);
        QVERIFY(r.click(r.find({}, u"Discard"_s)));
        QTest::qWait(300);
        if (phone)
            QTest::keyClick(r.window, Qt::Key_Escape);
        const auto page = [&](const QString& name, const QString& title) {
            QVERIFY(r.click(wide ? r.find({}, title) : r.find(u"nav-"_s + name)));
            look(r, name);
        };
        page(u"generator"_s, u"Generator"_s);
        page(u"settings"_s, u"Settings"_s);
        QVERIFY(r.find(u"legalNotice"_s));
        QVERIFY(r.click(r.find(u"licences"_s)));
        look(r, u"licences"_s);
        auto* licences = r.find(u"licenceList"_s);
        QTest::mouseClick(r.window, Qt::LeftButton, {}, licences->mapToScene(QPointF(100, 20)).toPoint());
        look(r, u"licence-text"_s);
        QVERIFY(r.find(u"licenceText"_s)->property("count").toInt() > 600); // the whole GPL
        QTest::keyClick(r.window, Qt::Key_Escape);
        QTest::qWait(100);
        QVERIFY(r.find(u"licenceList"_s));
        QTest::keyClick(r.window, Qt::Key_Escape);
        QTest::qWait(100);
        QVERIFY(r.find(u"legalNotice"_s));
        r.vault.lock();
        QTRY_COMPARE(r.vault.phase(), u"locked"_s);
        look(r, u"locked"_s);
    }
    // One account leaves traces on every page, signs out or locks, and none of them survives.
    void nothingOfAnAccountSurvives_data()
    {
        QTest::addColumn<bool>("draft");
        QTest::addColumn<bool>("signOut");
        for (const bool draft : {false, true})
            for (const bool out : {false, true})
                QTest::addRow("%s, %s", draft ? "draft" : "search", out ? "sign out" : "lock") << draft << out;
    }
    void nothingOfAnAccountSurvives()
    {
        QFETCH(bool, draft);
        QFETCH(bool, signOut);
        const QString mark = u"Bikeshed"_s;
        UiRig r;
        r.size(1280, 800);
        r.vault.start();
        r.vault.run(u"start_demo"_s, {});
        QTRY_COMPARE_WITH_TIMEOUT(r.vault.phase(), u"unlocked"_s, 20000);
        const int before = r.vault.items()->count();
        r.vault.run(u"save"_s, {{u"form"_s, QVariantMap{{u"type"_s, u"login"_s}, {u"name"_s, mark}, {u"notes"_s, mark},
                                                         {u"login"_s, QVariantMap{{u"username"_s, mark}, {u"password"_s, mark}}}}}});
        QTRY_COMPARE(r.vault.items()->count(), before + 1);
        QVERIFY(r.type(u"search"_s, mark));
        QTRY_COMPARE(r.vault.items()->count(), 1);
        const QString id = r.vault.items()->data(r.vault.items()->index(0), ItemModel::IdRole).toString();
        auto* shell = qvariant_cast<QQuickItem*>(r.find(u"view"_s)->property("item"));
        QVERIFY(QMetaObject::invokeMethod(shell, "openItem", QVariant(id)));
        QTest::qWait(100);
        if (draft) {
            QVERIFY(r.click(r.find(u"edit"_s)));
            QVERIFY(r.type(u"name"_s, mark + u" draft"_s));
            QTest::keyClick(r.window, Qt::Key_Escape); // leaves the question on screen
            QTest::qWait(250);
            QVERIFY(r.find({}, u"Discard"_s));
        }
        r.vault.copyPlain(mark);
        r.vault.toast(mark);
        QVERIFY(r.holding(mark).size() > 3);
        if (signOut)
            r.vault.run(u"sign_out"_s, {});
        else
            r.vault.lock();
        QTest::qWait(300);
        QCOMPARE(r.holding(mark), QStringList());
        QCOMPARE(QGuiApplication::clipboard()->text(), QString());
        QVERIFY(!r.find({}, u"Discard"_s));
        if (signOut)
            r.vault.run(u"start_demo"_s, {});
        else
            r.vault.run(u"unlock"_s, {{u"password"_s, u"demo"_s}});
        QTRY_COMPARE_WITH_TIMEOUT(r.vault.phase(), u"unlocked"_s, 20000);
        QTest::qWait(200);
        QCOMPARE(r.find(u"search"_s)->property("text").toString(), QString());
        QCOMPARE(r.vault.items()->count(), signOut ? before : before + 1);
        QVERIFY(!r.find(u"edit"_s)); // no item is open
        if (signOut)
            QCOMPARE(r.holding(mark), QStringList());
    }
    void typedPasswordGoesWithALock()
    {
        UiRig r;
        r.size(360, 720);
        r.vault.start();
        r.vault.run(u"start_demo"_s, {});
        QTRY_COMPARE_WITH_TIMEOUT(r.vault.phase(), u"unlocked"_s, 20000);
        r.vault.lock();
        QTRY_VERIFY(r.find(u"unlockPassword"_s));
        QVERIFY(r.type(u"unlockPassword"_s, u"half typed"_s));
        r.vault.lockWatcher()->sessionLocked();
        QCOMPARE(r.find(u"unlockPassword"_s)->property("text").toString(), QString());

        // The screen locks while the vault is opening: it stays shut, and the page can be used again.
        QVERIFY(r.type(u"unlockPassword"_s, u"demo"_s));
        QQuickItem* button = r.find(u"unlock"_s);
        QVERIFY(QMetaObject::invokeMethod(button, "clicked")); // no waiting, or the vault is open before the lock
        QVERIFY(!button->isEnabled());
        r.vault.lockWatcher()->sessionLocked();
        QTest::qWait(500);
        QCOMPARE(r.vault.phase(), u"locked"_s);
        QVERIFY(button->isEnabled());
        QVERIFY(r.type(u"unlockPassword"_s, u"demo"_s));
        QVERIFY(r.click(button));
        QTRY_COMPARE_WITH_TIMEOUT(r.vault.phase(), u"unlocked"_s, 20000);
    }
    // A Krotri password must never be typed into the self-hosted form.
    void krotriAddressLocksTheForm()
    {
#if KY_BRAND_KROTRI
        UiRig r;
        r.size(360, 720);
        r.vault.start();
        QVERIFY(r.click(r.find(u"useSelfHosted"_s)));
        QVERIFY(r.type(u"server"_s, u"vault.example.org"_s));
        QVERIFY(r.type(u"email"_s, u"sam@example.org"_s));
        QVERIFY(r.type(u"password"_s, u"typed too early"_s));
        QVERIFY(r.find(u"password"_s)->isEnabled() && r.find(u"signIn"_s)->isEnabled());
        QVERIFY(!r.find(u"krotriAddress"_s));
        for (const QString& own : {u"krotri.app"_s, u"HTTPS://Vault.KROTRI.app.:443/x"_s, u"sam@krotri.app"_s, u"ｋｒｏｔｒｉ.app"_s}) {
            QVERIFY(r.type(u"server"_s, own));
            QVERIFY2(r.find(u"krotriAddress"_s), qPrintable(own));
            QVERIFY2(!r.find(u"password"_s)->isEnabled() && !r.find(u"email"_s)->isEnabled() && !r.find(u"signIn"_s)->isEnabled(), qPrintable(own));
            QCOMPARE(r.find(u"password"_s)->property("text").toString(), QString());
        }
        for (const QString& other : {u"notkrotri.app"_s, u"krotri.app.example.org"_s}) {
            QVERIFY(r.type(u"server"_s, other));
            QVERIFY2(r.find(u"password"_s)->isEnabled() && !r.find(u"krotriAddress"_s), qPrintable(other));
        }
        QVERIFY(r.type(u"password"_s, u"secret"_s));
        QVERIFY(r.click(r.find(u"signInBack"_s)));
        QVERIFY(r.find(u"hostedSignIn"_s) && !r.find(u"password"_s));
        QVERIFY(r.click(r.find(u"useSelfHosted"_s)));
        QCOMPARE(r.find(u"password"_s)->property("text").toString(), QString());
#else
        QSKIP("only the Krotri build has a hosted account to keep apart");
#endif
    }
    void themesFollowTheBuild()
    {
        m_tag = u"1280x800"_s;
        UiRig r;
        r.size(1280, 800);
        r.vault.start();
        r.vault.run(u"start_demo"_s, {});
        QTRY_COMPARE(r.vault.phase(), u"unlocked"_s);
        for (const QVariant& pair : r.theme.pairs())
            for (const QString& s : {u"light"_s, u"dark"_s}) {
                r.theme.setPair(pair.toMap().value(u"id"_s).toString());
                r.theme.setScheme(s);
                QTest::qWait(60);
                QCOMPARE(r.window->color(), r.theme.bg());
            }
    }
    // Add, edit, search, bin and restore with the mouse and keyboard, as a person would.
    void editingWorks()
    {
        UiRig r;
        r.size(360, 720);
        QVERIFY(QTest::qWaitForWindowExposed(r.window));
        r.vault.start();
        QVERIFY(r.click(r.find(u"tryDemo"_s)));
        QTRY_COMPARE_WITH_TIMEOUT(r.vault.phase(), u"unlocked"_s, 20000);
        const int before = r.vault.items()->count();
        const int trashed = r.vault.sections().value(u"trashed"_s).toInt();
        QVERIFY(r.click(r.find(u"add"_s)));
        QTest::keyClick(r.window, Qt::Key_Escape);
        QTest::qWait(250);
        QVERIFY(!r.find(u"save"_s)); // nothing typed, nothing to ask about
        QVERIFY(r.click(r.find(u"add"_s)));
        QVERIFY(r.click(r.find(u"save"_s)));
        QTest::qWait(200);
        QVERIFY(r.find(u"name"_s)); // refused: no name yet
        QVERIFY(r.type(u"name"_s, u"Bike shed"_s));
        QVERIFY(r.type(u"username"_s, u"sam"_s));
        QVERIFY(r.click(r.find({}, u"Generate password"_s)));
        QTest::keyClick(r.window, Qt::Key_Escape);
        QTest::qWait(250);
        QVERIFY(r.find({}, u"Discard"_s)); // typed text is not lost without asking
        QTest::keyClick(r.window, Qt::Key_Escape); // closes the question, not the page
        QTest::qWait(250);
        // Changing another control must not undo what was typed.
        QVERIFY(r.click(r.find({}, u"Favourite"_s)));
        QVERIFY(r.click(r.find(u"save"_s)));
        QTRY_VERIFY(!r.find(u"save"_s));
        QTRY_COMPARE(r.vault.items()->count(), before + 1);
        QVERIFY(r.find({}, u"Remove from favourites"_s));
        QTest::keyClick(r.window, Qt::Key_Escape);
        QTest::qWait(200);
        QVERIFY(r.type(u"search"_s, u"bike"_s));
        QTRY_COMPARE(r.vault.items()->count(), 1);
        const auto row = r.vault.items()->index(0);
        QCOMPARE(r.vault.items()->data(row, ItemModel::SubtitleRole).toString(), u"sam"_s);
        const QString id = r.vault.items()->data(row, ItemModel::IdRole).toString();
        const QString password = r.vault.get(u"secret"_s, {{u"id"_s, id}, {u"field"_s, u"password"_s}}).value(u"value"_s).toMap().value(u"value"_s).toString();
        QCOMPARE(password.size(), 20);
        QVERIFY(r.click(r.find({}, u"Copy password of Bike shed"_s)));
        QCOMPARE(QGuiApplication::clipboard()->text(), password);
        auto* copy = r.find({}, u"Copy password of Bike shed"_s); // the rest of the row opens the item
        QTest::mouseClick(r.window, Qt::LeftButton, {}, copy->mapToScene(QPointF(-60, copy->height() / 2)).toPoint());
        QTest::qWait(200);
        QVERIFY(r.click(r.find({}, u"Move to trash"_s)));
        QTest::qWait(300);
        QQuickItem* confirm = nullptr;
        r.walk(r.window->contentItem(), [&](QQuickItem* i) {
            if (i->inherits("QQuickAbstractButton") && i->property("text") == u"Move to trash"_s)
                confirm = i; // the last one is in the dialog on top
        });
        QVERIFY(r.click(confirm));
        QTRY_COMPARE(r.vault.items()->count(), 0);
        QCOMPARE(r.vault.sections().value(u"trashed"_s).toInt(), trashed + 1);
    }
    // An edit never replaces a version the user has not seen, and never loses what was typed.
    void anEditMeetsANewerVersion()
    {
        UiRig r;
        r.size(360, 720);
        r.vault.start();
        r.vault.run(u"start_demo"_s, {});
        QTRY_COMPARE_WITH_TIMEOUT(r.vault.phase(), u"unlocked"_s, 20000);
        const QString id = editBothWays(r);
        const auto login = [&] { return r.value(u"edit_form"_s, {{u"id"_s, id}}).value(u"login"_s).toMap(); };
        QCOMPARE(login().value(u"password"_s), u"newer"_s); // nothing was saved
        QCOMPARE(login().value(u"username"_s), u"changed there"_s);
        const auto chosen = [&](const QString& name) { return r.find(name) && r.find(name)->property("checked").toBool(); };
        QVERIFY(chosen(u"mine-name"_s));
        QVERIFY(chosen(u"theirs-login.password"_s)); // only they changed it
        QVERIFY(chosen(u"mine-login.username"_s)); // both did: the user decides
        QVERIFY(!r.find(u"mine-notes"_s)); // the same on both sides
        QCOMPARE(r.find(u"theirs-login.username"_s)->property("value").toString(), u"changed there"_s);
        QVERIFY(!r.find(u"theirs-login.password"_s)->property("value").toString().contains(u"newer"_s));
        QVERIFY(r.click(r.find(u"theirs-login.username"_s)));
        QVERIFY(chosen(u"theirs-login.username"_s) && !chosen(u"mine-login.username"_s));
        QVERIFY(r.click(r.find(u"save"_s)));
        QTRY_VERIFY(!r.find(u"save"_s));
        QCOMPARE(login().value(u"password"_s), u"newer"_s);
        QCOMPARE(login().value(u"username"_s), u"changed there"_s);
        QCOMPARE(r.value(u"item"_s, {{u"id"_s, id}}).value(u"name"_s), u"Mine"_s);

        // Deleted elsewhere: what was typed becomes a new item.
        const int before = r.vault.items()->count();
        const QVariantMap shown = r.value(u"item"_s, {{u"id"_s, id}});
        QVERIFY(r.click(r.find(u"edit"_s)));
        QVERIFY(r.type(u"name"_s, u"Still mine"_s));
        r.vault.run(u"trash"_s, {{u"id"_s, id}, {u"base"_s, shown.value(u"base"_s)}});
        QTRY_COMPARE(r.vault.items()->count(), before - 1);
        QVERIFY(r.click(r.find(u"save"_s)));
        QTRY_VERIFY(r.find(u"gone"_s));
        QCOMPARE(r.find(u"name"_s)->property("text").toString(), u"Still mine"_s);
        QVERIFY(r.click(r.find(u"save"_s)));
        QTRY_VERIFY(!r.find(u"save"_s));
        QCOMPARE(r.vault.items()->count(), before);
    }
    // The question "delete for good?" is about the item as it was shown.
    void aDeleteQuestionDoesNotOutliveAChange()
    {
        UiRig r;
        r.size(1280, 800);
        r.vault.start();
        r.vault.run(u"start_demo"_s, {});
        QTRY_COMPARE_WITH_TIMEOUT(r.vault.phase(), u"unlocked"_s, 20000);
        const QString id = r.open(u"Example Shop"_s);
        const auto base = [&] { return r.value(u"item"_s, {{u"id"_s, id}}).value(u"base"_s); };
        QVERIFY(r.click(r.find({}, u"Move to trash"_s)));
        QTest::qWait(300);
        r.vault.run(u"set_favorite"_s, {{u"id"_s, id}, {u"base"_s, base()}, {u"on"_s, true}});
        QTest::qWait(300);
        QQuickItem* confirm = nullptr;
        r.walk(r.window->contentItem(), [&](QQuickItem* i) {
            if (i->inherits("QQuickAbstractButton") && i->property("text") == u"Move to trash"_s)
                confirm = i;
        });
        QVERIFY(r.click(confirm));
        QTest::qWait(300);
        QVERIFY(!r.value(u"item"_s, {{u"id"_s, id}}).value(u"trashed"_s).toBool());
    }
    void aProtectedItemShowsNothingUntilThePasswordAndCanThenBeEdited()
    {
        UiRig r;
        r.size(1280, 800);
        r.vault.start();
        r.vault.run(u"start_demo"_s, {});
        QTRY_COMPARE_WITH_TIMEOUT(r.vault.phase(), u"unlocked"_s, 20000);
        const QString id = r.open(u"Project board"_s);
        QVERIFY(!r.find(u"edit"_s) && !r.find(u"passwordRow"_s));
        QCOMPARE(r.holding(u"board.example.org"_s), QStringList());
        r.vault.run(u"verify"_s, {{u"id"_s, id}, {u"password"_s, u"demo"_s}});
        QTRY_VERIFY(r.find(u"passwordRow"_s));
        QVERIFY(!r.holding(u"board.example.org"_s).isEmpty());
        QVERIFY(r.click(r.find(u"edit"_s)));
        QTest::qWait(100);
        QVERIFY(r.type(u"name"_s, u"Project board 2"_s));
        QVERIFY(r.click(r.find(u"save"_s)));
        QTRY_VERIFY(!r.find(u"save"_s));
        QCOMPARE(r.value(u"item"_s, {{u"id"_s, id}}).value(u"name"_s), u"Project board 2"_s);
        // Looking at something else closes it again.
        r.open(u"Example Shop"_s);
        QVERIFY(r.value(u"item"_s, {{u"id"_s, id}}).value(u"needsReprompt"_s).toBool());
    }
    // A field low on the page must stay in view when the on-screen keyboard takes half the window.
    void focusedFieldStaysVisible()
    {
        UiRig r;
        r.size(360, 720);
        QVERIFY(QTest::qWaitForWindowExposed(r.window));
        r.vault.start();
        QVERIFY(r.click(r.find(u"tryDemo"_s)));
        QTRY_COMPARE_WITH_TIMEOUT(r.vault.phase(), u"unlocked"_s, 20000);
        QVERIFY(r.click(r.find(u"add"_s)));
        QTest::qWait(200);
        for (int i = 0; i < 9; ++i) {
            QTest::keyClick(r.window, Qt::Key_Tab);
            QTest::qWait(30);
            r.size(360, 380);
            QQuickItem* f = r.window->activeFocusItem();
            QVERIFY(f);
            const QRectF at = f->mapRectToScene(QRectF(0, 0, f->width(), f->height()));
            QVERIFY2(at.top() >= 0 && at.bottom() <= 380, qPrintable(u"step %1 (%2): %3 to %4"_s.arg(i).arg(QLatin1String(f->metaObject()->className())).arg(at.top()).arg(at.bottom())));
            r.size(360, 720);
        }
    }
    void lockWipesTheScreen()
    {
        UiRig r;
        r.size(1280, 800);
        r.vault.start();
        r.vault.run(u"start_demo"_s, {});
        QTRY_COMPARE(r.vault.phase(), u"unlocked"_s);
        QVERIFY(r.click(r.find({}, u"Lock now"_s)));
        QTRY_VERIFY(r.find(u"unlockPassword"_s));
        QVERIFY(!r.find(u"itemList"_s));
        for (const char c : {'d', 'e', 'm', 'o'})
            QTest::keyClick(r.window, c);
        QTest::keyClick(r.window, Qt::Key_Return);
        QTRY_COMPARE_WITH_TIMEOUT(r.vault.phase(), u"unlocked"_s, 20000);
    }
};
KV_UI_MAIN(UiTest)
#include "UiTest.moc"
