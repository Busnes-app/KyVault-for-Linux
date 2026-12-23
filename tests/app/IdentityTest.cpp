// Krotri Vault and KyVault are two apps that can live side by side. This holds the exact values of each and
// starts this build's controller in a home where both apps have files. scripts/test-keyring.sh does the same
// with both finished programs, the keyring and the bus.
#include "AppIds.h"
#include "AppSetup.h"
#include "FakeStore.h"
#include "Notices.h"
#include "VaultController.h"

#include <QDirIterator>
#include <QGuiApplication>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QTest>

using namespace Qt::StringLiterals;

class IdentityTest : public QObject
{
    Q_OBJECT
    QTemporaryDir m_home;
    QString file(const AppIds& app, const QString& kind, const QString& name) const { return m_home.filePath(kind + u'/' + app.id + u'/' + name); }
    static void put(const QString& path, const QByteArray& text)
    {
        QVERIFY(QDir().mkpath(QFileInfo(path).path()));
        // As the app makes it: the core refuses a folder that others may open.
        QVERIFY(QFile::setPermissions(QFileInfo(path).path(), QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner));
        QFile f(path);
        QVERIFY(f.open(QIODevice::WriteOnly));
        f.write(text);
    }
    // Every file of one app with its text and its time of change.
    QMap<QString, QByteArray> filesOf(const AppIds& app) const
    {
        QMap<QString, QByteArray> out;
        QDirIterator it(m_home.path(), QDir::Files | QDir::Hidden, QDirIterator::Subdirectories);
        while (it.hasNext()) {
            QFile f(it.next());
            if (f.fileName().contains(u'/' + app.id + u'/') && f.open(QIODevice::ReadOnly))
                out[f.fileName()] = QByteArray::number(it.fileInfo().lastModified().toMSecsSinceEpoch()) + f.readAll();
        }
        return out;
    }
private Q_SLOTS:
    void initTestCase()
    {
        for (const char* kind : {"data", "config", "cache"})
            qputenv(("XDG_" + QByteArray(kind).toUpper() + "_HOME").constData(), QFile::encodeName(m_home.filePath(QLatin1StringView(kind))));
        setIdentity();
    }
    void namesAreExact()
    {
        QCOMPARE(QGuiApplication::desktopFileName(), thisApp.id);
        QCOMPARE(QGuiApplication::applicationDisplayName(), thisApp.name);
        QCOMPARE(QCoreApplication::organizationDomain(), thisApp.domain);
        QCOMPARE(QCoreApplication::applicationName(), u"vault"_s);
        QCOMPARE(dataFolder(), m_home.filePath(u"data/"_s + thisApp.id));
        QCOMPARE(QSettings().fileName(), file(thisApp, u"config"_s, u"vault.ini"_s));
        QCOMPARE(QStandardPaths::writableLocation(QStandardPaths::CacheLocation), file(thisApp, u"cache"_s, u"vault"_s));
        QCOMPARE(QStandardPaths::writableLocation(QStandardPaths::AppDataLocation), file(thisApp, u"data"_s, u"vault"_s));
    }
    void onlyItsOwnLicenceFolderIsRead()
    {
        const auto crates = [this](const AppIds& app) { return m_home.filePath(u"data/licenses/"_s + app.id + u"/third-party/rust-crates.txt"_s); };
        const auto listed = [](const QString& path) {
            const QVariantList all = Notices().list();
            return std::ranges::any_of(all, [&](const QVariant& n) { return n.toMap().value(u"path"_s) == path; });
        };
        put(crates(otherApp), "theirs");
        QVERIFY(!listed(crates(otherApp)));
        put(crates(thisApp), "ours");
        QVERIFY(listed(crates(thisApp)));
        QVERIFY(QDir(m_home.filePath(u"data/licenses"_s)).removeRecursively());
    }
    void theOtherAppIsLeftAlone()
    {
        for (const AppIds* app : {&thisApp, &otherApp}) {
            put(file(*app, u"data"_s, u"vault.cache"_s), "a copy");
            put(file(*app, u"data"_s, u"vault.offline"_s), "a permission");
            put(file(*app, u"config"_s, u"vault.ini"_s), "[General]\nlastServer=https://" + app->id.toUtf8() + "\n");
            put(file(*app, u"cache"_s, u"vault/kept"_s), "x");
        }
        const auto before = filesOf(otherApp);
        QCOMPARE(before.size(), 4);
        QSettings settings;
        FakeStore store; // empty, so the start deletes this app's copy: nothing can open it
        VaultController vault(dataFolder(), &store, &settings);
        vault.start();
        QTRY_COMPARE(vault.phase(), u"signed_out"_s);
        QCOMPARE(vault.lastServer(), u"https://"_s + thisApp.id);
        QVERIFY(!QFile::exists(file(thisApp, u"data"_s, u"vault.cache"_s)));
        vault.setLockMinutes(vault.lockMinutes() == 5 ? 15 : 5);
        settings.sync();
        QVERIFY(filesOf(thisApp).value(settings.fileName()).contains("ock"));
        QCOMPARE(filesOf(otherApp), before);
        QCOMPARE(QDir(m_home.filePath(u"data"_s)).entryList(QDir::AllEntries | QDir::Hidden | QDir::NoDotAndDotDot), QStringList({krotriApp.id, kyApp.id}));
        QCOMPARE(QDir(m_home.filePath(u"config"_s)).entryList(QDir::AllEntries | QDir::Hidden | QDir::NoDotAndDotDot), QStringList({krotriApp.id, kyApp.id}));
    }
};
QTEST_MAIN(IdentityTest)
#include "IdentityTest.moc"
