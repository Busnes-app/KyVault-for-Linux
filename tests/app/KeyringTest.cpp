// The real keyring code against a Secret Service on a private bus. Run by scripts/test-keyring.sh; it
// refuses to run on the desktop's own bus, so it can never touch a person's keyring.
#include "AppIds.h"
#include "SecretStore.h"

#include <QGuiApplication>
#include <QSignalSpy>
#include <QTest>

#include <optional>
#include <qt6keychain/keychain.h>

using namespace Qt::StringLiterals;

class KeyringTest : public QObject
{
    Q_OBJECT
    using R = SecretStore::Result;
    KeyringStore m_store;
    std::pair<R, QByteArray> read()
    {
        std::optional<std::pair<R, QByteArray>> got;
        m_store.read([&](R r, const QByteArray& v) { got = {r, v}; });
        if (!QTest::qWaitFor([&] { return got.has_value(); }, 10000))
            return {R::Unavailable, "no answer"};
        return *got;
    }
    R wait(const std::function<void(std::function<void(R)>)>& f)
    {
        std::optional<R> got;
        f([&](R r) { got = r; });
        return QTest::qWaitFor([&] { return got.has_value(); }, 10000) ? *got : R::Unavailable;
    }
    // What the keyring holds for one app, asked by the exact name and not through the app's own code.
    static QByteArray entryOf(const AppIds& app)
    {
        QKeychain::ReadPasswordJob job(app.id);
        job.setAutoDelete(false);
        job.setKey(u"session"_s);
        QSignalSpy done(&job, &QKeychain::Job::finished);
        job.start();
        return done.wait(10000) ? job.binaryData() : "no answer";
    }
private Q_SLOTS:
    void keepsAndForgetsTheSession()
    {
        if (qEnvironmentVariable("KY_NO_SERVICE") == u"1"_s) {
            QVERIFY(read().first == R::Unavailable);
            QVERIFY(wait([&](auto done) { m_store.write("x", done); }) == R::Unavailable);
            return;
        }
        QVERIFY(read().first == R::NotFound);
        for (const QByteArray& v : {QByteArray("{\"a\":1}"), QByteArray(5000, 'x')}) {
            QVERIFY(wait([&](auto done) { m_store.write(v, done); }) == R::Ok);
            QVERIFY(read() == std::pair(R::Ok, v));
        }
        QVERIFY(wait([&](auto done) { m_store.remove(done); }) == R::Ok);
        QVERIFY(read().first == R::NotFound);
    }
    void theOtherAppsEntryIsLeftAlone()
    {
        if (qEnvironmentVariable("KY_NO_SERVICE") == u"1"_s)
            QSKIP("needs a keyring");
        QKeychain::WritePasswordJob seed(otherApp.id);
        seed.setAutoDelete(false);
        seed.setKey(u"session"_s);
        seed.setBinaryData("theirs");
        QSignalSpy seeded(&seed, &QKeychain::Job::finished);
        seed.start();
        QVERIFY(seeded.wait(10000) && seed.error() == QKeychain::NoError);

        QVERIFY(read().first == R::NotFound);
        QVERIFY(wait([&](auto done) { m_store.write("ours", done); }) == R::Ok);
        QCOMPARE(entryOf(thisApp), "ours"_ba);
        QCOMPARE(entryOf(otherApp), "theirs"_ba);
        QVERIFY(wait([&](auto done) { m_store.remove(done); }) == R::Ok);
        QCOMPARE(entryOf(thisApp), QByteArray());
        QCOMPARE(entryOf(otherApp), "theirs"_ba);

        QKeychain::DeletePasswordJob clean(otherApp.id); // the next run may be the other app's
        clean.setAutoDelete(false);
        clean.setKey(u"session"_s);
        QSignalSpy cleaned(&clean, &QKeychain::Job::finished);
        clean.start();
        QVERIFY(cleaned.wait(10000));
    }
};
int main(int argc, char** argv)
{
    if (qEnvironmentVariable("KY_PRIVATE_BUS") != "1"_L1)
        return 77;
    QGuiApplication app(argc, argv);
    KeyringTest test;
    return QTest::qExec(&test, argc, argv);
}
#include "KeyringTest.moc"
