#include "SecretStore.h"

#include "Brand.h"

#include <qt6keychain/keychain.h>

namespace {

// Each app has its own entry. ctest and scripts/test-keyring.sh pin both.
const QString kService = QStringLiteral(KY_KEYRING_SERVICE);

SecretStore::Result resultOf(const QKeychain::Job* job)
{
    switch (job->error()) {
    case QKeychain::NoError:
        return SecretStore::Result::Ok;
    case QKeychain::EntryNotFound:
        return SecretStore::Result::NotFound;
    default:
        qWarning("keyring: %s", qPrintable(job->errorString()));
        return SecretStore::Result::Unavailable;
    }
}

} // namespace

KeyringStore::KeyringStore(const QString& dataDir, QObject* parent)
    : SecretStore(parent)
    , m_key(QStringLiteral("session ") + dataDir)
{
    // Always the Secret Service, also on Plasma, where the library would prefer KWallet's own interface:
    // the same place with and without the sandbox, and the only one the Flatpak may talk to.
    qputenv("QTKEYCHAIN_BACKEND", "libsecret");
}

void KeyringStore::start(QKeychain::Job* job, std::function<void()> done)
{
    job->setKey(m_key);
    m_open << job;
    connect(job, &QKeychain::Job::finished, this, [this, job, done = std::move(done)] {
        if (m_freeing == job)
            return;
        m_open.removeOne(job);
        done();
    });
    job->start();
}

// The library makes one request at a time for the whole program, and starts the next one on this signal.
// The job itself has to stay: the keyring's answer is written into it, whenever it comes.
void KeyringStore::giveUp()
{
    if (m_open.isEmpty())
        return;
    m_freeing = m_open.takeFirst();
    Q_EMIT m_freeing->finished(m_freeing);
    m_freeing = nullptr;
}

void KeyringStore::read(std::function<void(Result, const QByteArray&)> done)
{
    auto* job = new QKeychain::ReadPasswordJob(kService, this);
    start(job, [job, done] { done(resultOf(job), job->binaryData()); });
}

void KeyringStore::write(const QByteArray& value, std::function<void(Result)> done)
{
    auto* job = new QKeychain::WritePasswordJob(kService, this);
    job->setBinaryData(value);
    start(job, [job, done] { done(resultOf(job)); });
}

void KeyringStore::remove(std::function<void(Result)> done)
{
    auto* job = new QKeychain::DeletePasswordJob(kService, this);
    start(job, [job, done] { done(resultOf(job)); });
}
