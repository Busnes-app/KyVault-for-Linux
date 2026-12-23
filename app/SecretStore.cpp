#include "SecretStore.h"

#include "Brand.h"

#include <qt6keychain/keychain.h>

namespace {

// Each app has its own entry. ctest and scripts/test-keyring.sh pin both.
const QString kService = QStringLiteral(KY_APP_ID);
const QString kKey = QStringLiteral("session");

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

KeyringStore::KeyringStore(QObject* parent)
    : SecretStore(parent)
{
    // Always the Secret Service, also on Plasma, where the library would prefer KWallet's own interface:
    // the same place with and without the sandbox, and the only one the Flatpak may talk to.
    qputenv("QTKEYCHAIN_BACKEND", "libsecret");
}

void KeyringStore::read(std::function<void(Result, const QByteArray&)> done)
{
    auto* job = new QKeychain::ReadPasswordJob(kService, this);
    job->setKey(kKey);
    connect(job, &QKeychain::Job::finished, this, [job, done] { done(resultOf(job), job->binaryData()); });
    job->start();
}

void KeyringStore::write(const QByteArray& value, std::function<void(Result)> done)
{
    auto* job = new QKeychain::WritePasswordJob(kService, this);
    job->setKey(kKey);
    job->setBinaryData(value);
    connect(job, &QKeychain::Job::finished, this, [job, done] { done(resultOf(job)); });
    job->start();
}

void KeyringStore::remove(std::function<void(Result)> done)
{
    auto* job = new QKeychain::DeletePasswordJob(kService, this);
    job->setKey(kKey);
    connect(job, &QKeychain::Job::finished, this, [job, done] { done(resultOf(job)); });
    job->start();
}
