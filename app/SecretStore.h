#pragma once
#include <QByteArray>
#include <QObject>
#include <QList>
#include <functional>

namespace QKeychain {
class Job;
}

// Where the session lives between runs. The only production store is the desktop keyring
// (Secret Service). There is no file fallback: without a keyring the session stays in memory.
class SecretStore : public QObject
{
    Q_OBJECT
public:
    enum class Result { Ok, NotFound, Unavailable };
    using QObject::QObject;
    virtual void read(std::function<void(Result, const QByteArray&)> done) = 0;
    virtual void write(const QByteArray& value, std::function<void(Result)> done) = 0;
    virtual void remove(std::function<void(Result)> done) = 0;
    // The oldest request still open must not keep the next one waiting. Its own answer may come later.
    virtual void giveUp() { }
};

// One entry for each data folder: an app from the system and the same one as a Flatpak have two folders
// and one keyring.
class KeyringStore : public SecretStore
{
    Q_OBJECT
public:
    explicit KeyringStore(const QString& dataDir, QObject* parent = nullptr);
    void read(std::function<void(Result, const QByteArray&)> done) override;
    void write(const QByteArray& value, std::function<void(Result)> done) override;
    void remove(std::function<void(Result)> done) override;
    void giveUp() override;

private:
    void start(QKeychain::Job* job, std::function<void()> done);
    const QString m_key;
    QList<QKeychain::Job*> m_open; // oldest first, without those that were given up
    QKeychain::Job* m_freeing = nullptr;
};
