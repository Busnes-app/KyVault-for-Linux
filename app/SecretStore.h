#pragma once
#include <QByteArray>
#include <QObject>
#include <functional>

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
};

class KeyringStore : public SecretStore
{
    Q_OBJECT
public:
    explicit KeyringStore(QObject* parent = nullptr);
    void read(std::function<void(Result, const QByteArray&)> done) override;
    void write(const QByteArray& value, std::function<void(Result)> done) override;
    void remove(std::function<void(Result)> done) override;
};
