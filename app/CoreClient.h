#pragma once
#include <QJsonObject>
#include <QJsonValue>
#include <QObject>
#include <QThreadPool>
#include <functional>
#include <optional>

struct KvCore;

// Thread-safe access to the Rust core. `call` runs on a worker and replies on the caller's thread;
// `callSync` is for commands that never touch the network or a key-derivation function.
class CoreClient : public QObject
{
    Q_OBJECT
public:
    struct Reply
    {
        QJsonValue value;
        QString error; // empty on success, else a stable code
        QString message;
        QJsonObject detail;
        bool ok() const { return error.isEmpty(); }
    };
    using Handler = std::function<void(const Reply&)>;

    explicit CoreClient(const QString& dataDir, QObject* parent = nullptr);
    ~CoreClient() override;

    // Both say which state of the vault the caller has seen. After a lock or sign-out the core refuses
    // what was given before it.
    Reply callSync(const char* method, QJsonObject params = {});
    void call(const QByteArray& method, QJsonObject params, Handler handler);
    struct Session
    {
        QJsonObject value; // empty: delete the stored one
        QJsonValue account; // whose it is, for `persist`
    };
    // The session to store, when it changed.
    std::optional<Session> takeSession() const;

private:
    QByteArray input(QJsonObject params) const;
    static Reply exec(const KvCore* core, const char* method, QByteArray& params);
    KvCore* m_core;
    QJsonValue m_epoch; // of the last status read
    QThreadPool m_pool;
};
