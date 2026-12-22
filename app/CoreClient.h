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

    Reply callSync(const char* method, const QJsonObject& params = {}) const;
    void call(const QByteArray& method, QJsonObject params, Handler handler);
    // The session to store when it changed; an empty object means "delete the stored one".
    std::optional<QJsonObject> takeSession() const;

private:
    KvCore* m_core;
    QThreadPool m_pool;
};
