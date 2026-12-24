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

    // Why there is no core: another process has the data folder, or it cannot be used safely. Every command
    // then answers with this.
    const std::optional<Reply>& refusal() const { return m_refusal; }
    // Gives the folder back, because the app is open elsewhere.
    void giveUp();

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
    Reply exec(const char* method, QByteArray& params) const;
    void close();
    KvCore* m_core = nullptr;
    std::optional<Reply> m_refusal;
    QJsonValue m_epoch; // of the last status read
    QJsonValue m_page; // the same, and moved on by each `close_item`
    QThreadPool m_pool;
};
