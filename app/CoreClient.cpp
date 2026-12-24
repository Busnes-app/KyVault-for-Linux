#include "CoreClient.h"

#include "kyvault_core.h"

#include <QFile>
#include <QJsonDocument>
#include <QMetaObject>

#include <utility>

namespace {

QByteArray takeString(char* s)
{
    const QByteArray copy(s);
    kv_free_string(s);
    return copy;
}

// Best effort: parameters can hold the master password. Qt's own copies cannot all be reached.
void wipe(QByteArray& b)
{
    b.detach();
    volatile char* p = b.data();
    for (qsizetype i = 0; i < b.size(); ++i)
        p[i] = 0;
}

CoreClient::Reply answer(const QByteArray& json)
{
    const QJsonObject o = QJsonDocument::fromJson(json).object();
    CoreClient::Reply r;
    if (o.contains(QLatin1String("ok"))) {
        r.value = o.value(QLatin1String("ok"));
    } else {
        r.detail = o.value(QLatin1String("error")).toObject();
        r.error = r.detail.value(QLatin1String("code")).toString(QStringLiteral("internal"));
        r.message = r.detail.value(QLatin1String("message")).toString();
    }
    return r;
}

} // namespace

CoreClient::CoreClient(const QString& dataDir, QObject* parent)
    : QObject(parent)
{
    char* why = nullptr;
    m_core = kv_new(QFile::encodeName(dataDir).constData(), &why);
    m_pool.setMaxThreadCount(4);
    if (m_core)
        return;
    m_refusal = answer(takeString(why));
    if (m_refusal->error == QLatin1String("internal"))
        qFatal("the vault core could not start");
}

void CoreClient::giveUp()
{
    close();
    Reply r;
    r.error = QStringLiteral("in_use");
    m_refusal = r;
}

void CoreClient::close()
{
    if (!m_core)
        return;
    callSync("lock");
    m_pool.waitForDone();
    kv_destroy(std::exchange(m_core, nullptr));
}

CoreClient::~CoreClient()
{
    close();
}

QByteArray CoreClient::input(QJsonObject params) const
{
    if (!params.contains(QLatin1String("at")))
        params.insert(QStringLiteral("at"), m_epoch);
    if (!params.contains(QLatin1String("page")))
        params.insert(QStringLiteral("page"), m_page);
    return QJsonDocument(params).toJson(QJsonDocument::Compact);
}

CoreClient::Reply CoreClient::exec(const char* method, QByteArray& params) const
{
    if (!m_core) {
        wipe(params);
        return *m_refusal;
    }
    QByteArray out = takeString(kv_call(m_core, method, params.data())); // data() detaches: only this copy is wiped
    const Reply r = answer(out);
    wipe(out);
    return r;
}

CoreClient::Reply CoreClient::callSync(const char* method, QJsonObject params)
{
    QByteArray in = input(std::move(params));
    Reply r = exec(method, in);
    if (qstrcmp(method, "status") == 0)
        m_epoch = r.value.toObject().value(QLatin1String("epoch"));
    if (qstrcmp(method, "status") == 0 || qstrcmp(method, "close_item") == 0)
        m_page = r.value.toObject().value(QLatin1String("page"));
    return r;
}

void CoreClient::call(const QByteArray& method, QJsonObject params, Handler handler)
{
    // Only the text to send waits for a worker, and the core wipes it. It can hold a password.
    m_pool.start([this, method, in = input(std::move(params)), handler = std::move(handler)]() mutable {
        const Reply r = exec(method.constData(), in);
        QMetaObject::invokeMethod(this, [handler = std::move(handler), r] { handler(r); }, Qt::QueuedConnection);
    });
}

std::optional<CoreClient::Session> CoreClient::takeSession() const
{
    char* s = m_core ? kv_take_session(m_core) : nullptr;
    if (s == nullptr)
        return std::nullopt;
    QByteArray raw = takeString(s);
    const QJsonObject o = QJsonDocument::fromJson(raw).object();
    wipe(raw);
    return Session{o.value(QLatin1String("session")).toObject(), o.value(QLatin1String("account"))};
}
