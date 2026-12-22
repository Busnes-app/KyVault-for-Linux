#include "CoreClient.h"

#include "kyvault_core.h"

#include <QJsonDocument>
#include <QMetaObject>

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

} // namespace

CoreClient::CoreClient(const QString& dataDir, QObject* parent)
    : QObject(parent)
    , m_core(kv_new(dataDir.toUtf8().constData()))
{
    if (m_core == nullptr)
        qFatal("the vault core could not start");
    m_pool.setMaxThreadCount(4);
}

CoreClient::~CoreClient()
{
    callSync("lock");
    m_pool.waitForDone();
    kv_destroy(m_core);
}

CoreClient::Reply CoreClient::callSync(const char* method, const QJsonObject& params) const
{
    QByteArray in = QJsonDocument(params).toJson(QJsonDocument::Compact);
    QByteArray out = takeString(kv_call(m_core, method, in.constData()));
    wipe(in);
    const QJsonObject o = QJsonDocument::fromJson(out).object();
    wipe(out);
    Reply r;
    if (o.contains(QLatin1String("ok"))) {
        r.value = o.value(QLatin1String("ok"));
    } else {
        r.detail = o.value(QLatin1String("error")).toObject();
        r.error = r.detail.value(QLatin1String("code")).toString(QStringLiteral("internal"));
        r.message = r.detail.value(QLatin1String("message")).toString();
    }
    return r;
}

void CoreClient::call(const QByteArray& method, QJsonObject params, Handler handler)
{
    // A lock or sign-out may come before a worker is free. The core then refuses this command.
    params.insert(QStringLiteral("at"), callSync("status").value.toObject().value(QLatin1String("epoch")));
    m_pool.start([this, method, params, handler = std::move(handler)] {
        const Reply r = callSync(method.constData(), params);
        QMetaObject::invokeMethod(this, [handler, r] { handler(r); }, Qt::QueuedConnection);
    });
}

std::optional<QJsonObject> CoreClient::takeSession() const
{
    char* s = kv_take_session(m_core);
    if (s == nullptr)
        return std::nullopt;
    QByteArray raw = takeString(s);
    const QJsonObject o = QJsonDocument::fromJson(raw).object();
    wipe(raw);
    return o.value(QLatin1String("session")).toObject();
}
