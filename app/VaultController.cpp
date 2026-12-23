#include "VaultController.h"

#include "Brand.h"

#include <KLocalizedString>
#include <QClipboard>
#include <QDesktopServices>
#include <QGuiApplication>
#include <QJsonDocument>
#include <QQmlEngine>
#include <QUrl>
#include <QUuid>

namespace {
const QString kLockKey = QStringLiteral("lockMinutes");
const QString kClipKey = QStringLiteral("clipboardSeconds");
const QString kServerKey = QStringLiteral("lastServer");
const QString kEmailKey = QStringLiteral("lastEmail");
constexpr int kPollMs = 5 * 60 * 1000;
}

VaultController::VaultController(const QString& dataDir, SecretStore* store, QSettings* settings, QObject* parent)
    : QObject(parent)
    , m_core(dataDir)
    , m_store(store)
    , m_keyring(store)
    , m_settings(settings)
    , m_clipboard(QGuiApplication::clipboard())
    , m_dataDir(dataDir)
    , m_deviceId(QUuid::createUuid().toString(QUuid::WithoutBraces))
{
    m_lock.setTimeoutMinutes(lockMinutes());
    connect(&m_lock, &LockWatcher::lockRequested, this, &VaultController::lock);
    connect(&m_lock, &LockWatcher::resumed, this, [this] { sync(false); });
    m_poll.setInterval(kPollMs);
    connect(&m_poll, &QTimer::timeout, this, [this] { sync(false); });
    m_poll.start();
    refresh();
}

QDateTime VaultController::syncedAt() const
{
    return QDateTime::fromString(m_status.value(QLatin1String("syncedAt")).toString(), Qt::ISODateWithMs);
}

int VaultController::lockMinutes() const
{
    // Clamped: a hand-edited settings file cannot switch the lock off.
    return qBound(1, m_settings->value(kLockKey, 5).toInt(), 240);
}

void VaultController::setLockMinutes(int minutes)
{
    m_settings->setValue(kLockKey, minutes);
    m_lock.setTimeoutMinutes(lockMinutes());
    Q_EMIT settingsChanged();
}

int VaultController::clipboardSeconds() const
{
    return qBound(10, m_settings->value(kClipKey, 30).toInt(), 300);
}

void VaultController::setClipboardSeconds(int seconds)
{
    m_settings->setValue(kClipKey, seconds);
    Q_EMIT settingsChanged();
}

QString VaultController::lastServer() const
{
    return m_settings->value(kServerKey).toString();
}

QString VaultController::lastEmail() const
{
    return m_settings->value(kEmailKey).toString();
}

void VaultController::start()
{
    m_store->read([this](SecretStore::Result result, const QByteArray& value) {
        if (!m_starting)
            return; // the user chose to continue without the keyring
        if (result == SecretStore::Result::Unavailable)
            m_memoryOnly = true;
        if (result == SecretStore::Result::NotFound)
            dropCopy(); // nothing can open it any more
        if (result != SecretStore::Result::Ok) {
            finishStart();
            return;
        }
        m_keyring.found();
        m_core.call("restore", QJsonDocument::fromJson(value).object(), [this](const CoreClient::Reply& r) {
            // "unavailable" is about the disk, not about the copy: the next start may read it.
            if (!r.ok() && r.error != QLatin1String("superseded") && r.error != QLatin1String("unavailable")) {
                removeSession();
                dropCopy();
            }
            finishStart();
        });
    });
}

void VaultController::continueWithoutKeyring()
{
    m_memoryOnly = true;
    finishStart();
}

// The offline copy without its key is of no use. The core says in its status when it cannot delete it.
void VaultController::dropCopy()
{
    m_core.callSync("persist", {{QStringLiteral("on"), false}});
}

// When the keyring refuses, the entry is still there. The next start finds no copy for it and tries again.
void VaultController::removeSession()
{
    m_keyring.remove([this](SecretStore::Result) { Q_EMIT statusChanged(); });
}

void VaultController::finishStart()
{
    if (!m_starting)
        return;
    m_starting = false;
    refresh();
}

QString VaultController::errorText(const CoreClient::Reply& r) const
{
    static const QHash<QString, KLocalizedString> texts = {
        {QStringLiteral("offline"), ki18n("The server cannot be reached. Check your connection.")},
        {QStringLiteral("tls"), ki18n("The server's certificate is not trusted, so nothing was sent.")},
        {QStringLiteral("bad_address"), ki18n("Enter an address that starts with https://")},
        {QStringLiteral("not_a_vault"), ki18n("That server did not answer like a vault server.")},
        {QStringLiteral("wrong_password"), ki18n("The email address or master password is not right.")},
        {QStringLiteral("wrong_two_factor"), ki18n("That code was not accepted. Try the next one.")},
        {QStringLiteral("two_factor_required"), ki18n("Enter your verification code.")},
        {QStringLiteral("session_ended"), ki18n("The server ended this session. Sign in again.")},
        {QStringLiteral("unavailable"), ki18n("The offline copy cannot be reached. Try again.")},
        {QStringLiteral("locked"), ki18n("The vault is locked.")},
        {QStringLiteral("not_found"), ki18n("That is no longer in the vault.")},
        {QStringLiteral("read_only"), ki18n("You can use this item but not see or change it.")},
        {QStringLiteral("reprompt"), ki18n("Enter your master password to see this item.")},
        {QStringLiteral("krotri_address"), ki18n("That address belongs to Krotri. Go back and use Krotri Account. Never type your Krotri password here.")},
        {QStringLiteral("conflict"), ki18n("This item changed in the meantime, so nothing was done. Look at it again first.")},
        {QStringLiteral("kdf"), ki18n("The server asks for password settings this app does not accept, so nothing was sent.")},
        {QStringLiteral("too_large"), ki18n("The server's answer was too large.")},
        {QStringLiteral("account_removed"), ki18n("The server says that this account no longer exists.")},
        {QStringLiteral("account_disabled"), ki18n("The server says that this account is switched off. Ask the person who runs it.")},
        {QStringLiteral("email_not_verified"), ki18n("Confirm your email address in the web vault first.")},
        {QStringLiteral("sso_required"), ki18n("Your organisation wants single sign-on. That is not possible here yet.")},
        {QStringLiteral("too_many_requests"), ki18n("Too many attempts. Wait a minute, then try again.")},
        {QStringLiteral("superseded"), ki18n("Something changed in the meantime. Try again.")},
    };
    // Only the number. A server's own words are not this app's, and could say anything.
    if (r.error == QLatin1String("server"))
        return i18n("The server refused this (error %1).", r.message);
    if (r.error == QLatin1String("invalid")) {
        if (r.message == QLatin1String("name"))
            return i18n("Give it a name.");
        if (r.message == QLatin1String("totp"))
            return i18n("The authenticator key is not valid.");
        if (r.message == QLatin1String("collection"))
            return i18n("Choose at least one collection.");
        if (r.message == QLatin1String("credentials"))
            return i18n("Enter your email address and master password.");
        if (r.message == QLatin1String("generator"))
            return i18n("Choose at least one kind of character.");
        if (r.message == QLatin1String("no_master_password"))
            return i18n("This account has no master password, so it cannot be opened here.");
    }
    if (phase() == QLatin1String("locked") && !ended() && r.error == QLatin1String("wrong_password"))
        return i18n("That master password is not right.");
    const auto it = texts.constFind(r.error);
    return it != texts.constEnd() ? it->toString() : i18n("Something went wrong. Try again.");
}

QVariantMap VaultController::toMap(const CoreClient::Reply& r) const
{
    if (r.ok())
        return {{QStringLiteral("ok"), true}, {QStringLiteral("value"), r.value.toVariant()}};
    return {{QStringLiteral("ok"), false},
            {QStringLiteral("code"), r.error},
            {QStringLiteral("text"), errorText(r)},
            {QStringLiteral("providers"), r.detail.value(QLatin1String("providers")).toVariant()}};
}

QVariantMap VaultController::get(const QString& method, const QVariantMap& params)
{
    return toMap(m_core.callSync(method.toLatin1().constData(), QJsonObject::fromVariantMap(params)));
}

void VaultController::run(const QString& method, const QVariantMap& params, const QJSValue& callback)
{
    if (method == QLatin1String("sign_out")) {
        signOut(callback);
        return;
    }
    QJsonObject p = QJsonObject::fromVariantMap(params);
    if (method == QLatin1String("sign_in") || method == QLatin1String("send_email_code"))
        p.insert(QStringLiteral("deviceId"), m_deviceId);
    const bool signIn = method == QLatin1String("sign_in");
    m_core.call(method.toLatin1(), p, [this, callback, signIn, p, visit = m_visit](const CoreClient::Reply& r) {
        if (signIn && r.ok()) {
            m_settings->setValue(kServerKey, p.value(QLatin1String("server")).toString());
            m_settings->setValue(kEmailKey, p.value(QLatin1String("email")).toString().trimmed());
            m_offline = false;
            Q_EMIT settingsChanged();
        }
        const QVariantMap map = toMap(r);
        storeSession();
        refresh();
        // A reply from before a lock or sign-out belongs to a page that is gone.
        if (visit == m_visit)
            reply(callback, map);
    });
}

void VaultController::reply(const QJSValue& callback, const QVariantMap& map)
{
    if (!callback.isCallable())
        return;
    QJSEngine* engine = qjsEngine(this);
    callback.call({engine ? engine->toScriptValue(map) : QJSValue()});
}

// Done before this returns, so no request still running can keep the account on screen.
void VaultController::signOut(const QJSValue& callback)
{
    const CoreClient::Reply r = m_core.callSync("sign_out", {{QStringLiteral("wait"), false}});
    removeSession();
    m_settings->remove(kEmailKey);
    refresh();
    Q_EMIT settingsChanged();
    reply(callback, toMap(r));
}

void VaultController::forget(bool signedOut)
{
    ++m_visit;
    m_filter.clear();
    m_syncing = false;
    m_clipboard.clearAll();
    if (signedOut)
        m_offline = false;
}

void VaultController::storeSession()
{
    const std::optional<CoreClient::Session> session = m_core.takeSession();
    if (!session)
        return;
    if (session->value.isEmpty()) {
        removeSession();
        return;
    }
    if (m_memoryOnly)
        return;
    m_keyring.write(QJsonDocument(session->value).toJson(QJsonDocument::Compact), [this, account = session->account](SecretStore::Result result) {
        m_memoryOnly = result != SecretStore::Result::Ok;
        if (m_memoryOnly) {
            refresh(); // no first copy without its key in the keyring; one from before stays
            return;
        }
        m_core.call("persist", {{QStringLiteral("on"), true}, {QStringLiteral("account"), account}}, [this](const CoreClient::Reply&) {
            storeSession(); // the first copy has a version now, and the keyring has to know it
            refresh();
        });
    });
}

void VaultController::refresh()
{
    const QString before = phase();
    const bool wasEnded = ended();
    m_status = m_core.callSync("status").value.toObject();
    const QString now = phase();
    const bool left = (before != now && (before == QLatin1String("unlocked") || now == QLatin1String("signed_out"))) || (ended() && !wasEnded);
    if (left)
        forget(now == QLatin1String("signed_out"));
    const CoreClient::Reply sections = m_core.callSync("sections");
    m_sections = sections.value.toObject().toVariantMap();
    if (sections.ok())
        m_items.setRows(m_core.callSync("list", QJsonObject::fromVariantMap(m_filter)).value.toArray());
    else
        m_items.setRows({});
    Q_EMIT statusChanged();
    Q_EMIT contentsChanged();
    if (left)
        Q_EMIT forgotten();
}

void VaultController::filter(const QString& section, const QString& id, const QString& query)
{
    m_filter = {{QStringLiteral("section"), section}, {QStringLiteral("id"), id}, {QStringLiteral("query"), query}};
    m_items.setRows(m_core.callSync("list", QJsonObject::fromVariantMap(m_filter)).value.toArray());
}

void VaultController::lock()
{
    if (m_starting)
        return;
    // Also when already locked or signed out: an unlock or sign-in that is still running must not
    // open the vault behind the screen lock, and a typed password must not wait in its field.
    // The vault closes at once. Deriving a key cannot be stopped, so that may take a moment longer.
    const auto r = m_core.callSync("lock", {{QStringLiteral("wait"), false}});
    refresh();
    if (r.value.toObject().value(QLatin1String("settling")).toBool())
        m_core.call("settle", {}, [this](const CoreClient::Reply&) { refresh(); });
    Q_EMIT forgotten();
}

void VaultController::sync(bool force)
{
    if (m_syncing || demo() || phase() != QLatin1String("unlocked"))
        return;
    m_syncing = true;
    Q_EMIT statusChanged();
    m_core.call("sync", {{QStringLiteral("force"), force}}, [this, force, visit = m_visit](const CoreClient::Reply& r) {
        if (visit == m_visit) {
            m_syncing = false;
            m_offline = r.error == QLatin1String("offline") || r.error == QLatin1String("tls");
        }
        storeSession();
        refresh();
        if (force && visit == m_visit)
            Q_EMIT toast(r.ok() ? i18n("Vault is up to date") : errorText(r));
    });
}

void VaultController::copyField(const QString& id, const QString& field)
{
    const auto r = m_core.callSync("secret", {{QStringLiteral("id"), id}, {QStringLiteral("field"), field}});
    if (r.ok())
        copySecretText(r.value.toObject().value(QLatin1String("value")).toString());
    else
        Q_EMIT toast(errorText(r));
}

void VaultController::copyCode(const QString& id)
{
    const auto r = m_core.callSync("totp", {{QStringLiteral("id"), id}});
    if (r.ok())
        copySecretText(r.value.toObject().value(QLatin1String("code")).toString());
    else
        Q_EMIT toast(errorText(r));
}

void VaultController::copySecretText(const QString& text)
{
    m_clipboard.copySecret(text, clipboardSeconds());
    Q_EMIT toast(i18np("Copied. Clears in %1 second", "Copied. Clears in %1 seconds", clipboardSeconds()));
}

void VaultController::copyPlain(const QString& text)
{
    m_clipboard.copyPlain(text);
    Q_EMIT toast(i18n("Copied"));
}

bool VaultController::openUrl(const QString& url) const
{
    // Saved addresses are data from the vault: only web pages are opened from it.
    const QUrl u = QUrl::fromUserInput(url);
    return (u.scheme() == QLatin1String("https") || u.scheme() == QLatin1String("http")) && QDesktopServices::openUrl(u);
}
