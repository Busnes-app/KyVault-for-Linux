#pragma once
#include "ClipboardGuard.h"
#include "CoreClient.h"
#include "ItemModel.h"
#include "KeyringQueue.h"
#include "LockWatcher.h"
#include "SecretStore.h"

#include <QHash>
#include <QJSValue>
#include <QObject>
#include <QSettings>
#include <QTimer>
#include <QVariantMap>

// The one object QML talks to. Secrets reach QML only when the user reveals or edits them.
class VaultController : public QObject
{
    Q_OBJECT
    Q_PROPERTY(QString phase READ phase NOTIFY statusChanged) // blocked, starting, signed_out, locked, unlocked
    Q_PROPERTY(QString blocked READ blocked NOTIFY statusChanged) // why this start may not go on
    Q_PROPERTY(bool demo READ demo NOTIFY statusChanged)
    Q_PROPERTY(QString email READ email NOTIFY statusChanged)
    Q_PROPERTY(QString server READ server NOTIFY statusChanged)
    Q_PROPERTY(QDateTime syncedAt READ syncedAt NOTIFY statusChanged)
    Q_PROPERTY(int unreadable READ unreadable NOTIFY statusChanged)
    Q_PROPERTY(int unreadablePlaces READ unreadablePlaces NOTIFY statusChanged) // folders, collections, organisations
    Q_PROPERTY(bool removed READ removed NOTIFY statusChanged) // the server says that the account no longer exists
    Q_PROPERTY(bool disabled READ disabled NOTIFY statusChanged) // the server says that the account is switched off
    Q_PROPERTY(bool ended READ ended NOTIFY statusChanged) // locked, and only a new sign-in opens it
    Q_PROPERTY(bool unconfirmed READ unconfirmed NOTIFY statusChanged) // locked, and the server is asked before the copy opens
    Q_PROPERTY(bool settling READ settling NOTIFY statusChanged) // locked, but work with keys has not ended yet
    Q_PROPERTY(QString remains READ remains NOTIFY statusChanged) // the folder with a copy that could not be deleted
    Q_PROPERTY(bool dropped READ dropped NOTIFY statusChanged) // the copy could not be opened any more and was deleted
    Q_PROPERTY(bool copyFailed READ copyFailed NOTIFY statusChanged) // the newest vault could not be stored for offline use
    Q_PROPERTY(bool keyringRemains READ keyringRemains NOTIFY statusChanged) // signed out, but the keyring kept its entry
    Q_PROPERTY(bool memoryOnly READ memoryOnly NOTIFY statusChanged)
    Q_PROPERTY(bool offline READ offline NOTIFY statusChanged)
    Q_PROPERTY(bool syncing READ syncing NOTIFY statusChanged)
    Q_PROPERTY(QString syncProblem READ syncProblem NOTIFY statusChanged)
    Q_PROPERTY(QVariantMap sections READ sections NOTIFY contentsChanged)
    Q_PROPERTY(ItemModel* items READ items CONSTANT)
    Q_PROPERTY(int lockMinutes READ lockMinutes WRITE setLockMinutes NOTIFY settingsChanged)
    Q_PROPERTY(int clipboardSeconds READ clipboardSeconds WRITE setClipboardSeconds NOTIFY settingsChanged)
    Q_PROPERTY(QString lastServer READ lastServer NOTIFY settingsChanged)
    Q_PROPERTY(QString lastEmail READ lastEmail NOTIFY settingsChanged)
public:
    VaultController(const QString& dataDir, SecretStore* store, QSettings* settings, QObject* parent = nullptr);

    QString phase() const { return m_core.refusal() ? QStringLiteral("blocked") : m_starting ? QStringLiteral("starting") : m_status.value(QLatin1String("phase")).toString(); }
    bool demo() const { return m_status.value(QLatin1String("demo")).toBool(); }
    QString email() const { return m_status.value(QLatin1String("email")).toString(); }
    QString server() const { return m_status.value(QLatin1String("server")).toString(); }
    QDateTime syncedAt() const;
    int unreadable() const { return m_status.value(QLatin1String("unreadable")).toInt(); }
    int unreadablePlaces() const { return m_status.value(QLatin1String("unreadablePlaces")).toInt(); }
    bool removed() const { return m_status.value(QLatin1String("removed")).toBool(); }
    bool disabled() const { return m_status.value(QLatin1String("disabled")).toBool(); }
    bool ended() const { return m_status.value(QLatin1String("ended")).toBool(); }
    bool unconfirmed() const { return m_status.value(QLatin1String("unconfirmed")).toBool(); }
    bool settling() const { return m_status.value(QLatin1String("settling")).toBool(); }
    QString remains() const { return m_status.value(QLatin1String("copyRemains")).toBool() ? m_dataDir : QString(); }
    QString blocked() const;
    bool dropped() const { return m_dropped && phase() == QLatin1String("signed_out"); }
    bool copyFailed() const { return m_status.value(QLatin1String("copyFailed")).toBool(); }
    bool keyringRemains() const { return m_keyring.stored() && !m_keyring.busy() && phase() == QLatin1String("signed_out"); }
    bool memoryOnly() const { return m_memoryOnly && !demo() && phase() != QLatin1String("signed_out"); }
    bool offline() const { return m_offline; }
    bool syncing() const { return m_syncing; }
    QString syncProblem() const { return m_syncProblem; }
    QVariantMap sections() const { return m_sections; }
    ItemModel* items() { return &m_items; }
    int lockMinutes() const;
    void setLockMinutes(int minutes);
    int clipboardSeconds() const;
    void setClipboardSeconds(int seconds);
    QString lastServer() const;
    QString lastEmail() const;
    LockWatcher* lockWatcher() { return &m_lock; }

    // Reads the keyring; the sign-in or lock screen follows. Reads nothing when `blocked`.
    void start();
    // The app is open elsewhere: gives the data folder back and says so.
    void giveUp();
    // What the app says about a refusal.
    QString errorText(const CoreClient::Reply& r) const;
    // What a sync came back with. `asked`: the person started it and hears of the result.
    void synced(const CoreClient::Reply& r, bool asked);
    void setKeyringDeadline(std::chrono::milliseconds time) { m_keyring.setDeadline(time); }
    Q_INVOKABLE void continueWithoutKeyring();

    // Slow commands. The callback gets {ok, value, code, text, providers}.
    Q_INVOKABLE void run(const QString& method, const QVariantMap& params, const QJSValue& callback = {});
    // Quick local queries; returns the same shape.
    Q_INVOKABLE QVariantMap get(const QString& method, const QVariantMap& params = {});
    Q_INVOKABLE void filter(const QString& section, const QString& id, const QString& query);
    Q_INVOKABLE void lock();
    Q_INVOKABLE void sync(bool force);
    Q_INVOKABLE void copyField(const QString& id, const QString& field);
    Q_INVOKABLE void copyCode(const QString& id);
    Q_INVOKABLE void copySecretText(const QString& text);
    Q_INVOKABLE void copyPlain(const QString& text);
    Q_INVOKABLE bool openUrl(const QString& url) const;

Q_SIGNALS:
    void statusChanged();
    void contentsChanged();
    void settingsChanged();
    void toast(const QString& text);
    // The vault was locked or the account left: pages drop what was typed, the toast goes.
    void forgotten();

private:
    QVariantMap toMap(const CoreClient::Reply& r) const;
    void refresh();
    void forget(bool signedOut);
    void signOut(const QJSValue& callback);
    void reply(const QJSValue& callback, const QVariantMap& map);
    void storeSession();
    void keep(const CoreClient::Session& session);
    void finishStart();
    void dropCopy();
    void removeSession();

    CoreClient m_core;
    SecretStore* m_store; // only read here; every change goes through m_keyring
    KeyringQueue m_keyring;
    QSettings* m_settings;
    ClipboardGuard m_clipboard;
    LockWatcher m_lock;
    ItemModel m_items;
    QTimer m_poll;
    QJsonObject m_status;
    QVariantMap m_sections;
    QVariantMap m_filter;
    QString m_dataDir;
    QString m_deviceId;
    QHash<quint64, QJSValue> m_waiting; // who gets the answer to a running command
    quint64 m_turn = 0;
    int m_visit = 0; // moves when the vault locks or the account ends; replies from before are not shown
    bool m_starting = true;
    bool m_memoryOnly = false;
    std::optional<CoreClient::Session> m_unsaved; // while it is; the keyring may still answer
    bool m_dropped = false;
    bool m_offline = false;
    bool m_syncing = false;
    QString m_syncProblem; // what keeps every sync from working until the person changes it
};
