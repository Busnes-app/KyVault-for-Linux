#pragma once
#include "SecretStore.h"

#include <optional>
#include <utility>

// Changes to the one keyring entry, strictly one after the other. The keyring may finish two requests in
// any order, so an older session could end up over a newer one. Of the changes that wait only the
// newest is made, and `done` is told only when nothing newer came meanwhile.
class KeyringQueue
{
public:
    using Done = std::function<void(SecretStore::Result)>;
    explicit KeyringQueue(SecretStore* store)
        : m_store(store)
    {
    }
    void write(const QByteArray& value, Done done) { put({value, std::move(done)}); }
    void remove(Done done) { put({std::nullopt, std::move(done)}); }
    // An entry of this app is or may be in the keyring.
    bool stored() const { return m_stored; }
    bool busy() const { return m_busy; }
    void found() { m_stored = true; }

private:
    struct Change
    {
        std::optional<QByteArray> value; // none: remove the entry
        Done done;
    };
    void put(Change change)
    {
        m_next = std::move(change);
        if (!m_busy)
            next();
    }
    void next()
    {
        const Change now = *std::exchange(m_next, std::nullopt);
        m_busy = true;
        const Done finished = [this, done = now.done, wrote = now.value.has_value()](SecretStore::Result result) {
            m_busy = false;
            if (result != SecretStore::Result::Unavailable)
                m_stored = wrote;
            if (m_next)
                next();
            else
                done(result);
        };
        now.value ? m_store->write(*now.value, finished) : m_store->remove(finished);
    }

    SecretStore* m_store;
    std::optional<Change> m_next;
    bool m_busy = false;
    bool m_stored = false;
};
