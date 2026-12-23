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
    void remove() { put({std::nullopt, [](SecretStore::Result) {}}); }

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
        const Done finished = [this, done = now.done](SecretStore::Result result) {
            m_busy = false;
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
};
