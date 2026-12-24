#pragma once
#include "SecretStore.h"

#include <QTimer>
#include <chrono>
#include <optional>
#include <utility>

// Changes to the one keyring entry, strictly one after the other. The keyring may finish two requests in
// any order, so an older session could end up over a newer one. Of the changes that wait only the
// newest is made, and `done` is told only when nothing newer came meanwhile.
//
// A keyring may also never answer. After the deadline the change counts as not made, `done` hears so, and
// the next one goes on. An answer after that still counts: `done` is told once more when it was the newest
// change; when an older one was made late, the newest is made again on top of it.
class KeyringQueue
{
public:
    using Done = std::function<void(SecretStore::Result)>;
    explicit KeyringQueue(SecretStore* store)
        : m_store(store)
    {
        m_deadline.setSingleShot(true);
        setDeadline(std::chrono::seconds(30));
        QObject::connect(&m_deadline, &QTimer::timeout, &m_deadline, [this] { overdue(); });
    }
    void setDeadline(std::chrono::milliseconds time) { m_deadline.setInterval(time); }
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
        m_now = *std::exchange(m_next, std::nullopt);
        m_busy = true;
        m_deadline.start();
        const Change now = m_now; // an answer that comes at once changes m_now
        const Done finished = [this, number = ++m_number, wrote = now.value.has_value()](SecretStore::Result result) { answered(number, wrote, result); };
        now.value ? m_store->write(*now.value, finished) : m_store->remove(finished);
    }
    void answered(int number, bool wrote, SecretStore::Result result)
    {
        const bool newest = number == m_number;
        if (newest && m_busy) {
            m_deadline.stop();
            if (result != SecretStore::Result::Unavailable)
                m_stored = wrote;
            end(result);
        } else if (result == SecretStore::Result::Ok) { // too late, but made
            if (newest) {
                m_stored = wrote;
                tell(result);
            } else {
                m_stored = true;
                if (!m_next)
                    m_next = m_now;
                if (!m_busy)
                    next();
            }
        }
    }
    void overdue()
    {
        m_stored = true; // or it may be soon
        m_store->giveUp();
        end(SecretStore::Result::Unavailable);
    }
    void end(SecretStore::Result result)
    {
        m_busy = false;
        if (m_next)
            next();
        else
            tell(result);
    }
    void tell(SecretStore::Result result)
    {
        const Done done = m_now.done; // it may put the next change
        done(result);
    }

    SecretStore* m_store;
    Change m_now; // made last, or being made
    std::optional<Change> m_next;
    QTimer m_deadline;
    int m_number = 0; // of m_now
    bool m_busy = false;
    bool m_stored = false;
};
