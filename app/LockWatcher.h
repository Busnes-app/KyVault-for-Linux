#pragma once
#include <QDBusUnixFileDescriptor>
#include <QDateTime>
#include <QObject>
#include <QTimer>
#include <functional>

// Asks for a lock after inactivity, before suspend, and when the desktop session locks.
class LockWatcher : public QObject
{
    Q_OBJECT
public:
    explicit LockWatcher(QObject* parent = nullptr);
    void connectSystem();
    void setTimeoutMinutes(int minutes) { m_minutes = minutes; }
    void touch() { m_last = now(); }
    // Wall-clock based, so time spent suspended counts.
    void check();
    bool eventFilter(QObject* watched, QEvent* event) override;
    std::function<QDateTime()> clock; // tests replace it

public Q_SLOTS:
    void prepareForSleep(bool sleeping);
    void screenSaverChanged(bool active);
    void sessionLocked();

Q_SIGNALS:
    void lockRequested();
    void resumed();

private:
    QDateTime now() const { return clock ? clock() : QDateTime::currentDateTimeUtc(); }
    void inhibit();
    int m_minutes = 5;
    QDateTime m_last;
    QTimer m_tick;
    // Delays suspend for the moment it takes to drop the keys.
    QDBusUnixFileDescriptor m_inhibitor;
};
