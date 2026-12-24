#include "LockWatcher.h"

#include <QCoreApplication>
#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusPendingCallWatcher>
#include <QDBusPendingReply>
#include <QEvent>

namespace {
const QString kLogin = QStringLiteral("org.freedesktop.login1");
const QString kLoginPath = QStringLiteral("/org/freedesktop/login1");
const QString kManager = QStringLiteral("org.freedesktop.login1.Manager");
}

LockWatcher::LockWatcher(QObject* parent)
    : QObject(parent)
    , m_last(QDateTime::currentDateTimeUtc())
{
    m_tick.setInterval(5000);
    connect(&m_tick, &QTimer::timeout, this, &LockWatcher::check);
    m_tick.start();
}

void LockWatcher::connectSystem()
{
    QDBusConnection system = QDBusConnection::systemBus();
    system.connect(kLogin, kLoginPath, kManager, QStringLiteral("PrepareForSleep"), this, SLOT(prepareForSleep(bool)));
    system.connect(kLogin, QString(), QStringLiteral("org.freedesktop.login1.Session"), QStringLiteral("Lock"), this,
                   SLOT(sessionLocked()));
    QDBusConnection::sessionBus().connect(QString(), QString(), QStringLiteral("org.freedesktop.ScreenSaver"),
                                          QStringLiteral("ActiveChanged"), this, SLOT(screenSaverChanged(bool)));
    inhibit();
}

void LockWatcher::inhibit()
{
    QDBusMessage m = QDBusMessage::createMethodCall(kLogin, kLoginPath, kManager, QStringLiteral("Inhibit"));
    m << QStringLiteral("sleep") << QCoreApplication::applicationName() << QStringLiteral("Lock the vault")
      << QStringLiteral("delay");
    auto* w = new QDBusPendingCallWatcher(QDBusConnection::systemBus().asyncCall(m), this);
    connect(w, &QDBusPendingCallWatcher::finished, this, [this, w] {
        const QDBusPendingReply<QDBusUnixFileDescriptor> r = *w;
        if (r.isValid())
            m_inhibitor = r.value();
        w->deleteLater();
    });
}

void LockWatcher::check()
{
    if (m_minutes > 0 && m_last.secsTo(now()) >= m_minutes * 60) {
        touch();
        Q_EMIT lockRequested();
    }
}

bool LockWatcher::eventFilter(QObject* watched, QEvent* event)
{
    switch (event->type()) {
    case QEvent::KeyPress:
    case QEvent::MouseButtonPress:
    case QEvent::MouseMove:
    case QEvent::TouchBegin:
    case QEvent::TouchUpdate:
    case QEvent::Wheel:
        if (event->spontaneous()) {
            check(); // a first event after a long absence must not count as activity
            touch();
        }
        break;
    default:
        break;
    }
    return QObject::eventFilter(watched, event);
}

void LockWatcher::prepareForSleep(bool sleeping)
{
    if (sleeping) {
        Q_EMIT lockRequested();
        m_inhibitor = QDBusUnixFileDescriptor();
    } else {
        inhibit();
        Q_EMIT resumed();
    }
}

void LockWatcher::screenSaverChanged(bool active)
{
    if (active)
        Q_EMIT lockRequested();
}

void LockWatcher::sessionLocked()
{
    Q_EMIT lockRequested();
}
