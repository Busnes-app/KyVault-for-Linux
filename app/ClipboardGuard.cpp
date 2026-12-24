#include "ClipboardGuard.h"

#include <QMimeData>

ClipboardGuard::ClipboardGuard(QClipboard* clipboard, QObject* parent)
    : QObject(parent)
    , m_clipboard(clipboard)
{
    owns = [clipboard](QClipboard::Mode mode) {
        return mode == QClipboard::Clipboard ? clipboard->ownsClipboard() : clipboard->supportsSelection() && clipboard->ownsSelection();
    };
    m_timer.setSingleShot(true);
    connect(&m_timer, &QTimer::timeout, this, &ClipboardGuard::clearNow);
}

ClipboardGuard::~ClipboardGuard()
{
    clearAll();
}

void ClipboardGuard::set(QMimeData* data)
{
    m_timer.stop();
    m_clipboard->setMimeData(data);
    m_ours = data;
}

void ClipboardGuard::copySecret(const QString& text, int seconds)
{
    auto* data = new QMimeData;
    data->setText(text);
    data->setData(QStringLiteral("x-kde-passwordManagerHint"), QByteArrayLiteral("secret"));
    set(data);
    if (seconds > 0)
        m_timer.start(seconds * 1000);
}

void ClipboardGuard::copyPlain(const QString& text)
{
    auto* data = new QMimeData;
    data->setText(text);
    set(data);
}

void ClipboardGuard::clearNow()
{
    m_timer.stop();
    // Anything copied since, here or in another app, is not ours to clear.
    if (m_ours && m_clipboard->mimeData() == m_ours)
        m_clipboard->clear();
    m_ours = nullptr;
}

void ClipboardGuard::clearAll()
{
    clearNow();
    // Text copied with the keyboard or only selected in a field never passed through this class.
    for (const QClipboard::Mode mode : {QClipboard::Clipboard, QClipboard::Selection})
        if (owns(mode))
            m_clipboard->clear(mode);
}
