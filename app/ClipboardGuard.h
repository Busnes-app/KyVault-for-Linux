#pragma once
#include <QClipboard>
#include <QMimeData>
#include <QObject>
#include <QPointer>
#include <QTimer>
#include <functional>

// Copies secrets with the KDE password-manager hint, so clipboard managers skip them, and clears
// them after a delay unless something else was copied since.
class ClipboardGuard : public QObject
{
    Q_OBJECT
public:
    explicit ClipboardGuard(QClipboard* clipboard, QObject* parent = nullptr);
    ~ClipboardGuard() override;
    // seconds <= 0 keeps the text until the app quits.
    void copySecret(const QString& text, int seconds);
    void copyPlain(const QString& text);
    // Clears the secret when its time is up, unless something else was copied since.
    void clearNow();
    // For a lock or sign-out: everything this app put on the clipboard, user names and Ctrl+C included.
    void clearAll();
    std::function<bool(QClipboard::Mode)> owns; // replaced in tests

private:
    QClipboard* m_clipboard;
    QTimer m_timer;
    void set(QMimeData* data);
    QPointer<QMimeData> m_ours;
};
