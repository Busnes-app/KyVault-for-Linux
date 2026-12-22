#pragma once
#include <QColor>
#include <QObject>
#include <QVariantList>

struct Palette
{
    QColor bg, panel, ink, inkStrong, accent, accentSoft, line, sidebar, buttonText;
    QColor panelHover, lineStrong, inkMuted, danger, success, warning;
};

// The ky-ui theme catalogue. Values are copied from packaging/brand/themes.js and tokens.css;
// tests/app/ThemeTest.cpp parses those files and compares every one.
class Theme : public QObject
{
    Q_OBJECT
    Q_PROPERTY(QColor bg READ bg NOTIFY changed)
    Q_PROPERTY(QColor panel READ panel NOTIFY changed)
    Q_PROPERTY(QColor panelHover READ panelHover NOTIFY changed)
    Q_PROPERTY(QColor ink READ ink NOTIFY changed)
    Q_PROPERTY(QColor inkStrong READ inkStrong NOTIFY changed)
    Q_PROPERTY(QColor inkMuted READ inkMuted NOTIFY changed)
    Q_PROPERTY(QColor accent READ accent NOTIFY changed)
    Q_PROPERTY(QColor accentSoft READ accentSoft NOTIFY changed)
    Q_PROPERTY(QColor line READ line NOTIFY changed)
    Q_PROPERTY(QColor fieldBorder READ fieldBorder NOTIFY changed)
    Q_PROPERTY(QColor sidebar READ sidebar NOTIFY changed)
    Q_PROPERTY(QColor buttonText READ buttonText NOTIFY changed)
    Q_PROPERTY(QColor danger READ danger NOTIFY changed)
    Q_PROPERTY(QColor success READ success NOTIFY changed)
    Q_PROPERTY(QColor warning READ warning NOTIFY changed)
    Q_PROPERTY(bool dark READ dark NOTIFY changed)
    Q_PROPERTY(QString pair READ pair WRITE setPair NOTIFY changed)
    Q_PROPERTY(QString scheme READ scheme WRITE setScheme NOTIFY changed)
    Q_PROPERTY(QVariantList pairs READ pairs CONSTANT)
public:
    explicit Theme(bool krotri, QObject* parent = nullptr);

    static const Palette& palette(const QString& half);
    static QString halfOf(const QString& pair, bool dark);

    QColor bg() const { return m_p.bg; }
    QColor panel() const { return m_p.panel; }
    QColor panelHover() const { return m_p.panelHover; }
    QColor ink() const { return m_p.ink; }
    QColor inkStrong() const { return m_p.inkStrong; }
    QColor inkMuted() const { return m_p.inkMuted; }
    QColor accent() const { return m_p.accent; }
    QColor accentSoft() const { return m_p.accentSoft; }
    QColor line() const { return m_p.line; }
    QColor fieldBorder() const;
    QColor sidebar() const { return m_p.sidebar; }
    QColor buttonText() const { return m_p.buttonText; }
    QColor danger() const { return m_p.danger; }
    QColor success() const { return m_p.success; }
    QColor warning() const { return m_p.warning; }
    bool dark() const { return m_dark; }
    QString pair() const { return m_pair; }
    QString scheme() const { return m_scheme; }
    QVariantList pairs() const;
    // Unknown, retired and other-brand pairs become the build's default.
    void setPair(const QString& pair);
    void setScheme(const QString& scheme);

Q_SIGNALS:
    void changed();

private:
    void apply();
    bool m_krotri;
    bool m_dark = false;
    QString m_pair;
    QString m_scheme = QStringLiteral("system");
    Palette m_p;
};
