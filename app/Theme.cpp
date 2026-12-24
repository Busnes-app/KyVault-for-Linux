#include "Theme.h"

#include <QGuiApplication>
#include <QHash>
#include <QStyleHints>

#include <cmath>

namespace {

// CSS color-mix(in srgb, a pct%, b) for opaque and translucent colours (premultiplied).
QColor mix(const QColor& a, double pct, const QColor& b)
{
    const double p = pct / 100.0;
    const double alpha = a.alphaF() * p + b.alphaF() * (1 - p);
    const auto ch = [&](double x, double y) {
        return alpha > 0 ? (x * a.alphaF() * p + y * b.alphaF() * (1 - p)) / alpha : 0.0;
    };
    return QColor::fromRgb(int(std::lround(ch(a.redF(), b.redF()) * 255)), int(std::lround(ch(a.greenF(), b.greenF()) * 255)),
                           int(std::lround(ch(a.blueF(), b.blueF()) * 255)), int(std::lround(alpha * 255)));
}

struct Extra
{
    const char* panelHover = nullptr;
    const char* lineStrong = nullptr;
    const char* danger = nullptr;
    const char* success = nullptr;
};

Palette make(bool dark, const char* bg, const char* panel, const char* ink, const char* inkStrong, const char* accent,
             const QColor& accentSoft, const char* line, const char* sidebar, const char* buttonText, const Extra& e = {})
{
    Palette p;
    p.bg = QColor(bg);
    p.panel = QColor(panel);
    p.ink = QColor(ink);
    p.inkStrong = QColor(inkStrong);
    p.accent = QColor(accent);
    p.accentSoft = accentSoft;
    p.line = QColor(line);
    p.sidebar = QColor(sidebar);
    p.buttonText = QColor(buttonText);
    p.panelHover = e.panelHover ? QColor(e.panelHover) : mix(p.panel, 93, p.inkStrong);
    p.lineStrong = e.lineStrong ? QColor(e.lineStrong) : mix(p.line, 60, p.inkStrong);
    p.inkMuted = mix(p.ink, 90, p.panel);
    p.danger = QColor(e.danger ? e.danger : (dark ? "#ff8fb1" : "#a8174e"));
    p.success = QColor(e.success ? e.success : (dark ? "#86efac" : "#267442"));
    p.warning = QColor(dark ? "#ffd25e" : "#7a5f00");
    return p;
}

// Busnes keeps explicit translucent lines and unmixed muted text (tokens.css).
Palette busnes(bool dark)
{
    Palette p = dark ? make(true, "#182326", "#1f2b2e", "#b3bcb8", "#f2efe8", "#f5865f", QColor("#2b2622"), "#000000",
                            "#1f2b2e", "#182326", {.panelHover = "#2b383a"})
                     : make(false, "#f8f6f0", "#ffffff", "#566461", "#182326", "#bf3f18", QColor("#fbf0ec"), "#000000",
                            "#f2efe7", "#ffffff", {.panelHover = "#f2efe7"});
    const auto rgba = [](int r, int g, int b, double a) { return QColor(r, g, b, int(std::lround(a * 255))); };
    p.line = dark ? rgba(242, 239, 232, 0.24) : rgba(24, 35, 38, 0.22);
    p.lineStrong = dark ? rgba(242, 239, 232, 0.42) : rgba(24, 35, 38, 0.38);
    p.inkMuted = p.ink;
    return p;
}

const QHash<QString, Palette>& palettes()
{
    static const QHash<QString, Palette> all = {
        {QStringLiteral("busnes-light"), busnes(false)},
        {QStringLiteral("busnes-dark"), busnes(true)},
        {QStringLiteral("heather-light"), make(false, "#f3f4f7", "#ffffff", "#4c5061", "#1b1e2b", "#5b4482", QColor("#ece8f5"), "#c8cbd6", "#e9ebf0", "#ffffff")},
        {QStringLiteral("heather-dark"), make(true, "#1e212b", "#282c38", "#bcc1d4", "#eff1f7", "#baa6e3", QColor("#35314a"), "#43485c", "#232632", "#1e212b")},
        {QStringLiteral("light-matter"), make(false, "#f5efe5", "#fff8ee", "#4c3d32", "#2d1f15", "#805a39", QColor("#e2d0b8"), "#d4c7b5", "#ede2d2", "#ffffff")},
        {QStringLiteral("dark-matter"), make(true, "#1d1b19", "#292725", "#cfc6bb", "#f0e9df", "#c29a72", QColor("#49392c"), "#45403a", "#25221f", "#24170f")},
        {QStringLiteral("keystone-light"), make(false, "#f4f4f9", "#ffffff", "#4b4d63", "#181926", "#4c42b3", QColor("#eae8fa"), "#cacad9", "#ececf4", "#ffffff")},
        {QStringLiteral("keystone-dark"), make(true, "#13141f", "#1c1e2e", "#b5b8cf", "#eff0fa", "#a59eff", QColor("#28284a"), "#383a54", "#171927", "#13141f")},
        {QStringLiteral("forest-light"), make(false, "#f3f6ef", "#fcfdf9", "#435342", "#203322", "#4b6b37", QColor("#e2ebda"), "#c5d0bc", "#e8eee1", "#ffffff", {.success = "#00737a"})},
        {QStringLiteral("forest"), make(true, "#142018", "#1f2f24", "#c7dbc7", "#e3f0df", "#8faa74", QColor("#3a5837"), "#4f694f", "#18261c", "#12200f", {.success = "#6ee0d0"})},
        {QStringLiteral("damson-light"), make(false, "#f5f4f6", "#ffffff", "#504b57", "#1f1b24", "#882c5b", QColor("#f6e5ee"), "#cfc9d4", "#eceaef", "#ffffff", {.danger = "#bd2315"})},
        {QStringLiteral("damson-dark"), make(true, "#1d1d26", "#272733", "#c2bfd0", "#f2f0f7", "#e391c2", QColor("#412a3b"), "#454457", "#22222c", "#1d1d26", {.danger = "#ff9173"})},
        {QStringLiteral("paper"), make(false, "#eceff4", "#ffffff", "#4c566a", "#2e3440", "#4a6a94", QColor("#dbe4ef"), "#c5cdd9", "#e5e9f0", "#ffffff")},
        {QStringLiteral("nord"), make(true, "#2e3440", "#3b4252", "#d8dee9", "#eceff4", "#88c0d0", QColor(136, 192, 208, 51), "#4c566a", "#3b4252", "#0d0f14",
                                      {.panelHover = "#434c5e", .lineStrong = "#5e81ac", .danger = "#ecc4c8", .success = "#bcd4aa"})},
    };
    return all;
}

struct Pair
{
    const char *id, *name, *light, *dark;
    int brand; // 0 shared, 1 Krotri, 2 Ky
};
constexpr Pair kPairs[] = {
    {"heather-pair", "Heather", "heather-light", "heather-dark", 1},
    {"busnes-pair", "Busnes", "busnes-light", "busnes-dark", 2},
    {"matter-pair", "Matter", "light-matter", "dark-matter", 0},
    {"keystone-pair", "Keystone", "keystone-light", "keystone-dark", 0},
    {"forest-pair", "Forest", "forest-light", "forest", 0},
    {"damson-pair", "Damson", "damson-light", "damson-dark", 0},
    {"nord-pair", "Nord", "paper", "nord", 0},
};

} // namespace

Theme::Theme(bool krotri, QObject* parent)
    : QObject(parent)
    , m_krotri(krotri)
{
    connect(QGuiApplication::styleHints(), &QStyleHints::colorSchemeChanged, this, &Theme::apply);
    setPair(QString());
}

const Palette& Theme::palette(const QString& half)
{
    const auto it = palettes().constFind(half);
    Q_ASSERT(it != palettes().constEnd());
    return *it;
}

QString Theme::halfOf(const QString& pair, bool dark)
{
    for (const Pair& p : kPairs)
        if (pair == QLatin1String(p.id))
            return QLatin1String(dark ? p.dark : p.light);
    return {};
}

QColor Theme::fieldBorder() const
{
    return mix(m_p.inkStrong, 60, m_p.bg);
}

QVariantList Theme::pairs() const
{
    QVariantList out;
    for (const Pair& p : kPairs)
        if (p.brand == 0 || p.brand == (m_krotri ? 1 : 2))
            out << QVariantMap{{QStringLiteral("id"), QLatin1String(p.id)}, {QStringLiteral("name"), QLatin1String(p.name)}};
    return out;
}

void Theme::setPair(const QString& pair)
{
    m_pair = m_krotri ? QStringLiteral("heather-pair") : QStringLiteral("busnes-pair");
    for (const QVariant& p : pairs())
        if (p.toMap().value(QStringLiteral("id")) == pair)
            m_pair = pair;
    apply();
}

void Theme::setScheme(const QString& scheme)
{
    m_scheme = scheme == QLatin1String("light") || scheme == QLatin1String("dark") ? scheme : QStringLiteral("system");
    apply();
}

void Theme::apply()
{
    m_dark = m_scheme == QLatin1String("dark")
        || (m_scheme == QLatin1String("system") && QGuiApplication::styleHints()->colorScheme() == Qt::ColorScheme::Dark);
    m_p = palette(halfOf(m_pair, m_dark));
    Q_EMIT changed();
}
