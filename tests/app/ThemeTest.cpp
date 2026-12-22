// The compiled palettes must equal the vendored ky-ui sources, value for value.
#include "Theme.h"

#include <QFile>
#include <QRegularExpression>
#include <QTest>

#include <cmath>

using namespace Qt::StringLiterals;

class ThemeTest : public QObject
{
    Q_OBJECT
    static QString read(const char* name)
    {
        QFile f(QStringLiteral(KY_BRAND_DIR "/") + QLatin1String(name));
        return f.open(QIODevice::ReadOnly) ? QString::fromUtf8(f.readAll()) : QString();
    }
    static QColor css(const QString& v)
    {
        static const QRegularExpression rgba(u"^rgba\\((\\d+), (\\d+), (\\d+), ([\\d.]+)\\)$"_s);
        const auto m = rgba.match(v.trimmed());
        if (m.hasMatch())
            return QColor(m.captured(1).toInt(), m.captured(2).toInt(), m.captured(3).toInt(), int(std::lround(m.captured(4).toDouble() * 255)));
        return QColor(v.trimmed());
    }
    static QColor mix(const QColor& a, int pct, const QColor& b)
    {
        const auto c = [&](int x, int y) { return int(std::lround((x * pct + y * (100 - pct)) / 100.0)); };
        return QColor(c(a.red(), b.red()), c(a.green(), b.green()), c(a.blue(), b.blue()));
    }
    static void same(const QColor& got, const QColor& want, const QString& what)
    {
        const int d = std::max({std::abs(got.red() - want.red()), std::abs(got.green() - want.green()),
                                std::abs(got.blue() - want.blue()), std::abs(got.alpha() - want.alpha())});
        QVERIFY2(d <= 1, qPrintable(what + u": "_s + got.name(QColor::HexArgb) + u" is not "_s + want.name(QColor::HexArgb)));
    }

private Q_SLOTS:
    void palettesMatchThemesJs()
    {
        const QString js = read("themes.js");
        static const QRegularExpression row(u"^  '?([a-z-]+)'?: p\\((.+)\\),$"_s, QRegularExpression::MultilineOption);
        static const QRegularExpression arg(u"'([^']*)'|undefined"_s);
        int seen = 0;
        for (auto it = row.globalMatch(js); it.hasNext();) {
            const auto m = it.next();
            const QString id = m.captured(1);
            QStringList a;
            for (auto args = arg.globalMatch(m.captured(2)); args.hasNext();)
                a << args.next().captured(1);
            QVERIFY(a.size() >= 11);
            a.resize(15);
            const Palette& p = Theme::palette(id);
            const bool dark = QColor(a[0]).lightnessF() < 0.5;
            same(p.bg, css(a[0]), id + u" bg"_s);
            same(p.panel, css(a[1]), id + u" panel"_s);
            same(p.ink, css(a[2]), id + u" ink"_s);
            same(p.inkStrong, css(a[3]), id + u" inkStrong"_s);
            same(p.accent, css(a[4]), id + u" accent"_s);
            same(p.accentSoft, css(a[5]), id + u" accentSoft"_s);
            same(p.line, css(a[6]), id + u" line"_s);
            same(p.sidebar, css(a[8]), id + u" sidebar"_s);
            same(p.buttonText, css(a[10]), id + u" buttonText"_s);
            same(p.panelHover, a[11].isEmpty() ? mix(css(a[1]), 93, css(a[3])) : css(a[11]), id + u" panelHover"_s);
            same(p.lineStrong, a[12].isEmpty() ? mix(css(a[6]), 60, css(a[3])) : css(a[12]), id + u" lineStrong"_s);
            same(p.inkMuted, mix(css(a[2]), 90, css(a[1])), id + u" inkMuted"_s);
            same(p.danger, a[13].isEmpty() ? token(dark ? u"--ky-danger-dark"_s : u"--ky-danger-light"_s) : css(a[13]), id + u" danger"_s);
            same(p.success, a[14].isEmpty() ? token(dark ? u"--ky-success-dark"_s : u"--ky-success-light"_s) : css(a[14]), id + u" success"_s);
            same(p.warning, token(dark ? u"--ky-warning-dark"_s : u"--ky-warning-light"_s), id + u" warning"_s);
            ++seen;
        }
        QCOMPARE(seen, 12);
    }
    void busnesMatchesTokensCss()
    {
        const QString file = read("tokens.css");
        for (const QString& id : {u"busnes-light"_s, u"busnes-dark"_s}) {
            const qsizetype start = file.indexOf(u":root[data-ky-theme=\"%1\"] {"_s.arg(id));
            QVERIFY(start > 0);
            const QString block = file.mid(start, file.indexOf(u'}', start) - start);
            const auto v = [&](const QString& name) { return css(value(block, u"--ky-"_s + name)); };
            const Palette& p = Theme::palette(id);
            same(p.bg, v(u"bg"_s), id + u" bg"_s);
            same(p.panel, v(u"panel"_s), id + u" panel"_s);
            same(p.panelHover, v(u"panel-hover"_s), id + u" panelHover"_s);
            same(p.ink, v(u"ink"_s), id + u" ink"_s);
            same(p.inkStrong, v(u"ink-strong"_s), id + u" inkStrong"_s);
            same(p.inkMuted, v(u"ink-muted"_s), id + u" inkMuted"_s);
            same(p.accent, v(u"accent"_s), id + u" accent"_s);
            same(p.accentSoft, v(u"accent-soft"_s), id + u" accentSoft"_s);
            same(p.line, v(u"line"_s), id + u" line"_s);
            same(p.lineStrong, v(u"line-strong"_s), id + u" lineStrong"_s);
            same(p.sidebar, v(u"sidebar-start"_s), id + u" sidebar"_s);
            same(p.buttonText, v(u"button-text"_s), id + u" buttonText"_s);
        }
    }
    void brandsOfferTheirOwnPairs()
    {
        const auto ids = [](const Theme& t) {
            QStringList out;
            for (const QVariant& p : t.pairs())
                out << p.toMap().value(u"id"_s).toString();
            return out;
        };
        const QStringList shared{u"matter-pair"_s, u"keystone-pair"_s, u"forest-pair"_s, u"damson-pair"_s, u"nord-pair"_s};
        Theme krotri(true), ky(false);
        QCOMPARE(ids(krotri), QStringList{u"heather-pair"_s} + shared);
        QCOMPARE(ids(ky), QStringList{u"busnes-pair"_s} + shared);
        for (const QString& gone : {u"busnes-pair"_s, u"ocean-pair"_s, u"ky-pair"_s, u"space"_s, QString()}) {
            krotri.setPair(gone);
            QCOMPARE(krotri.pair(), u"heather-pair"_s);
        }
        ky.setPair(u"heather-pair"_s);
        QCOMPARE(ky.pair(), u"busnes-pair"_s);
        krotri.setPair(u"nord-pair"_s);
        krotri.setScheme(u"dark"_s);
        QCOMPARE(krotri.bg(), QColor(u"#2e3440"_s));
        krotri.setScheme(u"light"_s);
        QCOMPARE(krotri.bg(), QColor(u"#eceff4"_s));
        krotri.setScheme(u"nonsense"_s);
        QCOMPARE(krotri.scheme(), u"system"_s);
    }
    void textIsReadable()
    {
        const auto lum = [](const QColor& c) {
            const auto f = [](double v) { return v <= 0.04045 ? v / 12.92 : std::pow((v + 0.055) / 1.055, 2.4); };
            return 0.2126 * f(c.redF()) + 0.7152 * f(c.greenF()) + 0.0722 * f(c.blueF());
        };
        const auto ratio = [&](const QColor& a, const QColor& b) {
            const double x = lum(a), y = lum(b);
            return (std::max(x, y) + 0.05) / (std::min(x, y) + 0.05);
        };
        for (const bool krotri : {true, false})
            for (Theme t(krotri); const QVariant& pair : t.pairs())
                for (const QString& scheme : {u"light"_s, u"dark"_s}) {
                    t.setPair(pair.toMap().value(u"id"_s).toString());
                    t.setScheme(scheme);
                    const QByteArray what = (t.pair() + u' ' + scheme).toLatin1();
                    for (const QColor& on : {t.bg(), t.panel(), t.sidebar()})
                        for (const QColor& ink : {t.ink(), t.inkStrong(), t.inkMuted(), t.accent(), t.danger()})
                            QVERIFY2(ratio(ink, on) >= 4.5, what + ' ' + ink.name().toLatin1() + " on " + on.name().toLatin1());
                    for (const QColor& ink : {t.inkStrong(), t.inkMuted(), t.danger()}) // disabled and hovered buttons
                        QVERIFY2(ratio(ink, t.panelHover()) >= 4.5, what + ' ' + ink.name().toLatin1() + " on hover");
                    QVERIFY2(ratio(t.buttonText(), t.accent()) >= 4.5, what);
                    QVERIFY2(ratio(t.fieldBorder(), t.panel()) >= 3, what);
                }
    }

private:
    static QString value(const QString& text, const QString& name)
    {
        const auto m = QRegularExpression(u"\\s"_s + QRegularExpression::escape(name) + u": ([^;]+);"_s).match(text);
        return m.captured(1);
    }
    static QColor token(const QString& name) { return css(value(read("tokens.css"), name)); }
};
QTEST_MAIN(ThemeTest)
#include "ThemeTest.moc"
