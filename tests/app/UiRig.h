#pragma once
#include "AppSetup.h"
#include "Brand.h"
#include "FakeStore.h"
#include "Theme.h"
#include "VaultController.h"

#include <KLocalizedString>
#include <QMetaProperty>
#include <QQmlApplicationEngine>
#include <QQuickItem>
#include <QQuickStyle>
#include <QQuickWindow>
#include <QTemporaryDir>
#include <QTest>

using namespace Qt::StringLiterals;

inline QStringList uiWarnings;
inline void collectWarnings(QtMsgType type, const QMessageLogContext&, const QString& text)
{
    // The offscreen platform has no portal, theme or keyboard; those lines are not about the app.
    static const QStringList known{u"propagateSizeHints"_s, u"This plugin does not support"_s, u"QDBusConnection"_s, u"portal"_s, u"PASS   :"_s, u"setMouseCursor"_s};
    fprintf(stderr, "%s\n", qPrintable(text));
    if (type == QtWarningMsg || type == QtCriticalMsg)
        for (const QString& k : known)
            if (text.contains(k))
                return;
    if (type == QtWarningMsg || type == QtCriticalMsg)
        uiWarnings << text;
}

// The real Main.qml over the real core with a fake keyring.
struct UiRig
{
    QTemporaryDir dir;
    FakeStore store;
    QSettings settings{dir.filePath(u"settings.ini"_s), QSettings::IniFormat};
    Theme theme{KY_BRAND_KROTRI};
    VaultController vault;
    QQmlApplicationEngine engine;
    QQuickWindow* window = nullptr;

    explicit UiRig(const QString& data = {})
        : vault(data.isEmpty() ? dir.filePath(u"data"_s) : data, &store, &settings)
    {
        setupEngine(engine, vault, theme);
        engine.load(QUrl(u"qrc:/qml/Main.qml"_s));
        if (!engine.rootObjects().isEmpty())
            window = qobject_cast<QQuickWindow*>(engine.rootObjects().constFirst());
    }
    void size(int w, int h)
    {
        window->resize(w, h);
        window->requestActivate(); // shortcuts only fire in the active window
        QTest::qWait(120);
    }
    // Every item in the scene, popups included.
    static void walk(QQuickItem* at, const std::function<void(QQuickItem*)>& f)
    {
        if (!at->isVisible() || at->opacity() <= 0)
            return;
        f(at);
        for (QQuickItem* c : at->childItems())
            walk(c, f);
    }
    QQuickItem* find(const QString& objectName, const QString& text = {}) const
    {
        QQuickItem* out = nullptr;
        walk(window->contentItem(), [&](QQuickItem* i) {
            if (!out && (objectName.isEmpty() || i->objectName() == objectName)
                && (text.isEmpty() || (i->inherits("QQuickAbstractButton") && i->property("text").toString() == text)))
                out = i;
        });
        return out;
    }
    bool click(QQuickItem* i) const
    {
        if (!i || !i->isEnabled())
            return false;
        // Scroll it into view first, as a person would.
        for (QQuickItem* p = i->parentItem(); p; p = p->parentItem())
            if (p->inherits("QQuickFlickable")) {
                const double y = i->mapToItem(p, QPointF()).y();
                const double top = p->property("contentY").toDouble();
                if (y < 0)
                    p->setProperty("contentY", top + y - 8);
                else if (y + i->height() > p->height())
                    p->setProperty("contentY", top + y + i->height() - p->height() + 8);
            }
        QTest::qWait(30);
        QTest::mouseClick(window, Qt::LeftButton, {}, i->mapToScene(QPointF(i->width() / 2, i->height() / 2)).toPoint());
        QTest::qWait(60);
        return true;
    }
    bool type(const QString& name, const QString& text) const
    {
        QQuickItem* f = find(name);
        if (!f)
            return false;
        auto* input = qvariant_cast<QQuickItem*>(f->property("input"));
        (input ? input : f)->setProperty("text", text);
        return true;
    }
    // Opens the item with this name, and returns its ID.
    QString open(const QString& name)
    {
        const QVariantList rows = vault.get(u"list"_s, {{u"query"_s, name}}).value(u"value"_s).toList();
        const QString id = rows.isEmpty() ? QString() : rows.constFirst().toMap().value(u"id"_s).toString();
        auto* shell = qvariant_cast<QQuickItem*>(find(u"view"_s)->property("item"));
        QMetaObject::invokeMethod(shell, "openItem", QVariant(id));
        QTest::qWait(100);
        return id;
    }
    QVariantMap value(const QString& method, const QVariantMap& params) { return vault.get(method, params).value(u"value"_s).toMap(); }
    // Everything in the scene that holds this text, hidden items and closed popups included.
    QStringList holding(const QString& text) const
    {
        QCoreApplication::sendPostedEvents(nullptr, QEvent::DeferredDelete);
        QSet<QObject*> all;
        const std::function<void(QObject*)> add = [&](QObject* o) {
            if (!o || all.contains(o))
                return;
            all.insert(o);
            for (QObject* c : o->children())
                add(c);
            if (auto* i = qobject_cast<QQuickItem*>(o))
                for (QQuickItem* c : i->childItems())
                    add(c);
        };
        add(window);
        add(window->contentItem());
        QStringList out;
        for (QObject* o : std::as_const(all))
            for (int p = 0; p < o->metaObject()->propertyCount(); ++p) {
                const QMetaProperty m = o->metaObject()->property(p);
                if (m.userType() == QMetaType::QString && m.read(o).toString().contains(text, Qt::CaseInsensitive))
                    out << QString::fromLatin1(o->metaObject()->className()) + u'.' + QString::fromLatin1(m.name());
            }
        return out;
    }
    // What is wrong with the current screen: small targets, sideways overflow, clipped text.
    QStringList audit() const
    {
        QStringList bad;
        const double w = window->width();
        walk(window->contentItem(), [&](QQuickItem* i) {
            const QString what = QString::fromLatin1(i->metaObject()->className()).section(u'_', 0, 0) + u" '"_s + i->property("text").toString().left(40) + u"'"_s;
            const QRectF r = i->mapRectToScene(QRectF(0, 0, i->width(), i->height()));
            const bool control = i->inherits("QQuickAbstractButton") || i->inherits("QQuickTextField") || i->inherits("QQuickComboBox") || i->inherits("QQuickTextArea");
            const bool text = i->inherits("QQuickText") && !i->property("text").toString().isEmpty();
            if (control && (i->width() < 44 || i->height() < 44))
                bad << u"%1 is %2x%3"_s.arg(what).arg(i->width()).arg(i->height());
            if ((control || text) && (r.left() < -0.5 || r.right() > w + 0.5))
                bad << u"%1 runs from %2 to %3 in %4"_s.arg(what).arg(r.left()).arg(r.right()).arg(w);
            if (text && i->property("elide").toInt() == Qt::ElideNone && i->property("contentWidth").toDouble() > i->width() + 1)
                bad << u"%1 is cut: needs %2 of %3"_s.arg(what).arg(i->property("contentWidth").toDouble()).arg(i->width());
            if (i->inherits("QQuickFlickable") && i->property("contentWidth").toDouble() > i->width() + 1)
                bad << what + u" scrolls sideways"_s;
        });
        return bad;
    }
};

#define KV_UI_MAIN(Class) \
    int main(int argc, char** argv) \
    { \
        qInstallMessageHandler(collectWarnings); \
        QGuiApplication app(argc, argv); \
        KLocalizedString::setApplicationDomain("kyvault"); \
        QQuickStyle::setStyle(u"Basic"_s); \
        loadFonts(); \
        Class test; \
        return QTest::qExec(&test, argc, argv); \
    }
