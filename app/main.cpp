#include "AppSetup.h"
#include "Brand.h"
#include "Theme.h"
#include "VaultController.h"

#include <KDBusService>
#include <KLocalizedString>
#include <QGuiApplication>
#include <QIcon>
#include <QQmlApplicationEngine>
#include <QQuickStyle>
#include <QQuickWindow>
#include <QSettings>

#include <optional>
#include <sys/prctl.h>
#include <sys/resource.h>

// What this program is, for scripts/check-bundle.py to read out of a finished package. Made from the same names the
// program uses, so one that was built as the other app says so here, whatever the package around it is called.
[[gnu::used, gnu::retain]] static const char kIdentity[] =
    "KY-APP-IDENTITY{\"id\":\"" KY_APP_ID "\",\"domain\":\"" KY_APP_DOMAIN "\",\"name\":\"" KY_APP_SHORT_NAME "\",\"program\":\"" KY_EXECUTABLE
    "\",\"product\":\"" KY_BRAND_NAME "\",\"keyring\":\"" KY_KEYRING_SERVICE "\",\"folder\":\"" KY_APP_FOLDER "\"}";

int main(int argc, char** argv)
{
    // No core dumps and no ptrace by other processes of this user: memory holds an open vault.
    prctl(PR_SET_DUMPABLE, 0);
    const rlimit none{0, 0};
    setrlimit(RLIMIT_CORE, &none);

    // Taken before Qt uses it up.
    QByteArray token = qgetenv("XDG_ACTIVATION_TOKEN");
    if (token.isEmpty())
        token = qgetenv("DESKTOP_STARTUP_ID");
    QGuiApplication app(argc, argv);
    setIdentity();
    app.setWindowIcon(QIcon::fromTheme(QStringLiteral(KY_APP_ID)));
    KLocalizedString::setApplicationDomain("kyvault");
    QQuickStyle::setStyle(QStringLiteral("Basic"));

    // One copy of the app: the bus finds the one that is open and brings it to the front. What keeps two
    // apart, also without a bus or with two, is the lock on the data folder, which the core takes below.
    const Running running = raiseRunningApp(token);
    if (running == Running::Raised)
        return 0;

    loadFonts();
    QSettings settings;
    Theme theme(KY_BRAND_KROTRI);
    theme.setPair(settings.value(QStringLiteral("theme")).toString());
    theme.setScheme(settings.value(QStringLiteral("scheme")).toString());
    QObject::connect(&theme, &Theme::changed, &settings, [&] {
        settings.setValue(QStringLiteral("theme"), theme.pair());
        settings.setValue(QStringLiteral("scheme"), theme.scheme());
    });

    const QString data = dataFolder();
    KeyringStore keyring(data);
    VaultController vault(data, &keyring, &settings);
    if (running == Running::Silent)
        vault.giveUp();
    // Without a bus the app works all the same. A window that only says why it cannot go on leaves the name
    // to the app that can.
    std::optional<KDBusService> service;
    if (vault.phase() != QLatin1String("blocked"))
        service.emplace(KDBusService::Unique | KDBusService::NoExitOnFailure);
    vault.lockWatcher()->connectSystem();
    app.installEventFilter(vault.lockWatcher());

    QQmlApplicationEngine engine;
    setupEngine(engine, vault, theme);
    engine.load(QUrl(QStringLiteral("qrc:/qml/Main.qml")));
    if (engine.rootObjects().isEmpty())
        return 1;
    if (service)
        QObject::connect(&*service, &KDBusService::activateRequested, &engine, [&engine] {
            if (auto* w = qobject_cast<QQuickWindow*>(engine.rootObjects().constFirst())) {
                w->setWindowStates(w->windowStates() & ~Qt::WindowMinimized);
                w->show();
                w->raise();
                w->requestActivate();
            }
        });
    vault.start();
    return app.exec();
}
