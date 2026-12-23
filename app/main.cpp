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
#include <QStandardPaths>

#include <optional>
#include <sys/prctl.h>
#include <sys/resource.h>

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
    // Identifiers: settings, data folder and D-Bus name. They never change with the brand.
    app.setApplicationName(QStringLiteral("vault"));
    app.setOrganizationDomain(QStringLiteral("kysecurity.com"));
    app.setDesktopFileName(QStringLiteral("com.kysecurity.vault"));
    app.setApplicationDisplayName(QStringLiteral(KY_BRAND_NAME));
    app.setApplicationVersion(QStringLiteral(KYVAULT_VERSION));
    app.setWindowIcon(QIcon::fromTheme(QStringLiteral("com.kysecurity.vault")));
    KLocalizedString::setApplicationDomain("kyvault");
    QQuickStyle::setStyle(QStringLiteral("Basic"));

    // One copy of the app: the bus finds the one that is open and brings it to the front. What keeps two
    // apart, also without a bus or with two, is the lock on the data folder, which the core takes below.
    const Running running = raiseRunningApp(token);
    if (running == Running::Raised)
        return 0;

    loadFonts();
    QSettings settings(QSettings::IniFormat, QSettings::UserScope, QStringLiteral("com.kysecurity.vault"), QStringLiteral("vault"));
    Theme theme(KY_BRAND_KROTRI);
    theme.setPair(settings.value(QStringLiteral("theme")).toString());
    theme.setScheme(settings.value(QStringLiteral("scheme")).toString());
    QObject::connect(&theme, &Theme::changed, &settings, [&] {
        settings.setValue(QStringLiteral("theme"), theme.pair());
        settings.setValue(QStringLiteral("scheme"), theme.scheme());
    });

    const QString data = QStandardPaths::writableLocation(QStandardPaths::GenericDataLocation) + QStringLiteral("/com.kysecurity.vault");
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
