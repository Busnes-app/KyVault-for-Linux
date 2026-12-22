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

#include <sys/prctl.h>
#include <sys/resource.h>

int main(int argc, char** argv)
{
    // No core dumps and no ptrace by other processes of this user: memory holds an open vault.
    prctl(PR_SET_DUMPABLE, 0);
    const rlimit none{0, 0};
    setrlimit(RLIMIT_CORE, &none);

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

    KDBusService service(KDBusService::Unique);

    loadFonts();
    QSettings settings(QSettings::IniFormat, QSettings::UserScope, QStringLiteral("com.kysecurity.vault"), QStringLiteral("vault"));
    Theme theme(KY_BRAND_KROTRI);
    theme.setPair(settings.value(QStringLiteral("theme")).toString());
    theme.setScheme(settings.value(QStringLiteral("scheme")).toString());
    QObject::connect(&theme, &Theme::changed, &settings, [&] {
        settings.setValue(QStringLiteral("theme"), theme.pair());
        settings.setValue(QStringLiteral("scheme"), theme.scheme());
    });

    KeyringStore keyring;
    const QString data = QStandardPaths::writableLocation(QStandardPaths::GenericDataLocation) + QStringLiteral("/com.kysecurity.vault");
    VaultController vault(data, &keyring, &settings);
    vault.lockWatcher()->connectSystem();
    app.installEventFilter(vault.lockWatcher());

    QQmlApplicationEngine engine;
    setupEngine(engine, vault, theme);
    engine.load(QUrl(QStringLiteral("qrc:/qml/Main.qml")));
    if (engine.rootObjects().isEmpty())
        return 1;
    QObject::connect(&service, &KDBusService::activateRequested, &engine, [&engine] {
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
