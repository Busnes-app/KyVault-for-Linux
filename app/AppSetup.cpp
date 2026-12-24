#include "AppSetup.h"

#include "Brand.h"
#include "IconProvider.h"
#include "Notices.h"
#include "Theme.h"
#include "VaultController.h"

#include <KLocalizedQmlContext>
#include <QDBusConnection>
#include <QDBusConnectionInterface>
#include <QDBusMessage>
#include <QFontDatabase>
#include <QGuiApplication>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QSettings>
#include <QStandardPaths>

void setIdentity()
{
    QCoreApplication::setOrganizationName(QStringLiteral(KY_APP_FOLDER)); // Qt's settings and cache folders
    QCoreApplication::setOrganizationDomain(QStringLiteral(KY_APP_DOMAIN));
    QCoreApplication::setApplicationName(QStringLiteral(KY_APP_SHORT_NAME));
    QCoreApplication::setApplicationVersion(QStringLiteral(KYVAULT_VERSION));
    QGuiApplication::setApplicationDisplayName(QStringLiteral(KY_BRAND_NAME));
    QGuiApplication::setDesktopFileName(QStringLiteral(KY_APP_ID));
    QSettings::setDefaultFormat(QSettings::IniFormat);
}

QString dataFolder()
{
    return QStandardPaths::writableLocation(QStandardPaths::GenericDataLocation) + QStringLiteral("/" KY_APP_FOLDER);
}

void loadFonts()
{
    QFontDatabase::addApplicationFont(QStringLiteral(":/fonts/SpaceGrotesk-VariableFont_wght.ttf"));
    QFontDatabase::addApplicationFont(QStringLiteral(":/fonts/IBMPlexMono-Regular.ttf"));
    QFont f(QStringLiteral("Space Grotesk"));
    f.setPixelSize(15);
    QGuiApplication::setFont(f);
}

void setupEngine(QQmlApplicationEngine& engine, VaultController& vault, Theme& theme)
{
    // Qt keeps compiled screens in the user's cache and tells old ones by the program's date. In a
    // Flatpak every file has the same date, so an update would go on showing the screens from before.
    if (!qEnvironmentVariableIsSet("QML_DISK_CACHE"))
        qputenv("QML_DISK_CACHE", "aot");
    KLocalization::setupLocalizedContext(&engine);
    engine.addImageProvider(QStringLiteral("icon"), new IconProvider);
    QQmlEngine::setObjectOwnership(vault.items(), QQmlEngine::CppOwnership);
    qmlRegisterSingletonInstance("App", 1, 0, "Vault", &vault);
    qmlRegisterSingletonInstance("App", 1, 0, "Theme", &theme);
    qmlRegisterSingletonInstance("App", 1, 0, "Notices", new Notices(&engine));
    engine.rootContext()->setContextProperty(
        QStringLiteral("brand"),
        QVariantMap{{QStringLiteral("id"), QStringLiteral(KY_APP_ID)},
                    {QStringLiteral("krotri"), bool(KY_BRAND_KROTRI)},
                    {QStringLiteral("name"), QStringLiteral(KY_BRAND_NAME)},
                    {QStringLiteral("operatorLine"), QStringLiteral(KY_BRAND_OPERATOR_LINE)},
                    {QStringLiteral("eula"), QStringLiteral(KY_BRAND_EULA_URL)},
                    {QStringLiteral("privacy"), QStringLiteral(KY_BRAND_PRIVACY_URL)},
                    {QStringLiteral("source"), QStringLiteral(KYVAULT_SOURCE_URL)},
                    {QStringLiteral("version"), QStringLiteral(KYVAULT_VERSION)}});
}

Running raiseRunningApp(const QByteArray& token)
{
    const QString name = QGuiApplication::desktopFileName();
    const QDBusConnection bus = QDBusConnection::sessionBus();
    if (!bus.isConnected() || !bus.interface()->isServiceRegistered(name).value())
        return Running::No;
    QVariantMap platform;
    if (!token.isEmpty())
        platform = {{QStringLiteral("activation-token"), token}, {QStringLiteral("desktop-startup-id"), token}};
    auto call = QDBusMessage::createMethodCall(name, u'/' + QString(name).replace(u'.', u'/'), QStringLiteral("org.freedesktop.Application"), QStringLiteral("Activate"));
    call << platform;
    call.setAutoStartService(false);
    return bus.call(call, QDBus::Block, 3000).type() == QDBusMessage::ReplyMessage ? Running::Raised : Running::Silent;
}
