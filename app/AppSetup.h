#pragma once
#include <QByteArray>
#include <QString>

class QQmlApplicationEngine;
class Theme;
class VaultController;
// Who this app is to the desktop. KDBusService and a default QSettings make their names from it. Krotri Vault
// and KyVault share none of it, see packaging/app-id.json.
void setIdentity();
QString dataFolder(); // the offline copy and what belongs to it
// Shared by main() and the UI tests: fonts, icons, singletons and brand properties.
void setupEngine(QQmlApplicationEngine& engine, VaultController& vault, Theme& theme);
void loadFonts();
// Another copy of this app on the same bus. `Raised`: it came to the front. `Silent`: it is there and does
// not answer. `token` is what the desktop gave this start for that.
enum class Running { No, Raised, Silent };
Running raiseRunningApp(const QByteArray& token);
