#pragma once
#include <QByteArray>

class QQmlApplicationEngine;
class Theme;
class VaultController;
// Shared by main() and the UI tests: fonts, icons, singletons and brand properties.
void setupEngine(QQmlApplicationEngine& engine, VaultController& vault, Theme& theme);
void loadFonts();
// Another copy of this app on the same bus. `Raised`: it came to the front. `Silent`: it is there and does
// not answer. `token` is what the desktop gave this start for that.
enum class Running { No, Raised, Silent };
Running raiseRunningApp(const QByteArray& token);
