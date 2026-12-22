#pragma once
class QQmlApplicationEngine;
class Theme;
class VaultController;
// Shared by main() and the UI tests: fonts, icons, singletons and brand properties.
void setupEngine(QQmlApplicationEngine& engine, VaultController& vault, Theme& theme);
void loadFonts();
