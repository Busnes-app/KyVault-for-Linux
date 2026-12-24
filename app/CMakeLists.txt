# Everything but the screens and main(), so the tests run the shipped code.
add_library(kyvaultapp STATIC
  ClipboardGuard.cpp CoreClient.cpp ItemModel.cpp LockWatcher.cpp SecretStore.cpp
  Theme.cpp VaultController.cpp)
target_include_directories(kyvaultapp PUBLIC . "${CMAKE_BINARY_DIR}/brand")
target_compile_definitions(kyvaultapp PRIVATE TRANSLATION_DOMAIN="kyvault")
target_link_libraries(kyvaultapp PUBLIC Qt6::Core Qt6::DBus Qt6::Gui Qt6::Qml Qt6::Quick Qt6::QuickControls2 Qt6::Svg
  KF6::I18n KF6::I18nQml Qt6Keychain::Qt6Keychain kyvault_core)
add_dependencies(kyvaultapp kyvault_core_build)
