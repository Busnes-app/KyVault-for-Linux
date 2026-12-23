# Everything except main(), so the tests run the shipped code.
add_library(kyvaultapp STATIC
  AppSetup.cpp ClipboardGuard.cpp CoreClient.cpp IconProvider.cpp ItemModel.cpp LockWatcher.cpp Notices.cpp SecretStore.cpp
  Theme.cpp VaultController.cpp)
target_include_directories(kyvaultapp PUBLIC . "${CMAKE_BINARY_DIR}/brand")
target_compile_definitions(kyvaultapp PRIVATE TRANSLATION_DOMAIN="kyvault")
target_link_libraries(kyvaultapp PUBLIC Qt6::Core Qt6::DBus Qt6::Gui Qt6::Qml Qt6::Quick Qt6::QuickControls2 Qt6::Svg
  KF6::I18n KF6::I18nQml Qt6Keychain::Qt6Keychain kyvault_core)
add_dependencies(kyvaultapp kyvault_core_build)

file(GLOB _qml CONFIGURE_DEPENDS qml/*.qml qml/components/*.qml qml/pages/*.qml qml/icons/*.svg fonts/*.ttf)
qt_add_resources(kyvaultapp app PREFIX / BASE "${CMAKE_CURRENT_SOURCE_DIR}" FILES ${_qml})
set(_icon "${KY_BRAND_ICON_DIR}/app.svg")
set_source_files_properties("${_icon}" PROPERTIES QT_RESOURCE_ALIAS icon.svg)
qt_add_resources(kyvaultapp brand PREFIX /brand FILES "${_icon}")

file(GLOB _notices CONFIGURE_DEPENDS "${CMAKE_SOURCE_DIR}/LICENSES/*")
qt_add_resources(kyvaultapp legal PREFIX /legal BASE "${CMAKE_SOURCE_DIR}" FILES "${CMAKE_SOURCE_DIR}/LICENSE" ${_notices})

add_executable(kyvault main.cpp)
set_target_properties(kyvault PROPERTIES OUTPUT_NAME "${KY_EXECUTABLE}")
target_link_libraries(kyvault PRIVATE kyvaultapp KF6::DBusAddons)
install(TARGETS kyvault DESTINATION ${CMAKE_INSTALL_BINDIR})
