cmake_minimum_required(VERSION 3.22)
# The app version. Keep core/Cargo.toml and the metainfo <release> in step (ctest BrandIdentity checks).
project(KyVault VERSION 0.1.0 LANGUAGES C CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)
include(GNUInstallDirs)
include(CTest)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE RelWithDebInfo CACHE STRING "Build type" FORCE)
endif()
add_compile_options(-Wall -Wextra -Wshadow -Wnon-virtual-dtor -Woverloaded-virtual -fstack-protector-strong -fno-common)
add_compile_definitions(_GLIBCXX_ASSERTIONS QT_NO_CAST_FROM_ASCII QT_NO_KEYWORDS
  $<$<OR:$<CONFIG:Release>,$<CONFIG:RelWithDebInfo>,$<CONFIG:MinSizeRel>>:_FORTIFY_SOURCE=3>)
add_link_options(-Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack)
option(KYVAULT_SANITIZE "Build the C++ code with AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
if(KYVAULT_SANITIZE)
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
  add_link_options(-fsanitize=address,undefined)
endif()

find_package(Qt6 6.8 REQUIRED COMPONENTS Core DBus Gui Network Qml Quick QuickControls2 Svg)
find_package(KF6I18n REQUIRED)
find_package(KF6DBusAddons REQUIRED)
find_package(KF6Kirigami REQUIRED)
find_package(Qt6Keychain REQUIRED)

include(packaging/brand/brand.cmake)
message(STATUS "brand: ${KY_BRAND} (${KY_BRAND_NAME})")
configure_file(app/Brand.h.in brand/Brand.h @ONLY)
ky_brand_configure("${CMAKE_BINARY_DIR}/brand")

# --- Rust core -------------------------------------------------------------------------------------------
# Accepts http:// to a loopback server, for driving the UI against a disposable local server. The Rust
# core refuses to compile with this and the Krotri brand together; so does CMake.
option(KYVAULT_LOOPBACK_TEST "Allow http:// loopback servers (tests only, never ship)" OFF)
if(KYVAULT_LOOPBACK_TEST AND KY_BRAND_KROTRI)
  message(FATAL_ERROR "KYVAULT_LOOPBACK_TEST is not available in the Krotri build")
endif()
find_program(CARGO cargo REQUIRED)
if(DEFINED ENV{CARGO_TARGET_DIR})
  set(_cargo_dir "$ENV{CARGO_TARGET_DIR}")
else()
  set(_cargo_dir "${CMAKE_BINARY_DIR}/cargo")
endif()
set(KYVAULT_CARGO_TARGET_DIR "${_cargo_dir}" CACHE PATH "Cargo's build cache")
set(_cargo_args build --locked --lib --target-dir "${KYVAULT_CARGO_TARGET_DIR}")
if(CMAKE_BUILD_TYPE STREQUAL "Debug")
  set(_cargo_profile debug)
else()
  set(_cargo_profile release)
  list(APPEND _cargo_args --release)
endif()
if(KY_BRAND_KROTRI)
  list(APPEND _cargo_args --features krotri)
elseif(KYVAULT_LOOPBACK_TEST)
  list(APPEND _cargo_args --features loopback-test)
endif()
# Copied out of the cache, which other brands and build folders may share.
set(_core_lib "${CMAKE_BINARY_DIR}/libkyvault_core.a")
add_custom_target(kyvault_core_build
  COMMAND ${CARGO} ${_cargo_args}
  COMMAND ${CMAKE_COMMAND} -E copy_if_different "${KYVAULT_CARGO_TARGET_DIR}/${_cargo_profile}/libkyvault_core.a" "${_core_lib}"
  WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}/core" # core/.cargo/config.toml sets the non-commercial guard
  BYPRODUCTS "${_core_lib}" USES_TERMINAL VERBATIM)
add_library(kyvault_core STATIC IMPORTED)
set_target_properties(kyvault_core PROPERTIES IMPORTED_LOCATION "${_core_lib}"
  INTERFACE_LINK_LIBRARIES "gcc_s;util;rt;pthread;m;dl;c")
add_dependencies(kyvault_core kyvault_core_build)

add_subdirectory(app)
if(BUILD_TESTING)
  add_subdirectory(tests)
endif()

install(FILES "${CMAKE_BINARY_DIR}/brand/com.kysecurity.vault.desktop" DESTINATION ${CMAKE_INSTALL_DATADIR}/applications)
install(FILES "${CMAKE_BINARY_DIR}/brand/com.kysecurity.vault.metainfo.xml" DESTINATION ${CMAKE_INSTALL_DATADIR}/metainfo)
install(FILES "${KY_BRAND_ICON_DIR}/com.kysecurity.vault.svg" DESTINATION ${CMAKE_INSTALL_DATADIR}/icons/hicolor/scalable/apps)
foreach(size 128 256 512)
  install(FILES "${KY_BRAND_ICON_DIR}/${size}.png" DESTINATION ${CMAKE_INSTALL_DATADIR}/icons/hicolor/${size}x${size}/apps
    RENAME com.kysecurity.vault.png)
endforeach()
install(FILES packaging/dbus/com.kysecurity.vault.service DESTINATION ${CMAKE_INSTALL_DATADIR}/dbus-1/services)
install(FILES LICENSE DESTINATION ${CMAKE_INSTALL_DATADIR}/licenses/com.kysecurity.vault)
install(DIRECTORY LICENSES/ DESTINATION ${CMAKE_INSTALL_DATADIR}/licenses/com.kysecurity.vault/third-party)
