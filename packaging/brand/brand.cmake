# The build's brand: KY_BRAND=krotri (Krotri names, the default) or ky (self-hosted).
#
# brand.json (Ky), brand-krotri.json, themes.js and tokens.css are verbatim copies from ky-ui a24f350.
# Refresh them together:
#   for f in brand.json brand-krotri.json themes.js tokens.css; do
#     git -C <ky-ui> show origin/main:src/$f > packaging/brand/$f; done
#
# The brand picks names, the default theme pair, the icon, the legal links and which sign-in screen is
# built. The app ID, D-Bus name, binary, keyring service and data folder never change with it
# (ctest BrandIdentity pins them).
#
# include()d by CMakeLists.txt. Also runs as a script, to write the metadata without a build:
#   cmake -DKY_BRAND_OUT=<dir> [-DKY_BRAND=ky] -P packaging/brand/brand.cmake
if(NOT CMAKE_SCRIPT_MODE_FILE)
  set(KY_BRAND krotri CACHE STRING "Product brand: krotri (hosted) or ky (self-hosted)")
  set_property(CACHE KY_BRAND PROPERTY STRINGS krotri ky)
elseif(NOT DEFINED KY_BRAND)
  set(KY_BRAND krotri)
endif()
if(KY_BRAND STREQUAL "krotri")
  set(KY_BRAND_KROTRI 1)
  set(_ky_file "${CMAKE_CURRENT_LIST_DIR}/brand-krotri.json")
  set(KY_BRAND_ICON_DIR "${CMAKE_CURRENT_LIST_DIR}/../flatpak/icons-krotri")
elseif(KY_BRAND STREQUAL "ky")
  set(KY_BRAND_KROTRI 0)
  set(_ky_file "${CMAKE_CURRENT_LIST_DIR}/brand.json")
  set(KY_BRAND_ICON_DIR "${CMAKE_CURRENT_LIST_DIR}/../flatpak/icons")
else()
  message(FATAL_ERROR "KY_BRAND must be krotri or ky, not '${KY_BRAND}'")
endif()
if(NOT CMAKE_SCRIPT_MODE_FILE)
  set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${_ky_file}")
endif()

file(READ "${_ky_file}" _ky)
string(JSON KY_BRAND_NAME GET "${_ky}" products kyvault name)
string(JSON KY_BRAND_LAUNCHER_LABEL GET "${_ky}" products kyvault launcherLabel)
string(JSON KY_BRAND_OPERATOR_LINE GET "${_ky}" strings operatorLine)
string(JSON KY_BRAND_OPERATOR GET "${_ky}" operator)
if(KY_BRAND_OPERATOR STREQUAL "")
  # Self-hosted builds have no operator; AppStream still needs a developer name.
  string(JSON KY_BRAND_OPERATOR GET "${_ky}" technology)
endif()
# Ky has no legal block: the links are empty and the footer shows the line alone.
foreach(link eula privacy)
  string(TOUPPER ${link} _key)
  string(JSON KY_BRAND_${_key}_URL ERROR_VARIABLE _none GET "${_ky}" legal ${link})
  if(_none)
    set(KY_BRAND_${_key}_URL "")
  endif()
endforeach()
if(KY_BRAND_KROTRI)
  set(KY_BRAND_SIGN_IN "Signing in to a Krotri Account from Linux is not available yet. You can use a self-hosted server that works with this app, or open a demo vault with sample data.")
else()
  set(KY_BRAND_SIGN_IN "Sign in to a vault server that you or your organisation runs.")
endif()

set(_ky_flatpak "${CMAKE_CURRENT_LIST_DIR}/../flatpak")
function(ky_brand_configure out)
  foreach(f com.kysecurity.vault.desktop com.kysecurity.vault.metainfo.xml)
    configure_file("${_ky_flatpak}/${f}.in" "${out}/${f}" @ONLY)
  endforeach()
endfunction()
if(CMAKE_SCRIPT_MODE_FILE)
  ky_brand_configure("${KY_BRAND_OUT}")
endif()
