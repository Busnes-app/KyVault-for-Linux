# The core has its own tests: `cd core && cargo test --locked`.
find_package(Qt6 REQUIRED COMPONENTS Test QuickTest)
function(kv_test name)
  add_executable(${name} app/${name}.cpp)
  target_link_libraries(${name} PRIVATE kyvaultapp Qt6::Test KF6::I18n)
  target_compile_definitions(${name} PRIVATE KY_BRAND_DIR="${CMAKE_SOURCE_DIR}/packaging/brand")
  kv_add(${name} ${name} ${ARGN})
endfunction()
function(kv_add name target)
  add_test(NAME ${name} COMMAND ${target} ${ARGN})
  # Own D-Bus and data folders: no test may reach the desktop's keyring, clipboard or settings.
  set_tests_properties(${name} PROPERTIES TIMEOUT 120 ENVIRONMENT
    "QT_QPA_PLATFORM=offscreen;QT_QUICK_BACKEND=software;LC_ALL=C.UTF-8;DBUS_SESSION_BUS_ADDRESS=unix:path=/nonexistent;XDG_CONFIG_HOME=${CMAKE_BINARY_DIR}/test-home;XDG_DATA_HOME=${CMAKE_BINARY_DIR}/test-home;XDG_CACHE_HOME=${CMAKE_BINARY_DIR}/test-home/${name}")
endfunction()
kv_test(ThemeTest)
kv_test(IdentityTest)
kv_test(GuardTest)
kv_test(ControllerTest)
kv_test(UiTest editingWorks focusedFieldStaysVisible lockWipesTheScreen themesFollowTheBuild krotriAddressLocksTheForm
  anEntryTheKeyringKeepsIsNamed whatDidNotWorkIsSaid
  nothingOfAnAccountSurvives typedPasswordGoesWithALock anEditMeetsANewerVersion aDeleteQuestionDoesNotOutliveAChange
  aProtectedItemShowsNothingUntilThePasswordAndCanThenBeEdited)
kv_add(UiTest-cache UiTest noScreenIsKeptForTheNextVersion)
# One ctest entry per window size, so they run side by side.
foreach(row 1280x800-light 1280x800-dark 360x720-light 360x720-dark 720x360-light 800x1280-dark)
  kv_add(UiTest-${row} UiTest everyScreen:${row})
endforeach()
kv_test(KeyringTest) # skipped unless scripts/test-keyring.sh gives it a private bus
set_tests_properties(KeyringTest PROPERTIES SKIP_RETURN_CODE 77)
kv_test(LiveTest) # needs KY_TEST_SERVER, see scripts/test-server.sh
set_tests_properties(LiveTest PROPERTIES SKIP_RETURN_CODE 77)
# A finished package is refused when anything in it is the other app's. With this build's program as the right one.
find_program(PYTHON3 python3 REQUIRED)
add_test(NAME BundleCheck COMMAND ${PYTHON3} -B ${CMAKE_CURRENT_SOURCE_DIR}/check_bundle_test.py $<TARGET_FILE:kyvault> ${KY_BRAND}
  $<$<BOOL:${KYVAULT_LOOPBACK_TEST}>:loopback-test>)
add_test(NAME BuildScript COMMAND ${PYTHON3} -B ${CMAKE_CURRENT_SOURCE_DIR}/build_script_test.py ${CMAKE_BINARY_DIR}/build-script)
add_test(NAME BrandIdentity COMMAND ${CMAKE_COMMAND} -DSRC=${CMAKE_SOURCE_DIR} -DOUT=${CMAKE_BINARY_DIR}/brand-check
  -DVERSION=${PROJECT_VERSION} -DBUILD=${CMAKE_BINARY_DIR} -DBRAND=${KY_BRAND} -P ${CMAKE_CURRENT_SOURCE_DIR}/BrandIdentity.cmake)
