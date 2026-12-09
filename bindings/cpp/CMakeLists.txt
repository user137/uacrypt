cmake_minimum_required(VERSION 3.16)
project(dstu_core_cpp CXX)

# Header-only wrapper (T-53, docs/bindings-strategy.md) over crates/dstu-core-capi's C ABI
# (T-158). Consumes a prebuilt dstu-core-capi build - run `cargo xtask capi` first (D-158 point 3:
# no CMake FetchContent for the Rust side, no equivalent tooling exists for this project to depend
# on).

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(NOT DEFINED DSTU_CORE_CAPI_DIR)
  set(DSTU_CORE_CAPI_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../crates/dstu-core-capi")
endif()
if(NOT DEFINED DSTU_CORE_TARGET_DIR)
  set(DSTU_CORE_TARGET_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../target/release")
endif()

add_library(dstu_core_cpp INTERFACE)
target_include_directories(dstu_core_cpp INTERFACE
  "${CMAKE_CURRENT_SOURCE_DIR}/include"
  "${DSTU_CORE_CAPI_DIR}/include"
)
target_compile_features(dstu_core_cpp INTERFACE cxx_std_17)

# dstu-core-capi's cdylib - matches c-tests/test_capi.c's own choice (linked via xtask, D-158),
# not the staticlib bindings/go links: this crate's own C consumer already proves the cdylib is
# the simpler, sufficient artifact to build against.
add_library(dstu_core_capi_shared SHARED IMPORTED)
if(WIN32)
  if(MSVC)
    set_target_properties(dstu_core_capi_shared PROPERTIES
      IMPORTED_LOCATION "${DSTU_CORE_TARGET_DIR}/dstu_core_capi.dll"
      IMPORTED_IMPLIB "${DSTU_CORE_TARGET_DIR}/dstu_core_capi.dll.lib"
    )
  else()
    set_target_properties(dstu_core_capi_shared PROPERTIES
      IMPORTED_LOCATION "${DSTU_CORE_TARGET_DIR}/dstu_core_capi.dll"
      IMPORTED_IMPLIB "${DSTU_CORE_TARGET_DIR}/libdstu_core_capi.dll.a"
    )
  endif()
elseif(APPLE)
  set_target_properties(dstu_core_capi_shared PROPERTIES
    IMPORTED_LOCATION "${DSTU_CORE_TARGET_DIR}/libdstu_core_capi.dylib"
  )
else()
  set_target_properties(dstu_core_capi_shared PROPERTIES
    IMPORTED_LOCATION "${DSTU_CORE_TARGET_DIR}/libdstu_core_capi.so"
  )
endif()

option(DSTU_CORE_CPP_BUILD_TESTS "Build the dstu-core C++ binding's own test suite" ON)
option(DSTU_CORE_CPP_BUILD_EXAMPLES "Build the dstu-core C++ binding's own examples" ON)
# T-336: OFF by default so a consumer's compiler never turns a new warning into a broken build;
# `cargo xtask cpp` (and so CI) turns it ON for this binding's own tests and examples.
option(DSTU_CORE_CPP_WARNINGS_AS_ERRORS "Treat warnings in the binding's own tests and examples as errors" OFF)

# Copies the shared library next to a target's own output directory so the OS loader finds it
# without a PATH/LD_LIBRARY_PATH change - same convention xtask's own capi_run_c_program uses for
# the C test harness.
function(dstu_core_cpp_copy_shared_lib target)
  add_custom_command(TARGET ${target} POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
      "$<TARGET_FILE:dstu_core_capi_shared>"
      "$<TARGET_FILE_DIR:${target}>"
  )
endfunction()

if(WIN32)
  set(DSTU_UACRYPT_EXE "${DSTU_CORE_TARGET_DIR}/uacrypt.exe")
else()
  set(DSTU_UACRYPT_EXE "${DSTU_CORE_TARGET_DIR}/uacrypt")
endif()

# PRIVATE, on the test/example executables only - never on the dstu_core_cpp INTERFACE library
# itself, which must not impose its own warning flags on a downstream consumer's build. Matches
# xtask's own capi_compile_unixlike (-Wall)/capi_compile_msvc (/W3) posture for the plain-C harness.
function(dstu_core_cpp_warnings target)
  if(MSVC)
    target_compile_options(${target} PRIVATE /W3)
  else()
    target_compile_options(${target} PRIVATE -Wall -Wextra)
  endif()
  if(DSTU_CORE_CPP_WARNINGS_AS_ERRORS)
    if(MSVC)
      target_compile_options(${target} PRIVATE /WX)
    else()
      target_compile_options(${target} PRIVATE -Werror)
    endif()
  endif()
endfunction()

if(DSTU_CORE_CPP_BUILD_TESTS)
  enable_testing()
  add_executable(dstu_core_cpp_tests tests/test_dstu.cpp)
  target_link_libraries(dstu_core_cpp_tests PRIVATE dstu_core_cpp dstu_core_capi_shared)
  target_compile_definitions(dstu_core_cpp_tests PRIVATE DSTU_UACRYPT_EXE="${DSTU_UACRYPT_EXE}"
    DSTU_SECRETSTREAM_VECTORS="${CMAKE_CURRENT_SOURCE_DIR}/../../crates/dstu-core/tests/vectors/secretstream-file/v2.json"
    DSTU_PWHASH_VERIFY_VECTORS="${CMAKE_CURRENT_SOURCE_DIR}/../../crates/dstu-core/tests/vectors/pwhash/verify.json"
    DSTU_BOX_V3_VECTORS="${CMAKE_CURRENT_SOURCE_DIR}/../../crates/dstu-core/tests/vectors/box/v3.json"
    DSTU_BOX_LEGACY_VECTORS="${CMAKE_CURRENT_SOURCE_DIR}/../../crates/dstu-core/tests/vectors/box/legacy_v2.json"
    DSTU_PASSPHRASE_FILE_VECTORS="${CMAKE_CURRENT_SOURCE_DIR}/../../crates/dstu-core/tests/vectors/pwhash/passphrase_file.json"
    DSTU_DERIVE_KEY_VECTORS="${CMAKE_CURRENT_SOURCE_DIR}/../../crates/dstu-core/tests/vectors/pwhash/derive_key.json"
    DSTU_CLASSICAL_SECURITY_BITS_VECTOR="${CMAKE_CURRENT_SOURCE_DIR}/../../crates/dstu-core/tests/vectors/classical_security_bits.json")
  dstu_core_cpp_warnings(dstu_core_cpp_tests)
  dstu_core_cpp_copy_shared_lib(dstu_core_cpp_tests)
  add_test(NAME dstu_core_cpp_tests COMMAND dstu_core_cpp_tests)

  # T-334: deprecation of the m=163 API, checked both ways. The negative check is part of the
  # normal build; the positive one is built only by its ctest, which looks for the message.
  if(MSVC)
    set(DSTU_DEPRECATION_AS_ERROR /we4996)
  else()
    set(DSTU_DEPRECATION_AS_ERROR -Werror=deprecated-declarations)
  endif()
  add_library(dstu_core_cpp_no_deprecation_check OBJECT tests/no_deprecation_check.cpp)
  target_link_libraries(dstu_core_cpp_no_deprecation_check PRIVATE dstu_core_cpp)
  target_compile_options(dstu_core_cpp_no_deprecation_check PRIVATE ${DSTU_DEPRECATION_AS_ERROR})
  add_library(dstu_core_cpp_deprecation_positive_check OBJECT EXCLUDE_FROM_ALL tests/deprecation_positive_check.cpp)
  target_link_libraries(dstu_core_cpp_deprecation_positive_check PRIVATE dstu_core_cpp)
  target_compile_options(dstu_core_cpp_deprecation_positive_check PRIVATE ${DSTU_DEPRECATION_AS_ERROR})
  add_test(NAME dstu_core_cpp_m163_is_deprecated
    COMMAND ${CMAKE_COMMAND} --build ${CMAKE_BINARY_DIR} --target dstu_core_cpp_deprecation_positive_check --config $<CONFIG>)
  set_tests_properties(dstu_core_cpp_m163_is_deprecated PROPERTIES
    PASS_REGULAR_EXPRESSION "m=163 gives about 80-bit security")
  # T-335: the names the shared API spec replaced stay [[deprecated]] for one release.
  add_library(dstu_core_cpp_old_names_deprecation_check OBJECT EXCLUDE_FROM_ALL tests/old_names_deprecation_check.cpp)
  target_link_libraries(dstu_core_cpp_old_names_deprecation_check PRIVATE dstu_core_cpp)
  target_compile_options(dstu_core_cpp_old_names_deprecation_check PRIVATE ${DSTU_DEPRECATION_AS_ERROR})
  add_test(NAME dstu_core_cpp_old_names_are_deprecated
    COMMAND ${CMAKE_COMMAND} --build ${CMAKE_BINARY_DIR} --target dstu_core_cpp_old_names_deprecation_check --config $<CONFIG>)
  set_tests_properties(dstu_core_cpp_old_names_are_deprecated PROPERTIES
    PASS_REGULAR_EXPRESSION "removed in the next release")

  # T-335/D-276: the shared API spec (operations, constants, behavior cases).
  add_executable(dstu_core_cpp_api_spec tests/test_api_spec.cpp)
  target_link_libraries(dstu_core_cpp_api_spec PRIVATE dstu_core_cpp dstu_core_capi_shared)
  target_compile_definitions(dstu_core_cpp_api_spec PRIVATE
    DSTU_API_OPERATIONS="${CMAKE_CURRENT_SOURCE_DIR}/../../crates/dstu-core/tests/vectors/api/operations.json"
    DSTU_API_BEHAVIOR="${CMAKE_CURRENT_SOURCE_DIR}/../../crates/dstu-core/tests/vectors/api/behavior.json")
  dstu_core_cpp_warnings(dstu_core_cpp_api_spec)
  dstu_core_cpp_copy_shared_lib(dstu_core_cpp_api_spec)
  add_test(NAME dstu_core_cpp_api_spec COMMAND dstu_core_cpp_api_spec)
endif()

if(DSTU_CORE_CPP_BUILD_EXAMPLES)
  foreach(example_name secretbox box box384 box512 secretstream_file sign sign257 password_hashing misc)
    add_executable(dstu_core_cpp_example_${example_name} examples/${example_name}.cpp)
    target_link_libraries(dstu_core_cpp_example_${example_name} PRIVATE dstu_core_cpp dstu_core_capi_shared)
    dstu_core_cpp_warnings(dstu_core_cpp_example_${example_name})
    dstu_core_cpp_copy_shared_lib(dstu_core_cpp_example_${example_name})
  endforeach()
endif()
