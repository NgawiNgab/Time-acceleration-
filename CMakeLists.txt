cmake_minimum_required(VERSION 3.22)

project(time_acceleration LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

# ---- LeviLauncher package identity -----------------------------------------
set(MOD_ID "TimeAcceleration" CACHE STRING "LeviLauncher mod package directory name")
set(MOD_NAME "Time Accelerator" CACHE STRING "LeviLauncher mod display name")
set(MOD_AUTHOR "NgawiNgab" CACHE STRING "LeviLauncher mod author")
set(MOD_VERSION "1.0.0" CACHE STRING "LeviLauncher mod version")
set(MOD_LIBRARY_NAME "TimeAcceleration" CACHE STRING
    "Native library name without lib prefix or .so suffix")
# Cross-version: 1.26.6x wildcard (launcher treats the list as informational;
# BedrockTools ships the same form, and neither 1.26.60.x nor 1.26.62.x is
# locked out). Runtime resolution is dynamic (dlsym + AOB), not version-pinned.
set(MOD_MINECRAFT_VERSIONS "[\"1.26.6X.X\"]" CACHE STRING
    "Raw JSON array for manifest minecraft_versions")
set(MOD_ICON "" CACHE STRING "Optional package-relative icon path, such as icon.png")

# ---- dependencies (vendored — no network FetchContent) ----------------------
# third_party/fmt            fmt (header-only; FMT_HEADER_ONLY)
# third_party/nlohmann       nlohmann/json.hpp (single header)
# third_party/preloader      pl SDK headers (preloader-android subset, ll:: ABI)
# third_party/android        android/log.h stub (host/CI builds)
# third_party/jni.h          JNI stub (host/CI builds)
add_library(preloader_sdk_headers INTERFACE)
target_include_directories(preloader_sdk_headers INTERFACE
    "${CMAKE_CURRENT_SOURCE_DIR}/third_party/preloader/include"
    "${CMAKE_CURRENT_SOURCE_DIR}/third_party"
)
add_library(nlohmann_json INTERFACE)
target_include_directories(nlohmann_json INTERFACE "${CMAKE_CURRENT_SOURCE_DIR}/third_party")

# ---- native mod library -----------------------------------------------------
if(ANDROID)
    add_library(${MOD_LIBRARY_NAME} SHARED
        src/main.cpp
        src/tac/TimeAccelerationMod.cpp
        src/tac/AcceleratorConfig.cpp
        src/tac/re/Signatures.cpp
        src/tac/re/Resolver.cpp
        src/tac/re/GameAccess.cpp
        src/tac/re/Hooks.cpp
    )
    set_target_properties(${MOD_LIBRARY_NAME} PROPERTIES
        OUTPUT_NAME "${MOD_LIBRARY_NAME}"
    )
    # Scaffold flags: -O2, hidden visibility, 16 KB ELF page alignment.
    target_compile_options(${MOD_LIBRARY_NAME} PRIVATE
        -O2
        -fno-strict-aliasing
        -fvisibility=hidden
        -fvisibility-inlines-hidden
    )
    target_compile_definitions(${MOD_LIBRARY_NAME} PRIVATE FMT_HEADER_ONLY=1)
    target_link_options(${MOD_LIBRARY_NAME} PRIVATE
        "-Wl,-z,max-page-size=16384"
    )
    target_link_libraries(${MOD_LIBRARY_NAME} PRIVATE
        log
        nlohmann_json
        preloader_sdk_headers
    )
    if(TARGET preloader)
        # Preloader SDK built as part of this tree (Levi_LINK_PRELOADER flow).
        target_link_libraries(${MOD_LIBRARY_NAME} PRIVATE preloader)
    else()
        # SDK symbols are resolved at runtime by the launcher when the
        # preloader target is not linked directly.
        target_link_options(${MOD_LIBRARY_NAME} PRIVATE
            "-Wl,--unresolved-symbols=ignore-all"
        )
    endif()

    if(NOT CMAKE_STRIP)
        message(FATAL_ERROR "CMAKE_STRIP is required to strip the generated library.")
    endif()
    add_custom_command(TARGET ${MOD_LIBRARY_NAME} POST_BUILD
        COMMAND "${CMAKE_STRIP}" --strip-unneeded "$<TARGET_FILE:${MOD_LIBRARY_NAME}>"
        COMMENT "Stripping symbols from $<TARGET_FILE_NAME:${MOD_LIBRARY_NAME}>"
        VERBATIM
    )
else()
    # Host/CI build compiles the pure engine + config + pattern-parsing
    # sources for the unit tests (no Android game bindings).
    add_library(tac_host STATIC
        src/tac/AcceleratorConfig.cpp
        src/tac/re/Signatures.cpp
    )
    target_include_directories(tac_host PUBLIC
        src include "${CMAKE_CURRENT_SOURCE_DIR}/third_party"
    )
    target_compile_definitions(tac_host PUBLIC FMT_HEADER_ONLY=1)
    target_compile_options(tac_host PRIVATE -O2 -fno-strict-aliasing)
endif()

# ---- host unit tests (ASan/UBSan) -------------------------------------------
if(NOT ANDROID)
    enable_testing()
    add_executable(test_accelerator_core
        tests/test_accelerator_core.cpp
    )
    target_include_directories(test_accelerator_core PRIVATE
        src include "${CMAKE_CURRENT_SOURCE_DIR}/third_party"
        "${CMAKE_CURRENT_SOURCE_DIR}/third_party/preloader/include"
    )
    target_compile_definitions(test_accelerator_core PRIVATE FMT_HEADER_ONLY=1)
    target_compile_options(test_accelerator_core PRIVATE
        -g -fsanitize=address,undefined -fno-omit-frame-pointer
    )
    target_link_options(test_accelerator_core PRIVATE -fsanitize=address,undefined)
    add_test(NAME accelerator_core COMMAND test_accelerator_core)

    add_custom_target(run_tests
        COMMAND "$<TARGET_FILE:test_accelerator_core>"
        DEPENDS test_accelerator_core
        COMMENT "Running host unit tests (ASan/UBSan)"
        VERBATIM
    )
endif()

# ---- manifest + levipack packaging ------------------------------------------
configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/manifest.json.in"
    "${CMAKE_CURRENT_BINARY_DIR}/manifest.json"
    @ONLY
)

if(ANDROID)
    set(LEVI_PACKAGE_ROOT "${CMAKE_CURRENT_BINARY_DIR}/package")
    set(LEVI_PACKAGE_MOD_DIR "${LEVI_PACKAGE_ROOT}/${MOD_ID}")
    set(LEVI_PACKAGE_FILE
        "${CMAKE_CURRENT_BINARY_DIR}/${MOD_ID}-${MOD_VERSION}.levipack")

    add_custom_target(levi_package
        COMMAND "${CMAKE_COMMAND}" -E rm -rf "${LEVI_PACKAGE_ROOT}"
        COMMAND "${CMAKE_COMMAND}" -E make_directory "${LEVI_PACKAGE_MOD_DIR}"
        COMMAND "${CMAKE_COMMAND}" -E copy
                "$<TARGET_FILE:${MOD_LIBRARY_NAME}>"
                "${LEVI_PACKAGE_MOD_DIR}/lib${MOD_LIBRARY_NAME}.so"
        COMMAND "${CMAKE_COMMAND}" -E copy
                "${CMAKE_CURRENT_BINARY_DIR}/manifest.json"
                "${LEVI_PACKAGE_MOD_DIR}/manifest.json"
        COMMAND "${CMAKE_COMMAND}" -E chdir "${LEVI_PACKAGE_ROOT}"
                "${CMAKE_COMMAND}" -E tar "cf" "${LEVI_PACKAGE_FILE}"
                --format=zip "${MOD_ID}"
        WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
        DEPENDS ${MOD_LIBRARY_NAME}
        COMMENT "Packaging ${MOD_ID} for LeviLauncher"
        VERBATIM
    )
endif()
