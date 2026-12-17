# The zsnet library as an ESP-IDF component: Zig code that `zig build` compiles into a static library, which the
# component links. The ESP-IDF provides the C library (newlib), the sockets (lwIP) and the VFS that the library calls,
# see src/sys/espidf.zig. Other projects can use it (and scion_quic) by adding this directory's parent to
# EXTRA_COMPONENT_DIRS.
#
# The library is the C API (include/scion), unless the project has a firmware written in Zig: the project sets the
# build property SCION_ZIG_APP to the root file of its Zig code before project(),
#
#   idf_build_set_property(SCION_ZIG_APP ${CMAKE_CURRENT_LIST_DIR}/main/main.zig)
#
# and the library is that program on the Zig API (the module zsnet, without the C API), compiled together with zsnet
# for the chip (zig build -Dapp, see build.zig). The program gets the configuration of the project as the module
# `sdkconfig` (sdkconfig_zig.cmake) and can import `simple_quic_client` (examples/simple_quic_client.zig). The ESP-IDF
# functions it calls come from the component that holds the root file (main) and its requirements: the library is
# linked before them.
set(SCION_ROOT ${CMAKE_CURRENT_LIST_DIR}/../../..)
get_filename_component(SCION_ROOT ${SCION_ROOT} ABSOLUTE)

include(${CMAKE_CURRENT_LIST_DIR}/zig.cmake)
include(${CMAKE_CURRENT_LIST_DIR}/sdkconfig_zig.cmake)

# scion_tls: the mbedTLS of ESP-IDF for an https endhost API, scion_crypto: hashes and ECDSA signatures with it
idf_component_register(INCLUDE_DIRS "${SCION_ROOT}/include"
        REQUIRES esp_libc lwip vfs esp_hw_support scion_tls scion_crypto)

# The early expansion of the build system, which only collects the requirements, cannot run the commands below
if (NOT CMAKE_BUILD_EARLY_EXPANSION)
    set(ZIG_ARGS "")
    set(ZIG_DEPENDS "")
    set(LIB_REQUIRES esp_libc lwip vfs esp_hw_support scion_tls scion_crypto)
    # CONFIG_CSNET_QUIC (components/scion_quic/Kconfig) puts the QUIC library into libscion.a
    if (CONFIG_CSNET_QUIC)
        list(APPEND ZIG_ARGS "-Dquic")
    endif ()

    idf_build_get_property(SCION_ZIG_APP SCION_ZIG_APP)
    if (SCION_ZIG_APP)
        idf_build_get_property(SDKCONFIG_JSON SDKCONFIG_JSON)
        set(SDKCONFIG_ZIG ${CMAKE_CURRENT_BINARY_DIR}/sdkconfig.zig)
        scion_sdkconfig_zig(${SDKCONFIG_JSON} ${SDKCONFIG_ZIG})
        get_filename_component(APP_DIR ${SCION_ZIG_APP} DIRECTORY)
        file(GLOB_RECURSE APP_SOURCES CONFIGURE_DEPENDS ${APP_DIR}/*.zig)
        list(APPEND ZIG_ARGS "-Dapp=${SCION_ZIG_APP}" "-Dsdkconfig=${SDKCONFIG_ZIG}")
        list(APPEND ZIG_DEPENDS ${APP_SOURCES} ${SDKCONFIG_ZIG} ${SCION_ROOT}/examples/simple_quic_client.zig)
        # The component of the app's directory
        idf_build_get_property(BUILD_COMPONENTS BUILD_COMPONENTS)
        foreach (component ${BUILD_COMPONENTS})
            idf_component_get_property(component_dir ${component} COMPONENT_DIR)
            if (component_dir STREQUAL APP_DIR)
                list(APPEND LIB_REQUIRES ${component})
            endif ()
        endforeach ()
    endif ()

    scion_zig_library(scion_zig scion "${ZIG_ARGS}" DEPENDS ${ZIG_DEPENDS})
    # REQUIRES makes the linker look for the C library, lwIP and the VFS (and the app's component) after the Zig
    # library, which uses them
    add_prebuilt_library(scion_zig_lib ${SCION_ZIG_LIB} REQUIRES ${LIB_REQUIRES})
    add_dependencies(scion_zig_lib scion_zig)
    target_link_libraries(${COMPONENT_LIB} INTERFACE scion_zig_lib)
endif ()
