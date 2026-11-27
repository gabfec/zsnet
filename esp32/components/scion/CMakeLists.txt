# The zsnet library as an ESP-IDF component: Zig code that `zig build` compiles into a static library, which the
# component links. The ESP-IDF provides the C library (newlib), the sockets (lwIP) and the VFS that the library calls,
# see src/sys/espidf.zig. Other projects can use it (and scion_quic) by adding this directory's parent to
# EXTRA_COMPONENT_DIRS.
set(SCION_ROOT ${CMAKE_CURRENT_LIST_DIR}/../../..)
get_filename_component(SCION_ROOT ${SCION_ROOT} ABSOLUTE)

include(${CMAKE_CURRENT_LIST_DIR}/zig.cmake)

idf_component_register(INCLUDE_DIRS "${SCION_ROOT}/include"
        REQUIRES esp_libc lwip vfs esp_hw_support)

# The early expansion of the build system, which only collects the requirements, cannot run the commands below
if (NOT CMAKE_BUILD_EARLY_EXPANSION)
    # CONFIG_CSNET_QUIC (components/scion_quic/Kconfig) puts the QUIC library into libscion.a
    if (CONFIG_CSNET_QUIC)
        scion_zig_library(scion_zig scion "-Dquic")
    else ()
        scion_zig_library(scion_zig scion "")
    endif ()
    # REQUIRES makes the linker look for the C library, lwIP and the VFS after the Zig library, which uses them
    add_prebuilt_library(scion_zig_lib ${SCION_ZIG_LIB} REQUIRES esp_libc lwip vfs esp_hw_support)
    add_dependencies(scion_zig_lib scion_zig)
    target_link_libraries(${COMPONENT_LIB} INTERFACE scion_zig_lib)
endif ()
