# Builds a library of zsnet with `zig build` for the chip of the ESP-IDF project.
#
#   scion_zig_library(<target> <library name> <extra zig build arguments> [DEPENDS <files>...])
#
# Sets SCION_ZIG_LIB to the path of the library. DEPENDS are the files besides the library's own (src/*.zig) that
# make it build again, the sources of the firmware's Zig code for example. The Zig target of the chip: Zig has no Xtensa backend in its
# releases, the chips with an Xtensa core (ESP32, ESP32-S2 and ESP32-S3) need the Zig fork kassane/zig-espressif-bootstrap (Espressif's LLVM)
# (https://github.com/kassane/zig-espressif-bootstrap), set with -DZIG_EXECUTABLE=/path/to/zig or found in the PATH.
function(scion_zig_library TARGET NAME EXTRA_ARGS)
    cmake_parse_arguments(ARG "" "" "DEPENDS" ${ARGN})
    set(SCION_ZIG_OS freestanding)
    if (IDF_TARGET STREQUAL "esp32c2" OR IDF_TARGET STREQUAL "esp32c3" OR IDF_TARGET STREQUAL "esp32c5"
            OR IDF_TARGET STREQUAL "esp32c6" OR IDF_TARGET STREQUAL "esp32h2" OR IDF_TARGET STREQUAL "esp32p4")
        set(SCION_ZIG_TARGET riscv32-${SCION_ZIG_OS})
    elseif (IDF_TARGET STREQUAL "esp32" OR IDF_TARGET STREQUAL "esp32s2" OR IDF_TARGET STREQUAL "esp32s3")
        set(SCION_ZIG_TARGET xtensa-${SCION_ZIG_OS})
    else ()
        message(FATAL_ERROR "No Zig target is known for the chip ${IDF_TARGET}")
    endif ()
    # The cpu models of Zig are named like the chips
    set(SCION_ZIG_CPU ${IDF_TARGET})

    set(ZIG_EXECUTABLE "" CACHE FILEPATH "the zig compiler (the Xtensa fork kassane/zig-espressif-bootstrap for the Xtensa chips)")
    if (ZIG_EXECUTABLE)
        set(SCION_ZIG ${ZIG_EXECUTABLE})
    else ()
        find_program(SCION_ZIG zig REQUIRED)
    endif ()

    set(SCION_ZIG_OPTIMIZE small CACHE STRING "optimize mode of the Zig library: debug, safe, fast or small")
    set(OUT ${CMAKE_CURRENT_BINARY_DIR}/zig-out)
    set(LIB ${OUT}/lib/lib${NAME}.a)
    file(GLOB_RECURSE SOURCES CONFIGURE_DEPENDS ${SCION_ROOT}/src/*.zig)

    # Single threaded, like build.zig: the `freestanding` target makes the library use the ESP-IDF backend of
    # src/sys.zig and leaves out the bootstrapper.
    add_custom_command(
            OUTPUT ${LIB}
            COMMAND ${SCION_ZIG} build -Dtarget=${SCION_ZIG_TARGET} -Dcpu=${SCION_ZIG_CPU} -Doptimize=${SCION_ZIG_OPTIMIZE}
            ${EXTRA_ARGS} --prefix ${OUT} --cache-dir ${CMAKE_CURRENT_BINARY_DIR}/zig-cache
            DEPENDS ${SOURCES} ${ARG_DEPENDS} ${SCION_ROOT}/build.zig ${SCION_ROOT}/build.zig.zon ${SCION_ROOT}/tools/xtensa_ir.zig
            WORKING_DIRECTORY ${SCION_ROOT}
            COMMENT "Building the Zig library lib${NAME}.a for ${SCION_ZIG_TARGET} (${SCION_ZIG_CPU}) with zig build"
            VERBATIM
    )
    add_custom_target(${TARGET} DEPENDS ${LIB})
    set(SCION_ZIG_LIB ${LIB} PARENT_SCOPE)
endfunction()
