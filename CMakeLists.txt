cmake_minimum_required(VERSION 3.22)
project(zsnet C)

include(CTest)

option(BUILD_LIB "build the Zig library" ON)
option(BUILD_CMD "build command line tools" ON)
option(BUILD_TESTS "build tests (the Zig unit tests and the C end-to-end tests)" OFF)
option(BUILD_EXAMPLES "build the C examples" OFF)
option(BUILD_QUIC "build the QUIC library scion_quic (plain Zig, see src/quic)" OFF)
option(BUILD_BENCHMARKS "build the benchmarks (needs a C++ compiler)" OFF)

# The Zig compiler: -DZIG_EXECUTABLE=/path/to/zig, or the one in the PATH
set(ZIG_EXECUTABLE "" CACHE FILEPATH "the zig compiler (0.17 or newer)")

# Copy topology file
if (EXISTS "${CMAKE_SOURCE_DIR}/topology/topology.json")
    configure_file(topology/topology.json ${CMAKE_CURRENT_BINARY_DIR}/topology/topology.json COPYONLY)
else ()
    configure_file(topology/topology.default.json ${CMAKE_CURRENT_BINARY_DIR}/topology/topology.json COPYONLY)
endif ()

set(CMAKE_C_STANDARD 11)
set(ALLOW_DUPLICATE_CUSTOM_TARGETS TRUE)
set(BUILD_TESTING ${BUILD_TESTS})

# The dependencies of the examples that use make would otherwise be built with one job.
cmake_host_system_information(RESULT JOBS QUERY NUMBER_OF_LOGICAL_CORES)

# ExternalProject does not pass the compiler launchers (for example ccache) on to the dependencies.
include(ExternalProject)
set(DEPENDENCY_LAUNCHER_ARGS -DCMAKE_C_COMPILER_LAUNCHER=${CMAKE_C_COMPILER_LAUNCHER}
        -DCMAKE_CXX_COMPILER_LAUNCHER=${CMAKE_CXX_COMPILER_LAUNCHER})

# The same goes for the dependencies that use configure scripts and make, which take the compiler from CC.
if (CMAKE_C_COMPILER_LAUNCHER)
    string(JOIN " " DEPENDENCY_CC ${CMAKE_C_COMPILER_LAUNCHER} ${CMAKE_C_COMPILER})
    set(DEPENDENCY_ENV ${CMAKE_COMMAND} -E env "CC=${DEPENDENCY_CC}")
endif ()

# ---------------------------------------------------------------------------------------------------------------------
# The library: built by `zig build`, imported as the CMake target `scion`, exactly like csnet's `scion` target.
# ---------------------------------------------------------------------------------------------------------------------
if (BUILD_LIB OR BUILD_CMD OR BUILD_TESTS OR BUILD_EXAMPLES OR BUILD_BENCHMARKS)
    if (ZIG_EXECUTABLE)
        set(ZIG ${ZIG_EXECUTABLE})
    else ()
        find_program(ZIG zig REQUIRED)
    endif ()

    # Optimization: the default is the one for small programs. Debug and RelWithDebInfo keep the debug info.
    if (CMAKE_BUILD_TYPE STREQUAL "Debug")
        set(ZIG_BUILD_ARGS -Doptimize=debug)
    elseif (CMAKE_BUILD_TYPE STREQUAL "RelWithDebInfo")
        set(ZIG_BUILD_ARGS -Doptimize=safe -Dstrip=false)
    elseif (CMAKE_BUILD_TYPE STREQUAL "Release")
        set(ZIG_BUILD_ARGS -Doptimize=fast)
    else ()
        set(ZIG_BUILD_ARGS -Doptimize=small)
    endif ()
    if (BUILD_QUIC)
        list(APPEND ZIG_BUILD_ARGS -Dquic)
    endif ()

    set(ZIG_OUT_DIR ${CMAKE_CURRENT_BINARY_DIR}/zig-out)
    set(ZIG_CACHE_DIR ${CMAKE_CURRENT_BINARY_DIR}/zig-cache)
    set(SCION_LIB_FILE ${ZIG_OUT_DIR}/lib/libscion.a)

    file(GLOB_RECURSE SCION_ZIG_SOURCES CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/src/*.zig)
    set(ZIG_OUTPUTS ${SCION_LIB_FILE})
    add_custom_command(
            OUTPUT ${ZIG_OUTPUTS}
            COMMAND ${ZIG} build ${ZIG_BUILD_ARGS} --prefix ${ZIG_OUT_DIR} --cache-dir ${ZIG_CACHE_DIR}
            DEPENDS ${SCION_ZIG_SOURCES} ${CMAKE_CURRENT_SOURCE_DIR}/build.zig ${CMAKE_CURRENT_SOURCE_DIR}/build.zig.zon
            WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
            COMMENT "Building the Zig library libscion.a with zig build"
            VERBATIM
    )
    add_custom_target(scion_zig ALL DEPENDS ${ZIG_OUTPUTS})

    add_library(scion STATIC IMPORTED GLOBAL)
    set_target_properties(scion PROPERTIES IMPORTED_LOCATION ${SCION_LIB_FILE})
    add_dependencies(scion scion_zig)
    # public headers
    target_include_directories(scion INTERFACE ${CMAKE_CURRENT_SOURCE_DIR}/include)
    # the DNS resolver of the C library (the bootstrapper)
    target_link_libraries(scion INTERFACE resolv)
    if (APPLE)
        target_link_options(scion INTERFACE -Wl,-dead_strip)
    else ()
        # the library has a section per function: drop what a program does not use
        target_link_options(scion INTERFACE -Wl,--gc-sections)
    endif ()

    # The QUIC library, the target scion_quic like in csnet: with -DBUILD_QUIC=ON it is part of libscion.a (zig build
    # -Dquic), so that it shares the cryptography with the library
    if (BUILD_QUIC)
        add_library(scion_quic INTERFACE)
        target_link_libraries(scion_quic INTERFACE scion)
    endif ()

    # install library with public headers
    install(FILES ${SCION_LIB_FILE} DESTINATION lib)
    install(DIRECTORY include/scion DESTINATION include)
endif ()

if (BUILD_CMD OR BUILD_TESTING)
    add_subdirectory(cmd)
endif ()

if (BUILD_EXAMPLES)
    add_subdirectory(examples)
endif ()

if (BUILD_TESTING)
    # The unit tests are Zig tests: they are part of the library.
    add_test(NAME unit_tests
            COMMAND ${ZIG} build test --cache-dir ${ZIG_CACHE_DIR}
            WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
    set_tests_properties(unit_tests PROPERTIES LABELS "unit")

    add_subdirectory(tests/e2e)
    if (BUILD_QUIC)
        add_subdirectory(tests/quic)
    endif ()
endif ()

if (BUILD_BENCHMARKS)
    add_subdirectory(benchmarks)
endif ()
