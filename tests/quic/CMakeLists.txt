# The QUIC test server of csnet's tests (quic_test_server.c and quic_test_tls_picotls.c, unchanged), which the Zig
# tests of the QUIC library (src/quic/quic_tests.zig) connect to: ngtcp2 with picotls and mbedTLS 4.1, at the versions
# of csnet. They are test-only dependencies, the QUIC library itself is plain Zig.
#
#   -DQUIC_TEST_MBEDTLS_DIR=<dir>   an installation of mbedTLS 4.1 (lib/ and include/) instead of building it, for
#                                   example the lib/dependencies directory of a csnet build
#   -DFETCHCONTENT_SOURCE_DIR_NGTCP2_SRC=<dir> -DFETCHCONTENT_SOURCE_DIR_PICOTLS_SRC=<dir>   sources that are there

include(FetchContent)
set(CMAKE_MODULE_PATH "${PROJECT_SOURCE_DIR}/cmake" ${CMAKE_MODULE_PATH})

set(QUIC_TEST_MBEDTLS_DIR "" CACHE PATH "an installation of mbedTLS 4.1 for the QUIC test server")
if (QUIC_TEST_MBEDTLS_DIR)
    set(MBEDTLS_DIR ${QUIC_TEST_MBEDTLS_DIR})
    add_custom_target(quic_test_mbedtls)
else ()
    set(MBEDTLS_DIR ${CMAKE_CURRENT_BINARY_DIR}/mbedtls)
    ExternalProject_Add(
            quic_test_mbedtls
            URL https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-4.1.0/mbedtls-4.1.0.tar.bz2
            URL_HASH SHA256=377a09cf8eb81b5fb2707045e5522d5489d3309fed5006c9874e60558fc81d10
            DOWNLOAD_NO_PROGRESS TRUE
            DOWNLOAD_EXTRACT_TIMESTAMP TRUE
            CMAKE_ARGS -DCMAKE_INSTALL_PREFIX=${MBEDTLS_DIR} -DCMAKE_BUILD_TYPE=Release -DENABLE_PROGRAMS=OFF
            -DENABLE_TESTING=OFF -DMBEDTLS_FATAL_WARNINGS=OFF -DCMAKE_POSITION_INDEPENDENT_CODE=ON
            BUILD_BYPRODUCTS ${MBEDTLS_DIR}/lib/libmbedtls.a ${MBEDTLS_DIR}/lib/libmbedx509.a
            ${MBEDTLS_DIR}/lib/libtfpsacrypto.a
    )
endif ()
set(MBEDTLS_LIBS ${MBEDTLS_DIR}/lib/libmbedtls.a ${MBEDTLS_DIR}/lib/libmbedx509.a ${MBEDTLS_DIR}/lib/libtfpsacrypto.a)

# ngtcp2 is compiled from its sources (see cmake/Ngtcp2Sources.cmake)
FetchContent_Declare(ngtcp2_src
        GIT_REPOSITORY https://github.com/ngtcp2/ngtcp2.git
        GIT_TAG v1.12.0
        GIT_SHALLOW TRUE
        SOURCE_SUBDIR no-cmake)
FetchContent_MakeAvailable(ngtcp2_src)
include(Ngtcp2Sources)
scion_ngtcp2_sources(${ngtcp2_src_SOURCE_DIR} picotls ${CMAKE_CURRENT_BINARY_DIR}/ngtcp2_gen)

FetchContent_Declare(picotls_src
        GIT_REPOSITORY https://github.com/h2o/picotls.git
        GIT_TAG 0729692aa977ad8bfcca21884915cb3d22a1d285 # no releases, the commit of csnet (2026-11-04)
        # picotls passes SIZE_MAX as AEAD output size, which fails with mbedTLS >= 3.6
        PATCH_COMMAND sh -c "git apply --reverse --check ${CMAKE_CURRENT_SOURCE_DIR}/patches/picotls-mbedtls-aead-output-size.patch 2>/dev/null || git apply ${CMAKE_CURRENT_SOURCE_DIR}/patches/picotls-mbedtls-aead-output-size.patch"
        SOURCE_SUBDIR no-cmake)
FetchContent_MakeAvailable(picotls_src)
set(PICOTLS_SOURCES ${picotls_src_SOURCE_DIR}/lib/picotls.c ${picotls_src_SOURCE_DIR}/lib/hpke.c
        ${picotls_src_SOURCE_DIR}/lib/mbedtls.c ${picotls_src_SOURCE_DIR}/lib/pembase64.c)

add_library(quic_test_peer STATIC quic_test_peer.c quic_test_server.c quic_test_tls_picotls.c ${NGTCP2_SOURCES}
        ${PICOTLS_SOURCES})
add_dependencies(quic_test_peer quic_test_mbedtls)
set_source_files_properties(${NGTCP2_SOURCES} ${PICOTLS_SOURCES} PROPERTIES COMPILE_OPTIONS -w)
target_compile_definitions(quic_test_peer PRIVATE ${NGTCP2_DEFINITIONS}
        QUIC_TEST_DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/../testdata/tls")
# The shims of csnet (lib/quic/compat), searched first: ngtcp2's picotls backend uses the OpenSSL binding of picotls,
# compat/picotls/openssl.h maps it to mbedTLS; mbedTLS 4 moved/removed two headers that picotls/lib/mbedtls.c includes.
target_include_directories(quic_test_peer BEFORE PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/compat
        ${CMAKE_CURRENT_SOURCE_DIR}/compat/mbedtls4)
target_include_directories(quic_test_peer PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/cmocka ${PROJECT_SOURCE_DIR}/include
        ${NGTCP2_INCLUDE_DIRS} ${picotls_src_SOURCE_DIR}/include ${MBEDTLS_DIR}/include)
set_source_files_properties(${picotls_src_SOURCE_DIR}/lib/mbedtls.c PROPERTIES
        COMPILE_DEFINITIONS MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS)

# The tests: `zig build test-quic` with the server and mbedTLS
set(QUIC_TEST_LIB_ARGS -Dquic-test-libs=$<TARGET_FILE:quic_test_peer>)
foreach (lib ${MBEDTLS_LIBS})
    list(APPEND QUIC_TEST_LIB_ARGS -Dquic-test-libs=${lib})
endforeach ()
add_test(NAME quic_tests
        COMMAND ${ZIG} build test-quic --cache-dir ${ZIG_CACHE_DIR} ${QUIC_TEST_LIB_ARGS}
        WORKING_DIRECTORY ${PROJECT_SOURCE_DIR})
set_tests_properties(quic_tests PROPERTIES LABELS "unit")
# ctest does not build: the server is built with the other targets
add_custom_target(quic_test_peer_all ALL DEPENDS quic_test_peer)
