# The benchmarks use Google Benchmark, which is written in C++.
enable_language(CXX)
set(CMAKE_CXX_STANDARD 17)

# Release builds the library with -Doptimize=fast (ReleaseFast), the mode for speed
if (NOT CMAKE_BUILD_TYPE STREQUAL "Release")
    message(WARNING "The benchmarks measure the build type ${CMAKE_BUILD_TYPE}, use Release for meaningful results")
endif ()

# An installation of Google Benchmark 1.9.1 to use instead of building it (lib/ and include/), for example the
# benchmarks/dependencies directory of a csnet build
set(GOOGLE_BENCHMARK_DIR "" CACHE PATH "an installation of Google Benchmark")

if (GOOGLE_BENCHMARK_DIR)
    set(DEPENDENCY_INSTALL_DIR ${GOOGLE_BENCHMARK_DIR})
    add_custom_target(google_benchmark)
else ()
set(DEPENDENCY_INSTALL_DIR ${CMAKE_CURRENT_BINARY_DIR}/dependencies)

# Fetch Google Benchmark (https://github.com/google/benchmark), a library for microbenchmarks.
ExternalProject_Add(
        google_benchmark
        GIT_REPOSITORY https://github.com/google/benchmark.git
        GIT_TAG v1.9.1
        GIT_SHALLOW TRUE
        UPDATE_DISCONNECTED TRUE
        CMAKE_ARGS -DCMAKE_INSTALL_PREFIX=${DEPENDENCY_INSTALL_DIR} -DCMAKE_INSTALL_LIBDIR=lib -DCMAKE_BUILD_TYPE=Release -DBENCHMARK_ENABLE_TESTING=OFF -DBENCHMARK_INSTALL_DOCS=OFF ${DEPENDENCY_LAUNCHER_ARGS}
        BUILD_BYPRODUCTS ${DEPENDENCY_INSTALL_DIR}/lib/libbenchmark.a ${DEPENDENCY_INSTALL_DIR}/lib/libbenchmark_main.a
)
endif ()

add_executable(benchmarks
        bench_socket.cc
)
add_dependencies(benchmarks google_benchmark)

target_compile_definitions(benchmarks PRIVATE BENCH_TOPOLOGY="${CMAKE_CURRENT_SOURCE_DIR}/topology.json")

# The headers of Google Benchmark (the benchmarks use only the public headers of the library)
target_include_directories(benchmarks PRIVATE ${DEPENDENCY_INSTALL_DIR}/include)

find_package(Threads REQUIRED)
target_link_libraries(benchmarks PRIVATE scion ${DEPENDENCY_INSTALL_DIR}/lib/libbenchmark_main.a
        ${DEPENDENCY_INSTALL_DIR}/lib/libbenchmark.a Threads::Threads)

add_test(NAME benchmarks COMMAND benchmarks)
set_tests_properties(benchmarks PROPERTIES LABELS "benchmark")
