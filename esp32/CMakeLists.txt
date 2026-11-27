# For more information about build system see
# https://docs.espressif.com/projects/esp-idf/en/latest/api-guides/build-system.html
# The following five lines of boilerplate have to be in your project's
# CMakeLists in this exact order for cmake to work correctly
cmake_minimum_required(VERSION 3.16)

set(EXTRA_COMPONENT_DIRS $ENV{IDF_PATH}/examples/common_components/protocol_examples_common)

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
# The firmware is written in Zig: the component scion compiles main/main.zig with the library (components/scion)
idf_build_set_property(SCION_ZIG_APP ${CMAKE_CURRENT_LIST_DIR}/main/main.zig)
project(embedded-scion)
