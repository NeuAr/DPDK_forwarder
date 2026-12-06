cmake_minimum_required(VERSION 3.21)
project(dpdk_forwarder LANGUAGES C)

if (NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
    message(FATAL_ERROR "Operating system Linux is required")
endif()

if (NOT CMAKE_SYSTEM_PROCESSOR STREQUAL "x86_64")
    message(FATAL_ERROR "Processor architecture x86_64 is required")
endif()

if (NOT CMAKE_C_COMPILER_ID STREQUAL "GNU" OR CMAKE_C_COMPILER_VERSION VERSION_LESS 13)
    message(FATAL_ERROR "Compiler GCC 13 or newer is required")
endif()

set(CMAKE_C_STANDARD 23)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS ON)

if (NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

set(FWD_MARCH "native" CACHE STRING "Target CPU architecture for -march")

find_package(PkgConfig REQUIRED)
pkg_check_modules(DPDK REQUIRED IMPORTED_TARGET libdpdk>=23.11)

add_subdirectory(src)

option(BUILD_TESTS "Build tests" OFF)
include(CTest)
if (BUILD_TESTS)
    add_subdirectory(tests)
endif()