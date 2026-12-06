set(FWD_TARGET ${PROJECT_NAME})

set(FWD_LOG_LEVEL "FWD_INFO" CACHE STRING "Application log level")
set_property(CACHE FWD_LOG_LEVEL PROPERTY STRINGS FWD_NONE FWD_ERROR FWD_WARNING FWD_INFO FWD_DEBUG)

if (NOT FWD_LOG_LEVEL MATCHES "^FWD_(NONE|ERROR|WARNING|INFO|DEBUG)$")
    message(FATAL_ERROR "FWD_LOG_LEVEL has unknown value: ${FWD_LOG_LEVEL}")
endif()

file(GLOB FWD_SOURCES CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/*.c")

add_executable(${FWD_TARGET} ${FWD_SOURCES})

target_compile_definitions(${FWD_TARGET} PRIVATE _GNU_SOURCE ALLOW_EXPERIMENTAL_API FWD_LOG_LEVEL=${FWD_LOG_LEVEL})
target_compile_options(${FWD_TARGET} PRIVATE -Wall -Wextra -Wshadow -Werror)

add_library(fwd_arch INTERFACE)

target_compile_options(fwd_arch INTERFACE -march=${FWD_MARCH})
target_link_libraries(${FWD_TARGET} PRIVATE PkgConfig::DPDK fwd_arch)