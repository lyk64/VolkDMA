cmake_minimum_required(VERSION 3.28)
project(VolkDMA LANGUAGES CXX)

if(NOT CMAKE_SIZEOF_VOID_P EQUAL 8 OR NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64)$")
    message(FATAL_ERROR "VolkDMA only supports x64.")
endif()

option(VOLKDMA_LOCAL_BACKEND "Build the local backend (Windows only)" OFF)
if(VOLKDMA_LOCAL_BACKEND AND NOT WIN32)
    message(FATAL_ERROR "VOLKDMA_LOCAL_BACKEND is only supported on Windows.")
endif()

set(VOLKLOG_DIR "${CMAKE_CURRENT_SOURCE_DIR}/external/VolkLog" CACHE PATH "Path to VolkLog")
if(NOT EXISTS "${VOLKLOG_DIR}/include/VolkLog/log.hh")
    message(FATAL_ERROR "VolkLog was not found in ${VOLKLOG_DIR}. Run: git submodule update --init")
endif()

find_package(Threads REQUIRED)

add_library(VolkDMA STATIC
    src/device.cpp
    src/inputstate.cpp
    src/process.cpp
    src/profiler.cpp
    src/scatter.cpp
    src/session.cpp
    src/fpga/fpga_device.cpp
    src/fpga/fpga_input.cpp
    src/fpga/fpga_process.cpp
    src/fpga/fpga_scatter.cpp
)
add_library(VolkDMA::VolkDMA ALIAS VolkDMA)

target_compile_features(VolkDMA PUBLIC cxx_std_23)
set_target_properties(VolkDMA PROPERTIES CXX_EXTENSIONS OFF CXX_SCAN_FOR_MODULES OFF)

target_include_directories(VolkDMA
    PUBLIC include
    PRIVATE . external/leechcore "${VOLKLOG_DIR}/include"
)
target_link_libraries(VolkDMA PUBLIC Threads::Threads)

if(VOLKDMA_LOCAL_BACKEND)
    target_sources(VolkDMA PRIVATE
        src/local/local_device.cpp
        src/local/local_input.cpp
        src/local/local_process.cpp
        src/local/local_scatter.cpp
        src/local/local_text.cpp
    )
    target_compile_definitions(VolkDMA PRIVATE VOLKDMA_LOCAL_BACKEND)
endif()

if(WIN32)
    target_link_libraries(VolkDMA PUBLIC
        "${CMAKE_CURRENT_SOURCE_DIR}/external/vmm/vmm.lib"
        "${CMAKE_CURRENT_SOURCE_DIR}/external/leechcore/leechcore.lib"
    )
else()
    # vmmdll.h and leechcore.h need this.
    target_compile_definitions(VolkDMA PRIVATE LINUX)

    target_link_directories(VolkDMA PUBLIC external/linux)
    target_link_libraries(VolkDMA PUBLIC -l:vmm.so -l:leechcore.so)
    target_link_options(VolkDMA PUBLIC "LINKER:-rpath,$ORIGIN")

    find_library(VOLKDMA_LIBUSB_LIBRARY NAMES libusb-1.0.so.0)
    if(NOT VOLKDMA_LIBUSB_LIBRARY)
        message(WARNING "libusb was not found. leechcore.so needs it, so programs using VolkDMA will not link.")
    endif()
endif()
