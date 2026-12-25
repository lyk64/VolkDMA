cmake_minimum_required(VERSION 3.28)
project(VolkDMA LANGUAGES CXX)

if(NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
    message(FATAL_ERROR "VolkDMA only supports 64-bit builds.")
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

    set(VOLKDMA_MEMPROCFS_DIR "" CACHE PATH "Folder with vmm.so and leechcore.so from the MemProcFS release")
    find_library(VOLKDMA_VMM_LIBRARY NAMES vmm.so HINTS "${VOLKDMA_MEMPROCFS_DIR}")
    find_library(VOLKDMA_LEECHCORE_LIBRARY NAMES leechcore.so HINTS "${VOLKDMA_MEMPROCFS_DIR}")
    if(VOLKDMA_VMM_LIBRARY AND VOLKDMA_LEECHCORE_LIBRARY)
        target_link_libraries(VolkDMA PUBLIC "${VOLKDMA_VMM_LIBRARY}" "${VOLKDMA_LEECHCORE_LIBRARY}")
    else()
        message(WARNING "vmm.so and leechcore.so were not found, so programs using VolkDMA will not link. Set VOLKDMA_MEMPROCFS_DIR to the folder that contains them.")
    endif()
endif()
