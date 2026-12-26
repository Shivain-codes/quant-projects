cmake_minimum_required(VERSION 3.24)

project(wirelens
    VERSION 0.1.0
    DESCRIPTION "PCAP parser and TCP stream reassembly engine"
    LANGUAGES CXX
)

include(CTest)

option(WIRELEN_BUILD_TESTS "Build tests" ON)
option(WIRELEN_BUILD_BENCHMARKS "Build benchmark executable" ON)
option(WIRELEN_ENABLE_SANITIZERS "Enable ASan and UBSan" OFF)

add_library(wirelens
    src/pcap.cpp
    src/reassembly.cpp
)
add_library(wirelens::wirelens ALIAS wirelens)

target_include_directories(wirelens
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
)

target_compile_features(wirelens PUBLIC cxx_std_20)
set_target_properties(wirelens PROPERTIES
    CXX_EXTENSIONS OFF
    CXX_STANDARD_REQUIRED ON
)

if(CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(wirelens PRIVATE
        -Wall
        -Wextra
        -Wpedantic
        -Wshadow
        -Wconversion
        -Wsign-conversion
    )
endif()

if(WIRELEN_ENABLE_SANITIZERS)
    if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
        message(FATAL_ERROR "WIRELEN_ENABLE_SANITIZERS requires Clang or GCC")
    endif()
    target_compile_options(wirelens PUBLIC
        -fsanitize=address,undefined
        -fno-omit-frame-pointer
    )
    target_link_options(wirelens PUBLIC
        -fsanitize=address,undefined
    )
endif()

add_executable(wirelens_cli apps/wirelens_main.cpp)
target_link_libraries(wirelens_cli PRIVATE wirelens::wirelens)
set_target_properties(wirelens_cli PROPERTIES OUTPUT_NAME wirelens)

if(WIRELEN_BUILD_BENCHMARKS)
    add_executable(wirelens_bench bench/wirelens_bench.cpp)
    target_link_libraries(wirelens_bench PRIVATE wirelens::wirelens)
endif()

if(WIRELEN_BUILD_TESTS AND BUILD_TESTING)
    add_subdirectory(tests)
endif()
