cmake_minimum_required(VERSION 3.24)

project(orderbook_lab
    VERSION 0.1.0
    DESCRIPTION "Deterministic limit order book and market-data replay engine"
    LANGUAGES CXX
)

include(CTest)

option(LOB_BUILD_TESTS "Build unit and integration tests" ON)
option(LOB_BUILD_BENCHMARKS "Build benchmark executable" ON)
option(LOB_ENABLE_SANITIZERS "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)

add_library(lob
    src/order_book.cpp
    src/replay.cpp
    src/itch.cpp
)
add_library(lob::lob ALIAS lob)

target_include_directories(lob
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
)

target_compile_features(lob PUBLIC cxx_std_20)
set_target_properties(lob PROPERTIES
    CXX_EXTENSIONS OFF
    CXX_STANDARD_REQUIRED ON
)

if(CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(lob PRIVATE
        -Wall
        -Wextra
        -Wpedantic
        -Wshadow
        -Wconversion
        -Wsign-conversion
    )
endif()

if(LOB_ENABLE_SANITIZERS)
    if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
        message(FATAL_ERROR "LOB_ENABLE_SANITIZERS requires Clang or GCC")
    endif()

    target_compile_options(lob PUBLIC
        -fsanitize=address,undefined
        -fno-omit-frame-pointer
    )
    target_link_options(lob PUBLIC
        -fsanitize=address,undefined
    )
endif()

add_executable(orderbook_replay apps/replay_main.cpp)
target_link_libraries(orderbook_replay PRIVATE lob::lob)

add_executable(itch_replay apps/itch_replay_main.cpp)
target_link_libraries(itch_replay PRIVATE lob::lob)

if(LOB_BUILD_BENCHMARKS)
    add_executable(orderbook_bench bench/order_book_bench.cpp)
    target_link_libraries(orderbook_bench PRIVATE lob::lob)
endif()

if(LOB_BUILD_TESTS AND BUILD_TESTING)
    add_subdirectory(tests)
endif()
