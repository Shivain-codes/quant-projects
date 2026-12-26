include(FetchContent)

FetchContent_Declare(
    googletest
    URL https://github.com/google/googletest/archive/refs/tags/v1.15.2.tar.gz
    DOWNLOAD_EXTRACT_TIMESTAMP TRUE
)

set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
FetchContent_MakeAvailable(googletest)

include(GoogleTest)

add_executable(wirelens_tests
    pcap_test.cpp
    reassembly_test.cpp
)

target_link_libraries(wirelens_tests
    PRIVATE
        wirelens::wirelens
        GTest::gtest_main
)

target_include_directories(wirelens_tests
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}
)

gtest_discover_tests(wirelens_tests)

if(WIRELEN_BUILD_BENCHMARKS)
    add_test(
        NAME benchmark_smoke
        COMMAND wirelens_bench
            ${CMAKE_CURRENT_SOURCE_DIR}/../data/sample.pcap
            --iterations 2
    )
endif()
