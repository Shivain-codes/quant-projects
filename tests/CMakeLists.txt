include(FetchContent)

FetchContent_Declare(
    googletest
    URL https://github.com/google/googletest/archive/refs/tags/v1.15.2.tar.gz
    DOWNLOAD_EXTRACT_TIMESTAMP TRUE
)

set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
FetchContent_MakeAvailable(googletest)

include(GoogleTest)

add_executable(lob_tests
    order_book_test.cpp
    replay_test.cpp
    itch_test.cpp
)

target_link_libraries(lob_tests
    PRIVATE
        lob::lob
        GTest::gtest_main
)

gtest_discover_tests(lob_tests)

add_test(
    NAME replay_cli_sample
    COMMAND orderbook_replay
        ${CMAKE_CURRENT_SOURCE_DIR}/../data/sample_orders.csv
        ${CMAKE_CURRENT_BINARY_DIR}/sample_trades.csv
)

if(LOB_BUILD_BENCHMARKS)
    add_test(
        NAME benchmark_smoke
        COMMAND orderbook_bench --iterations 1000
    )
endif()
