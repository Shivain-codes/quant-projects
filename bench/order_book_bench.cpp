#include "lob/order_book.hpp"

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <numeric>
#include <string_view>
#include <vector>

namespace {

using Clock = std::chrono::steady_clock;

struct LatencyStats {
    std::size_t samples{0};
    double min_ns{0.0};
    double mean_ns{0.0};
    double p50_ns{0.0};
    double p90_ns{0.0};
    double p99_ns{0.0};
    double p999_ns{0.0};
    double max_ns{0.0};
    double operations_per_second{0.0};
};

[[nodiscard]] std::uint64_t next_random(std::uint64_t& state) {
    state ^= state >> 12U;
    state ^= state << 25U;
    state ^= state >> 27U;
    return state * 0x2545F4914F6CDD1DULL;
}

[[nodiscard]] std::uint64_t percentile(
    const std::vector<std::uint64_t>& sorted,
    double percentile_value
) {
    if (sorted.empty()) {
        return 0;
    }

    const double rank =
        std::ceil((percentile_value / 100.0) *
                  static_cast<double>(sorted.size()));
    const auto index = static_cast<std::size_t>(
        std::max(1.0, rank)
    ) - 1;
    return sorted[std::min(index, sorted.size() - 1)];
}

[[nodiscard]] LatencyStats summarize(
    std::vector<std::uint64_t>& latencies
) {
    LatencyStats stats;
    stats.samples = latencies.size();
    if (latencies.empty()) {
        return stats;
    }

    std::sort(latencies.begin(), latencies.end());

    const auto sum = std::accumulate(
        latencies.begin(),
        latencies.end(),
        0.0
    );
    stats.min_ns = static_cast<double>(latencies.front());
    stats.mean_ns = sum / static_cast<double>(latencies.size());
    stats.p50_ns = static_cast<double>(percentile(latencies, 50.0));
    stats.p90_ns = static_cast<double>(percentile(latencies, 90.0));
    stats.p99_ns = static_cast<double>(percentile(latencies, 99.0));
    stats.p999_ns = static_cast<double>(percentile(latencies, 99.9));
    stats.max_ns = static_cast<double>(latencies.back());
    stats.operations_per_second =
        stats.mean_ns > 0.0 ? 1'000'000'000.0 / stats.mean_ns : 0.0;
    return stats;
}

void print_stats(std::string_view name, const LatencyStats& stats) {
    std::cout << name << '\n'
              << "  samples:  " << stats.samples << '\n'
              << std::fixed << std::setprecision(1)
              << "  min:      " << stats.min_ns << " ns\n"
              << "  mean:     " << stats.mean_ns << " ns\n"
              << "  p50:      " << stats.p50_ns << " ns\n"
              << "  p90:      " << stats.p90_ns << " ns\n"
              << "  p99:      " << stats.p99_ns << " ns\n"
              << "  p99.9:    " << stats.p999_ns << " ns\n"
              << "  max:      " << stats.max_ns << " ns\n"
              << "  mean throughput: "
              << stats.operations_per_second << " ops/s\n";
}

bool parse_iterations(std::string_view text, std::size_t& iterations) {
    const char* const begin = text.data();
    const char* const end = begin + text.size();
    const auto result = std::from_chars(begin, end, iterations);
    return result.ec == std::errc{} && result.ptr == end &&
           iterations > 0 && iterations <= 10'000'000;
}

}  // namespace

int main(int argc, char** argv) {
    std::size_t iterations = 200'000;
    if (argc == 3 && std::string_view(argv[1]) == "--iterations") {
        if (!parse_iterations(argv[2], iterations)) {
            std::cerr << "Iterations must be between 1 and 10,000,000\n";
            return 2;
        }
    }
    else if (argc != 1) {
        std::cerr << "Usage: " << argv[0]
                  << " [--iterations N]\n";
        return 2;
    }

    std::vector<std::uint64_t> add_latencies;
    std::vector<std::uint64_t> cancel_latencies;
    add_latencies.reserve(iterations);
    cancel_latencies.reserve(iterations);

    lob::OrderBook book;
    std::uint64_t random_state = 0x9E3779B97F4A7C15ULL;
    const std::size_t baseline_orders =
        std::min<std::size_t>(iterations, 100'000);

    // Keep a realistic amount of resting liquidity in the book while timing.
    for (std::size_t i = 0; i < baseline_orders; ++i) {
        const bool is_bid = i % 2 == 0;
        const lob::Price base_price = is_bid ? 8'000 : 11'000;
        const lob::Price offset = static_cast<lob::Price>(
            (i / 2) % 1'000
        );
        const lob::ExecutionReport report = book.add_order(lob::Order{
            .id = static_cast<lob::OrderId>(i + 1),
            .side = is_bid ? lob::Side::Buy : lob::Side::Sell,
            .price = base_price + offset,
            .quantity = 1 + (i % 100),
        });
        if (!report.accepted) {
            std::cerr << "Benchmark setup failed\n";
            return 1;
        }
    }

    const std::size_t warmup_iterations =
        std::min<std::size_t>(iterations, 10'000);
    for (std::size_t i = 0; i < warmup_iterations; ++i) {
        const lob::OrderId id =
            static_cast<lob::OrderId>(baseline_orders + i + 1);
        const lob::Price price = 9'000 + static_cast<lob::Price>(i % 1'000);
        const lob::ExecutionReport report = book.add_order(lob::Order{
            .id = id,
            .side = lob::Side::Buy,
            .price = price,
            .quantity = 100,
        });
        if (!report.accepted || !book.cancel_order(id)) {
            std::cerr << "Benchmark warm-up failed\n";
            return 1;
        }
    }

    for (std::size_t i = 0; i < iterations; ++i) {
        const lob::Price price =
            9'000 + static_cast<lob::Price>(next_random(random_state) % 1'000);
        const lob::Order order{
            .id = static_cast<lob::OrderId>(
                baseline_orders + warmup_iterations + i + 1
            ),
            .side = lob::Side::Buy,
            .price = price,
            .quantity = 1 + (next_random(random_state) % 100),
        };

        const auto add_start = Clock::now();
        const lob::ExecutionReport report = book.add_order(order);
        const auto add_end = Clock::now();

        if (!report.accepted) {
            std::cerr << "Benchmark add failed\n";
            return 1;
        }
        add_latencies.push_back(static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(
                add_end - add_start
            ).count()
        ));

        const auto cancel_start = Clock::now();
        const bool cancelled = book.cancel_order(order.id);
        const auto cancel_end = Clock::now();

        if (!cancelled) {
            std::cerr << "Benchmark cancel failed\n";
            return 1;
        }
        cancel_latencies.push_back(static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(
                cancel_end - cancel_start
            ).count()
        ));
    }

    if (book.order_count() != baseline_orders || !book.validate()) {
        std::cerr << "Book validation failed after add/cancel benchmark\n";
        return 1;
    }

    const std::size_t match_iterations =
        std::min<std::size_t>(iterations, 1'000'000);
    std::vector<std::uint64_t> match_latencies;
    match_latencies.reserve(match_iterations);

    lob::OrderBook matching_book;
    for (std::size_t i = 0; i < match_iterations; ++i) {
        const lob::ExecutionReport report = matching_book.add_order(lob::Order{
            .id = static_cast<lob::OrderId>(i + 1),
            .side = lob::Side::Sell,
            .price = 10'000,
            .quantity = 1,
        });
        if (!report.accepted) {
            std::cerr << "Benchmark setup failed\n";
            return 1;
        }
    }

    std::uint64_t matched_quantity = 0;
    for (std::size_t i = 0; i < match_iterations; ++i) {
        const auto start = Clock::now();
        const lob::ExecutionReport report = matching_book.add_order(lob::Order{
            .id = static_cast<lob::OrderId>(match_iterations + i + 1),
            .side = lob::Side::Buy,
            .price = 10'000,
            .quantity = 1,
        });
        const auto end = Clock::now();

        if (!report.accepted || report.trades.size() != 1) {
            std::cerr << "Benchmark match failed\n";
            return 1;
        }
        matched_quantity += report.trades.front().quantity;
        match_latencies.push_back(static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(
                end - start
            ).count()
        ));
    }

    if (!matching_book.empty() || matched_quantity != match_iterations) {
        std::cerr << "Book validation failed after matching benchmark\n";
        return 1;
    }

    std::cout << "orderbook_lab benchmark\n"
              << "iterations: " << iterations << '\n'
              << "match iterations: " << match_iterations << '\n'
              << "resting orders during add/cancel: "
              << baseline_orders << '\n'
              << "compiler: "
#if defined(__clang__)
              << "Clang " << __clang_major__ << '.' << __clang_minor__
#elif defined(__GNUC__)
              << "GCC " << __GNUC__ << '.' << __GNUC_MINOR__
#else
              << "unknown"
#endif
              << "\n\n";

    print_stats("Resting add", summarize(add_latencies));
    std::cout << '\n';
    print_stats("Cancel", summarize(cancel_latencies));
    std::cout << '\n';
    print_stats("Aggressive match", summarize(match_latencies));
    std::cout << "\nLatency includes steady_clock timer overhead.\n";

    return 0;
}
