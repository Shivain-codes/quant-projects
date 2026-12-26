#include "lob/itch.hpp"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <string>

namespace {

void print_usage(const char* program) {
    std::cerr << "Usage: " << program << " <input.itch> [symbol]\n";
}

void print_optional_price(
    std::string_view label,
    const std::optional<lob::Price>& price
) {
    std::cout << label;
    if (price.has_value()) {
        std::cout << *price;
    }
    else {
        std::cout << "none";
    }
    std::cout << '\n';
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2 || argc > 3) {
        print_usage(argv[0]);
        return 2;
    }

    std::ifstream input(argv[1], std::ios::binary);
    if (!input.is_open()) {
        std::cerr << "Cannot open ITCH file: " << argv[1] << '\n';
        return 1;
    }

    std::error_code file_error;
    const std::uintmax_t file_size =
        std::filesystem::file_size(argv[1], file_error);

    lob::itch::FeedHandler handler;
    const auto start = std::chrono::steady_clock::now();
    const lob::itch::ReplayResult result =
        lob::itch::replay_itch(input, handler);
    const auto end = std::chrono::steady_clock::now();

    if (!result.ok) {
        std::cerr << "ITCH replay failed at frame "
                  << result.error_frame << ": " << result.error << '\n';
        return 1;
    }

    const lob::itch::FeedStats& stats = result.stats;
    const double elapsed_seconds =
        std::chrono::duration<double>(end - start).count();

    std::cout << "ITCH replay summary\n"
              << "  frames read:          " << result.frames_read << '\n'
              << "  parsed messages:      " << stats.parsed_messages << '\n'
              << "  add orders:           " << stats.add_orders << '\n'
              << "  executions:           " << stats.executions << '\n'
              << "  cancellations:        " << stats.cancellations << '\n'
              << "  deletions:            " << stats.deletions << '\n'
              << "  replacements:         " << stats.replacements << '\n'
              << "  trade messages:       " << stats.trade_messages << '\n'
              << "  directory messages:   " << stats.directory_messages << '\n'
              << "  unsupported messages: " << stats.unknown_messages << '\n'
              << "  unknown order refs:   " << stats.unknown_order_messages
              << '\n'
              << "  books:                " << handler.book_count() << '\n'
              << "  tracked orders:       " << handler.tracked_order_count()
              << '\n'
              << std::fixed << std::setprecision(3)
              << "  elapsed:              " << elapsed_seconds << " s\n";

    if (!file_error && elapsed_seconds > 0.0) {
        const double mebibytes =
            static_cast<double>(file_size) / (1024.0 * 1024.0);
        std::cout << "  input size:           "
                  << mebibytes << " MiB\n"
                  << "  throughput:           "
                  << (mebibytes / elapsed_seconds) << " MiB/s\n";
    }

    std::size_t valid_books = 0;
    for (const std::string& symbol : handler.symbols()) {
        const lob::OrderBook* const book = handler.book_for(symbol);
        if (book != nullptr && book->validate()) {
            ++valid_books;
        }
        else {
            std::cerr << "Invalid reconstructed book: " << symbol << '\n';
        }
    }

    std::cout << "  books valid:          " << valid_books << " / "
              << handler.book_count() << '\n';
    if (valid_books != handler.book_count()) {
        return 1;
    }

    if (argc == 3) {
        const std::string symbol = argv[2];
        const lob::OrderBook* const book = handler.book_for(symbol);
        if (book == nullptr) {
            std::cerr << "No book found for symbol: " << symbol << '\n';
            return 1;
        }

        std::cout << "\nBook for " << symbol << '\n';
        print_optional_price("  best bid: ", book->best_bid());
        print_optional_price("  best ask: ", book->best_ask());
        std::cout << "  orders:   " << book->order_count() << '\n'
                  << "  crossed:  " << (book->is_crossed() ? "yes" : "no")
                  << '\n'
                  << "  valid:    " << (book->validate() ? "yes" : "no")
                  << '\n';

        std::cout << "  bids:\n";
        for (const lob::DepthLevel& level : book->depth(lob::Side::Buy, 5)) {
            std::cout << "    " << level.price << " x " << level.quantity
                      << " (" << level.order_count << " orders)\n";
        }
        std::cout << "  asks:\n";
        for (const lob::DepthLevel& level : book->depth(lob::Side::Sell, 5)) {
            std::cout << "    " << level.price << " x " << level.quantity
                      << " (" << level.order_count << " orders)\n";
        }

        if (!book->validate()) {
            return 1;
        }
    }

    return 0;
}
