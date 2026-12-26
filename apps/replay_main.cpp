#include "lob/replay.hpp"

#include <fstream>
#include <iostream>
#include <string>

namespace {

void print_usage(const char* program) {
    std::cerr << "Usage: " << program
              << " <input.csv|-> [trades.csv]\n";
}

void print_optional_price(
    const char* label,
    const std::optional<lob::Price>& price
) {
    std::ostream& output = std::cout;
    output << label;
    if (price.has_value()) {
        output << *price;
    }
    else {
        output << "none";
    }
    output << '\n';
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2 || argc > 3) {
        print_usage(argv[0]);
        return 2;
    }

    const std::string input_name = argv[1];
    std::ifstream input_file;
    std::istream* input = &std::cin;

    if (input_name != "-") {
        input_file.open(input_name);
        if (!input_file.is_open()) {
            std::cerr << "Cannot open input file: " << input_name << '\n';
            return 1;
        }
        input = &input_file;
    }

    std::ofstream trades_file;
    std::ostream* trades_output = &std::cout;

    if (argc == 3) {
        trades_file.open(argv[2]);
        if (!trades_file.is_open()) {
            std::cerr << "Cannot open trades file: " << argv[2] << '\n';
            return 1;
        }
        trades_output = &trades_file;
    }

    lob::ReplayEngine engine;
    const lob::ReplayReport report = engine.run(*input, trades_output);

    if (!report.ok) {
        std::cerr << "Replay failed";
        if (report.error_line != 0) {
            std::cerr << " at line " << report.error_line;
        }
        std::cerr << ": " << report.error << '\n';
        return 1;
    }

    const lob::OrderBook& book = engine.book();
    const lob::ReplayStats& stats = report.stats;

    std::cout << "Replay summary\n"
              << "  lines read:        " << stats.lines_read << '\n'
              << "  commands executed: " << stats.commands_executed << '\n'
              << "  orders added:      " << stats.orders_added << '\n'
              << "  orders cancelled:  " << stats.orders_cancelled << '\n'
              << "  orders reduced:    " << stats.orders_reduced << '\n'
              << "  orders replaced:   " << stats.orders_replaced << '\n'
              << "  rejected commands: " << stats.rejected_commands << '\n'
              << "  trades generated:  " << stats.trades_generated << '\n'
              << "  resting orders:    " << book.order_count() << '\n'
              << "  bid levels:        " << book.level_count(lob::Side::Buy)
              << '\n'
              << "  ask levels:        " << book.level_count(lob::Side::Sell)
              << '\n';
    print_optional_price("  best bid:          ", book.best_bid());
    print_optional_price("  best ask:          ", book.best_ask());
    print_optional_price("  spread:            ", book.spread());

    return book.validate() ? 0 : 1;
}
