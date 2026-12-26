#include "lob/replay.hpp"

#include <charconv>
#include <ostream>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace lob {
namespace {

constexpr std::string_view kTradeHeader =
    "aggressor_id,resting_id,aggressor_side,price,quantity\n";

[[nodiscard]] std::string_view trim(std::string_view value) {
    const auto first = value.find_first_not_of(" \t\r");
    if (first == std::string_view::npos) {
        return {};
    }

    const auto last = value.find_last_not_of(" \t\r");
    return value.substr(first, last - first + 1);
}

[[nodiscard]] std::vector<std::string_view> split(
    std::string_view line,
    char delimiter
) {
    std::vector<std::string_view> fields;
    std::size_t start = 0;

    while (start <= line.size()) {
        const std::size_t end = line.find(delimiter, start);
        if (end == std::string_view::npos) {
            fields.push_back(trim(line.substr(start)));
            break;
        }

        fields.push_back(trim(line.substr(start, end - start)));
        start = end + 1;
    }
    return fields;
}

template <typename Integer>
[[nodiscard]] bool parse_integer(
    std::string_view text,
    Integer& value
) {
    if (text.empty()) {
        return false;
    }

    const char* const begin = text.data();
    const char* const end = begin + text.size();
    const auto result = std::from_chars(begin, end, value);
    return result.ec == std::errc{} && result.ptr == end;
}

[[nodiscard]] bool parse_side(
    std::string_view text,
    Side& side
) {
    if (text == "BUY") {
        side = Side::Buy;
        return true;
    }
    if (text == "SELL") {
        side = Side::Sell;
        return true;
    }
    return false;
}

void write_trades(
    std::ostream& output,
    const std::vector<Trade>& trades
) {
    for (const Trade& trade : trades) {
        output << trade.aggressor_id << ','
               << trade.resting_id << ','
               << (trade.aggressor_side == Side::Buy ? "BUY" : "SELL") << ','
               << trade.price << ','
               << trade.quantity << '\n';
    }
}

}  // namespace

ReplayReport ReplayEngine::run(
    std::istream& input,
    std::ostream* trades_output
) {
    ReplayReport report;

    if (trades_output != nullptr) {
        *trades_output << kTradeHeader;
    }

    std::string line;
    std::size_t line_number = 0;

    while (std::getline(input, line)) {
        ++line_number;
        ++report.stats.lines_read;

        const std::string_view trimmed = trim(line);
        if (trimmed.empty() || trimmed.front() == '#') {
            continue;
        }

        const auto fields = split(trimmed, ',');
        const std::string_view command = fields.front();

        const auto fail = [&report, line_number](std::string message) {
            report.ok = false;
            report.error_line = line_number;
            report.error = std::move(message);
            return report;
        };

        if (command == "ADD") {
            if (fields.size() != 5) {
                return fail("ADD requires: ADD,id,BUY|SELL,price,quantity");
            }

            Order order;
            if (!parse_integer(fields[1], order.id) ||
                !parse_side(fields[2], order.side) ||
                !parse_integer(fields[3], order.price) ||
                !parse_integer(fields[4], order.quantity)) {
                return fail("invalid ADD field");
            }

            ExecutionReport execution = book_.add_order(order);
            ++report.stats.commands_executed;
            if (!execution.accepted) {
                ++report.stats.rejected_commands;
                continue;
            }

            ++report.stats.orders_added;
            report.stats.trades_generated += execution.trades.size();
            if (trades_output != nullptr) {
                write_trades(*trades_output, execution.trades);
            }
        }
        else if (command == "CANCEL") {
            if (fields.size() != 2) {
                return fail("CANCEL requires: CANCEL,id");
            }

            OrderId order_id = 0;
            if (!parse_integer(fields[1], order_id)) {
                return fail("invalid CANCEL order ID");
            }

            ++report.stats.commands_executed;
            if (book_.cancel_order(order_id)) {
                ++report.stats.orders_cancelled;
            }
            else {
                ++report.stats.rejected_commands;
            }
        }
        else if (command == "REDUCE") {
            if (fields.size() != 3) {
                return fail("REDUCE requires: REDUCE,id,quantity");
            }

            OrderId order_id = 0;
            Quantity quantity = 0;
            if (!parse_integer(fields[1], order_id) ||
                !parse_integer(fields[2], quantity)) {
                return fail("invalid REDUCE field");
            }

            ++report.stats.commands_executed;
            if (book_.reduce_order(order_id, quantity)) {
                ++report.stats.orders_reduced;
            }
            else {
                ++report.stats.rejected_commands;
            }
        }
        else if (command == "REPLACE") {
            if (fields.size() != 4) {
                return fail("REPLACE requires: REPLACE,id,price,quantity");
            }

            OrderId order_id = 0;
            Price price = 0;
            Quantity quantity = 0;
            if (!parse_integer(fields[1], order_id) ||
                !parse_integer(fields[2], price) ||
                !parse_integer(fields[3], quantity)) {
                return fail("invalid REPLACE field");
            }

            ExecutionReport execution = book_.replace_order(
                order_id,
                price,
                quantity
            );
            ++report.stats.commands_executed;
            if (!execution.accepted) {
                ++report.stats.rejected_commands;
                continue;
            }

            ++report.stats.orders_replaced;
            report.stats.trades_generated += execution.trades.size();
            if (trades_output != nullptr) {
                write_trades(*trades_output, execution.trades);
            }
        }
        else {
            return fail("unknown command '" + std::string(command) + "'");
        }
    }

    if (input.bad()) {
        report.ok = false;
        report.error = "failed while reading input";
    }

    return report;
}

void ReplayEngine::reset() {
    book_ = OrderBook{};
}

const OrderBook& ReplayEngine::book() const noexcept {
    return book_;
}

}  // namespace lob
