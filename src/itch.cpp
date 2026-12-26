#include "lob/itch.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <istream>
#include <limits>
#include <string>
#include <utility>
#include <vector>

namespace lob::itch {
namespace {

constexpr std::size_t kHeaderLength = 11;

[[nodiscard]] std::uint8_t byte_value(
    std::span<const std::byte> payload,
    std::size_t offset
) {
    return std::to_integer<std::uint8_t>(payload[offset]);
}

[[nodiscard]] std::uint16_t read_u16(
    std::span<const std::byte> payload,
    std::size_t offset
) {
    return static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(byte_value(payload, offset)) << 8U) |
        static_cast<std::uint16_t>(byte_value(payload, offset + 1))
    );
}

[[nodiscard]] std::uint32_t read_u32(
    std::span<const std::byte> payload,
    std::size_t offset
) {
    return (static_cast<std::uint32_t>(byte_value(payload, offset)) << 24U) |
           (static_cast<std::uint32_t>(byte_value(payload, offset + 1)) << 16U) |
           (static_cast<std::uint32_t>(byte_value(payload, offset + 2)) << 8U) |
           static_cast<std::uint32_t>(byte_value(payload, offset + 3));
}

[[nodiscard]] std::uint64_t read_u48(
    std::span<const std::byte> payload,
    std::size_t offset
) {
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < 6; ++i) {
        value = (value << 8U) |
                static_cast<std::uint64_t>(byte_value(payload, offset + i));
    }
    return value;
}

[[nodiscard]] std::uint64_t read_u64(
    std::span<const std::byte> payload,
    std::size_t offset
) {
    std::uint64_t value = 0;
    for (std::size_t i = 0; i < 8; ++i) {
        value = (value << 8U) |
                static_cast<std::uint64_t>(byte_value(payload, offset + i));
    }
    return value;
}

template <std::size_t Size>
[[nodiscard]] std::array<char, Size> read_chars(
    std::span<const std::byte> payload,
    std::size_t offset
) {
    std::array<char, Size> result{};
    for (std::size_t i = 0; i < Size; ++i) {
        result[i] = static_cast<char>(byte_value(payload, offset + i));
    }
    return result;
}

[[nodiscard]] Header read_header(std::span<const std::byte> payload) {
    Header header;
    header.type = static_cast<MessageType>(byte_value(payload, 0));
    header.stock_locate = read_u16(payload, 1);
    header.tracking_number = read_u16(payload, 3);
    header.timestamp = read_u48(payload, 5);
    return header;
}

[[nodiscard]] std::string_view trim_symbol(
    const std::array<char, 8>& stock
) {
    std::size_t length = stock.size();
    while (length > 0 &&
           (stock[length - 1] == ' ' || stock[length - 1] == '\0')) {
        --length;
    }
    return std::string_view(stock.data(), length);
}

[[nodiscard]] bool parse_side(
    std::span<const std::byte> payload,
    std::size_t offset,
    Side& side
) {
    const char value = static_cast<char>(byte_value(payload, offset));
    if (value == 'B') {
        side = Side::Buy;
        return true;
    }
    if (value == 'S') {
        side = Side::Sell;
        return true;
    }
    return false;
}

[[nodiscard]] bool has_expected_length(
    std::span<const std::byte> payload,
    std::size_t expected,
    std::string& error
) {
    if (payload.size() == expected) {
        return true;
    }

    const char type = static_cast<char>(byte_value(payload, 0));
    error = "ITCH message '" + std::string(1, type) + "' has length " +
            std::to_string(payload.size()) + ", expected " +
            std::to_string(expected);
    return false;
}

enum class FrameStatus {
    Ok,
    EndOfStream,
    Error,
};

class FramedReader {
public:
    [[nodiscard]] FrameStatus next(
        std::istream& input,
        std::vector<std::byte>& payload,
        std::string& error
    ) {
        std::array<char, 2> length_bytes{};
        input.read(length_bytes.data(), 2);
        const std::streamsize bytes_read = input.gcount();

        if (bytes_read == 0 && input.eof()) {
            return FrameStatus::EndOfStream;
        }
        if (bytes_read != 2) {
            error = "truncated two-byte frame length";
            return FrameStatus::Error;
        }

        const auto first = static_cast<std::uint8_t>(
            static_cast<unsigned char>(length_bytes[0])
        );
        const auto second = static_cast<std::uint8_t>(
            static_cast<unsigned char>(length_bytes[1])
        );
        const std::size_t length =
            (static_cast<std::size_t>(first) << 8U) |
            static_cast<std::size_t>(second);

        if (length == 0) {
            error = "zero-length ITCH frame";
            return FrameStatus::Error;
        }

        payload.resize(length);
        input.read(
            reinterpret_cast<char*>(payload.data()),
            static_cast<std::streamsize>(payload.size())
        );
        if (input.gcount() != static_cast<std::streamsize>(payload.size())) {
            error = "truncated ITCH frame payload";
            return FrameStatus::Error;
        }
        return FrameStatus::Ok;
    }
};

}  // namespace

std::optional<std::size_t> expected_message_length(char message_type) {
    switch (message_type) {
        case 'S':
            return 12;
        case 'R':
            return 39;
        case 'A':
            return 36;
        case 'F':
            return 40;
        case 'E':
            return 31;
        case 'C':
            return 36;
        case 'X':
            return 23;
        case 'D':
            return 19;
        case 'U':
            return 35;
        case 'P':
            return 44;
        default:
            return std::nullopt;
    }
}

ParseResult parse_message(std::span<const std::byte> payload) {
    ParseResult result;

    if (payload.size() < kHeaderLength) {
        result.error = "ITCH message is shorter than the 11-byte header";
        return result;
    }

    const Header header = read_header(payload);
    const char type = static_cast<char>(byte_value(payload, 0));
    const auto expected = expected_message_length(type);

    if (!expected.has_value()) {
        result.ok = true;
        result.message = UnknownMessage{.header = header};
        return result;
    }

    if (!has_expected_length(payload, *expected, result.error)) {
        return result;
    }

    switch (header.type) {
        case MessageType::SystemEvent: {
            result.message = SystemEvent{
                .header = header,
                .event_code = static_cast<char>(byte_value(payload, 11)),
            };
            break;
        }
        case MessageType::StockDirectory: {
            result.message = StockDirectory{
                .header = header,
                .stock = read_chars<8>(payload, 11),
            };
            break;
        }
        case MessageType::AddOrder:
        case MessageType::AddOrderWithMpid: {
            AddOrder message;
            message.header = header;
            message.order_reference = read_u64(payload, 11);
            if (!parse_side(payload, 19, message.side)) {
                result.error = "invalid side in add-order message";
                return result;
            }
            message.shares = read_u32(payload, 20);
            message.stock = read_chars<8>(payload, 24);
            message.price = read_u32(payload, 32);
            message.has_mpid = header.type == MessageType::AddOrderWithMpid;
            if (message.has_mpid) {
                message.attribution = read_chars<4>(payload, 36);
            }
            result.message = message;
            break;
        }
        case MessageType::OrderExecuted:
        case MessageType::OrderExecutedWithPrice: {
            OrderExecuted message;
            message.header = header;
            message.order_reference = read_u64(payload, 11);
            message.executed_shares = read_u32(payload, 19);
            message.match_number = read_u64(payload, 23);
            message.has_price =
                header.type == MessageType::OrderExecutedWithPrice;
            if (message.has_price) {
                message.printable = byte_value(payload, 31) == 'Y';
                message.execution_price = read_u32(payload, 32);
            }
            result.message = message;
            break;
        }
        case MessageType::OrderCancel: {
            result.message = OrderCancel{
                .header = header,
                .order_reference = read_u64(payload, 11),
                .canceled_shares = read_u32(payload, 19),
            };
            break;
        }
        case MessageType::OrderDelete: {
            result.message = OrderDelete{
                .header = header,
                .order_reference = read_u64(payload, 11),
            };
            break;
        }
        case MessageType::OrderReplace: {
            result.message = OrderReplace{
                .header = header,
                .original_order_reference = read_u64(payload, 11),
                .new_order_reference = read_u64(payload, 19),
                .shares = read_u32(payload, 27),
                .price = read_u32(payload, 31),
            };
            break;
        }
        case MessageType::Trade: {
            TradeMessage message;
            message.header = header;
            message.order_reference = read_u64(payload, 11);
            if (!parse_side(payload, 19, message.side)) {
                result.error = "invalid side in trade message";
                return result;
            }
            message.shares = read_u32(payload, 20);
            message.stock = read_chars<8>(payload, 24);
            message.price = read_u32(payload, 32);
            message.match_number = read_u64(payload, 36);
            result.message = message;
            break;
        }
        default:
            result.ok = true;
            result.message = UnknownMessage{.header = header};
            return result;
    }

    result.ok = true;
    return result;
}

bool FeedHandler::apply(const Message& message, std::string& error) {
    const bool applied = std::visit(
        [this, &error](const auto& typed_message) {
            return apply(typed_message, error);
        },
        message
    );

    if (applied) {
        ++stats_.parsed_messages;
    }
    return applied;
}

void FeedHandler::reset() {
    books_.clear();
    order_routes_.clear();
    locate_symbols_.clear();
    stats_ = FeedStats{};
}

const OrderBook* FeedHandler::book_for(std::string_view symbol) const {
    const auto it = books_.find(std::string(symbol));
    return it == books_.end() ? nullptr : &it->second;
}

std::vector<std::string> FeedHandler::symbols() const {
    std::vector<std::string> result;
    result.reserve(books_.size());
    for (const auto& [symbol, book] : books_) {
        static_cast<void>(book);
        result.push_back(symbol);
    }
    std::sort(result.begin(), result.end());
    return result;
}

std::size_t FeedHandler::book_count() const noexcept {
    return books_.size();
}

std::size_t FeedHandler::tracked_order_count() const noexcept {
    return order_routes_.size();
}

const FeedStats& FeedHandler::stats() const noexcept {
    return stats_;
}

bool FeedHandler::apply(const UnknownMessage& message, std::string& error) {
    static_cast<void>(message);
    static_cast<void>(error);
    ++stats_.unknown_messages;
    return true;
}

bool FeedHandler::apply(const SystemEvent& message, std::string& error) {
    static_cast<void>(message);
    static_cast<void>(error);
    return true;
}

bool FeedHandler::apply(const StockDirectory& message, std::string& error) {
    const std::string symbol(trim_symbol(message.stock));
    if (symbol.empty()) {
        error = "stock-directory message has an empty symbol";
        return false;
    }

    locate_symbols_[message.header.stock_locate] = symbol;
    ++stats_.directory_messages;
    return true;
}

bool FeedHandler::apply(const AddOrder& message, std::string& error) {
    const std::string symbol(trim_symbol(message.stock));
    if (symbol.empty()) {
        error = "add-order message has an empty symbol";
        return false;
    }
    if (order_routes_.contains(message.order_reference)) {
        error = "duplicate order reference " +
                std::to_string(message.order_reference);
        return false;
    }

    auto [book_it, inserted] = books_.try_emplace(symbol);
    static_cast<void>(inserted);

    const ExecutionReport report = book_it->second.add_resting_order(Order{
        .id = message.order_reference,
        .side = message.side,
        .price = static_cast<Price>(message.price),
        .quantity = static_cast<Quantity>(message.shares),
    });

    if (!report.accepted) {
        error = "invalid add-order message for reference " +
                std::to_string(message.order_reference);
        return false;
    }

    order_routes_.emplace(message.order_reference, symbol);
    ++stats_.add_orders;
    return true;
}

bool FeedHandler::apply(const OrderExecuted& message, std::string& error) {
    const auto route_it =
        order_routes_.find(message.order_reference);
    if (route_it == order_routes_.end()) {
        ++stats_.unknown_order_messages;
        return true;
    }

    const auto book_it = books_.find(route_it->second);
    if (book_it == books_.end()) {
        error = "missing book for executed order reference " +
                std::to_string(message.order_reference);
        return false;
    }

    if (!book_it->second.reduce_order(
            message.order_reference,
            static_cast<Quantity>(message.executed_shares)
        )) {
        error = "invalid execution for order reference " +
                std::to_string(message.order_reference);
        return false;
    }

    if (book_it->second.find_order(message.order_reference) == nullptr) {
        order_routes_.erase(route_it);
    }

    ++stats_.executions;
    return true;
}

bool FeedHandler::apply(const OrderCancel& message, std::string& error) {
    const auto route_it =
        order_routes_.find(message.order_reference);
    if (route_it == order_routes_.end()) {
        ++stats_.unknown_order_messages;
        return true;
    }

    const auto book_it = books_.find(route_it->second);
    if (book_it == books_.end()) {
        error = "missing book for canceled order reference " +
                std::to_string(message.order_reference);
        return false;
    }

    if (!book_it->second.reduce_order(
            message.order_reference,
            static_cast<Quantity>(message.canceled_shares)
        )) {
        error = "invalid cancellation for order reference " +
                std::to_string(message.order_reference);
        return false;
    }

    if (book_it->second.find_order(message.order_reference) == nullptr) {
        order_routes_.erase(route_it);
    }

    ++stats_.cancellations;
    return true;
}

bool FeedHandler::apply(const OrderDelete& message, std::string& error) {
    const auto route_it = order_routes_.find(message.order_reference);
    if (route_it == order_routes_.end()) {
        ++stats_.unknown_order_messages;
        return true;
    }

    const auto book_it = books_.find(route_it->second);
    if (book_it == books_.end() ||
        !book_it->second.cancel_order(message.order_reference)) {
        error = "failed to delete order reference " +
                std::to_string(message.order_reference);
        return false;
    }

    order_routes_.erase(route_it);
    ++stats_.deletions;
    return true;
}

bool FeedHandler::apply(const OrderReplace& message, std::string& error) {
    const auto route_it =
        order_routes_.find(message.original_order_reference);
    if (route_it == order_routes_.end()) {
        ++stats_.unknown_order_messages;
        return true;
    }

    if (message.new_order_reference == 0 || message.price == 0 ||
        message.shares == 0) {
        error = "invalid replace message";
        return false;
    }
    if (message.new_order_reference != message.original_order_reference &&
        order_routes_.contains(message.new_order_reference)) {
        error = "duplicate replacement order reference " +
                std::to_string(message.new_order_reference);
        return false;
    }

    const auto book_it = books_.find(route_it->second);
    if (book_it == books_.end()) {
        error = "missing book for replacement order reference " +
                std::to_string(message.original_order_reference);
        return false;
    }

    const Order* const original =
        book_it->second.find_order(message.original_order_reference);
    if (original == nullptr) {
        error = "missing original order for replacement reference " +
                std::to_string(message.original_order_reference);
        return false;
    }

    const Side side = original->side;
    const std::string symbol = route_it->second;

    if (!book_it->second.cancel_order(message.original_order_reference)) {
        error = "failed to cancel replaced order reference " +
                std::to_string(message.original_order_reference);
        return false;
    }
    order_routes_.erase(route_it);

    const ExecutionReport report = book_it->second.add_resting_order(Order{
        .id = message.new_order_reference,
        .side = side,
        .price = static_cast<Price>(message.price),
        .quantity = static_cast<Quantity>(message.shares),
    });

    if (!report.accepted) {
        error = "failed to add replacement order reference " +
                std::to_string(message.new_order_reference);
        return false;
    }

    order_routes_.emplace(message.new_order_reference, symbol);
    ++stats_.replacements;
    return true;
}

bool FeedHandler::apply(const TradeMessage& message, std::string& error) {
    static_cast<void>(message);
    static_cast<void>(error);
    ++stats_.trade_messages;
    return true;
}

OrderBook* FeedHandler::find_book(OrderReference order_reference) {
    const auto route_it = order_routes_.find(order_reference);
    if (route_it == order_routes_.end()) {
        return nullptr;
    }

    const auto book_it = books_.find(route_it->second);
    return book_it == books_.end() ? nullptr : &book_it->second;
}

const OrderBook* FeedHandler::find_book(
    OrderReference order_reference
) const {
    const auto route_it = order_routes_.find(order_reference);
    if (route_it == order_routes_.end()) {
        return nullptr;
    }

    const auto book_it = books_.find(route_it->second);
    return book_it == books_.end() ? nullptr : &book_it->second;
}

ReplayResult replay_itch(std::istream& input, FeedHandler& handler) {
    handler.reset();

    ReplayResult result;
    FramedReader reader;
    std::vector<std::byte> payload;

    while (true) {
        std::string error;
        const FrameStatus status = reader.next(input, payload, error);

        if (status == FrameStatus::EndOfStream) {
            break;
        }
        if (status == FrameStatus::Error) {
            result.ok = false;
            result.error_frame = result.frames_read + 1;
            result.error = std::move(error);
            break;
        }

        ++result.frames_read;

        ParseResult parsed = parse_message(payload);
        if (!parsed.ok) {
            result.ok = false;
            result.error_frame = result.frames_read;
            result.error = std::move(parsed.error);
            break;
        }

        if (!handler.apply(parsed.message, error)) {
            result.ok = false;
            result.error_frame = result.frames_read;
            result.error = std::move(error);
            break;
        }
    }

    result.stats = handler.stats();
    return result;
}

}  // namespace lob::itch
