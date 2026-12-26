#pragma once

#include "lob/order_book.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <iosfwd>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <variant>
#include <vector>

namespace lob::itch {

using OrderReference = std::uint64_t;

enum class MessageType : char {
    SystemEvent = 'S',
    StockDirectory = 'R',
    AddOrder = 'A',
    AddOrderWithMpid = 'F',
    OrderExecuted = 'E',
    OrderExecutedWithPrice = 'C',
    OrderCancel = 'X',
    OrderDelete = 'D',
    OrderReplace = 'U',
    Trade = 'P',
};

struct Header {
    MessageType type{MessageType::SystemEvent};
    std::uint16_t stock_locate{0};
    std::uint16_t tracking_number{0};
    std::uint64_t timestamp{0};
};

struct SystemEvent {
    Header header;
    char event_code{'\0'};
};

struct StockDirectory {
    Header header;
    std::array<char, 8> stock{};
};

struct AddOrder {
    Header header;
    OrderReference order_reference{0};
    Side side{Side::Buy};
    std::uint32_t shares{0};
    std::array<char, 8> stock{};
    std::uint32_t price{0};
    bool has_mpid{false};
    std::array<char, 4> attribution{};
};

struct OrderExecuted {
    Header header;
    OrderReference order_reference{0};
    std::uint32_t executed_shares{0};
    std::uint64_t match_number{0};
    bool has_price{false};
    bool printable{false};
    std::uint32_t execution_price{0};
};

struct OrderCancel {
    Header header;
    OrderReference order_reference{0};
    std::uint32_t canceled_shares{0};
};

struct OrderDelete {
    Header header;
    OrderReference order_reference{0};
};

struct OrderReplace {
    Header header;
    OrderReference original_order_reference{0};
    OrderReference new_order_reference{0};
    std::uint32_t shares{0};
    std::uint32_t price{0};
};

struct TradeMessage {
    Header header;
    OrderReference order_reference{0};
    Side side{Side::Buy};
    std::uint32_t shares{0};
    std::array<char, 8> stock{};
    std::uint32_t price{0};
    std::uint64_t match_number{0};
};

struct UnknownMessage {
    Header header;
};

using Message = std::variant<
    UnknownMessage,
    SystemEvent,
    StockDirectory,
    AddOrder,
    OrderExecuted,
    OrderCancel,
    OrderDelete,
    OrderReplace,
    TradeMessage
>;

struct ParseResult {
    bool ok{false};
    Message message{UnknownMessage{}};
    std::string error;
};

// Returns the message length for supported ITCH 5.0 message types.
[[nodiscard]] std::optional<std::size_t> expected_message_length(
    char message_type
);

// Parses one message payload. The two-byte frame length is not included.
[[nodiscard]] ParseResult parse_message(
    std::span<const std::byte> payload
);

struct FeedStats {
    std::size_t parsed_messages{0};
    std::size_t add_orders{0};
    std::size_t executions{0};
    std::size_t cancellations{0};
    std::size_t deletions{0};
    std::size_t replacements{0};
    std::size_t trade_messages{0};
    std::size_t directory_messages{0};
    std::size_t unknown_messages{0};
    std::size_t unknown_order_messages{0};
};

class FeedHandler {
public:
    FeedHandler() = default;

    [[nodiscard]] bool apply(const Message& message, std::string& error);
    void reset();

    [[nodiscard]] const OrderBook* book_for(
        std::string_view symbol
    ) const;
    [[nodiscard]] std::vector<std::string> symbols() const;
    [[nodiscard]] std::size_t book_count() const noexcept;
    [[nodiscard]] std::size_t tracked_order_count() const noexcept;
    [[nodiscard]] const FeedStats& stats() const noexcept;

private:
    std::unordered_map<std::string, OrderBook> books_;
    std::unordered_map<OrderReference, std::string> order_routes_;
    std::unordered_map<std::uint16_t, std::string> locate_symbols_;
    FeedStats stats_;

    [[nodiscard]] bool apply(const UnknownMessage& message, std::string& error);
    [[nodiscard]] bool apply(const SystemEvent& message, std::string& error);
    [[nodiscard]] bool apply(const StockDirectory& message, std::string& error);
    [[nodiscard]] bool apply(const AddOrder& message, std::string& error);
    [[nodiscard]] bool apply(const OrderExecuted& message, std::string& error);
    [[nodiscard]] bool apply(const OrderCancel& message, std::string& error);
    [[nodiscard]] bool apply(const OrderDelete& message, std::string& error);
    [[nodiscard]] bool apply(const OrderReplace& message, std::string& error);
    [[nodiscard]] bool apply(const TradeMessage& message, std::string& error);

    [[nodiscard]] OrderBook* find_book(OrderReference order_reference);
    [[nodiscard]] const OrderBook* find_book(
        OrderReference order_reference
    ) const;
};

struct ReplayResult {
    std::size_t frames_read{0};
    FeedStats stats;
    bool ok{true};
    std::size_t error_frame{0};
    std::string error;
};

// Replays a stream of two-byte big-endian length-prefixed ITCH messages.
// The handler is reset before replay starts.
[[nodiscard]] ReplayResult replay_itch(
    std::istream& input,
    FeedHandler& handler
);

}  // namespace lob::itch
