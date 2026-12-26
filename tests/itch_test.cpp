#include "lob/itch.hpp"

#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace {

using Bytes = std::vector<std::byte>;

void append_u8(Bytes& bytes, std::uint8_t value) {
    bytes.push_back(static_cast<std::byte>(value));
}

void append_u16(Bytes& bytes, std::uint16_t value) {
    append_u8(bytes, static_cast<std::uint8_t>(value >> 8U));
    append_u8(bytes, static_cast<std::uint8_t>(value & 0xFFU));
}

void append_u32(Bytes& bytes, std::uint32_t value) {
    append_u8(bytes, static_cast<std::uint8_t>(value >> 24U));
    append_u8(bytes, static_cast<std::uint8_t>((value >> 16U) & 0xFFU));
    append_u8(bytes, static_cast<std::uint8_t>((value >> 8U) & 0xFFU));
    append_u8(bytes, static_cast<std::uint8_t>(value & 0xFFU));
}

void append_u48(Bytes& bytes, std::uint64_t value) {
    for (int shift = 40; shift >= 0; shift -= 8) {
        append_u8(
            bytes,
            static_cast<std::uint8_t>((value >> shift) & 0xFFU)
        );
    }
}

void append_u64(Bytes& bytes, std::uint64_t value) {
    for (int shift = 56; shift >= 0; shift -= 8) {
        append_u8(
            bytes,
            static_cast<std::uint8_t>((value >> shift) & 0xFFU)
        );
    }
}

void append_chars(
    Bytes& bytes,
    std::string_view value,
    std::size_t width
) {
    for (std::size_t i = 0; i < width; ++i) {
        const char c = i < value.size() ? value[i] : ' ';
        append_u8(bytes, static_cast<std::uint8_t>(c));
    }
}

void append_header(
    Bytes& bytes,
    char type,
    std::uint16_t stock_locate = 7,
    std::uint16_t tracking_number = 42,
    std::uint64_t timestamp = 0x010203040506ULL
) {
    append_u8(bytes, static_cast<std::uint8_t>(type));
    append_u16(bytes, stock_locate);
    append_u16(bytes, tracking_number);
    append_u48(bytes, timestamp);
}

Bytes make_system_event(char event_code = 'O') {
    Bytes bytes;
    append_header(bytes, 'S');
    append_u8(bytes, static_cast<std::uint8_t>(event_code));
    return bytes;
}

Bytes make_stock_directory(std::string_view symbol = "AAPL") {
    Bytes bytes;
    append_header(bytes, 'R');
    append_chars(bytes, symbol, 8);
    bytes.resize(39, std::byte{0});
    return bytes;
}

Bytes make_add_order(
    std::uint64_t reference,
    char side,
    std::uint32_t shares,
    std::string_view symbol,
    std::uint32_t price,
    bool with_mpid = false,
    std::string_view mpid = {}
) {
    Bytes bytes;
    append_header(bytes, with_mpid ? 'F' : 'A');
    append_u64(bytes, reference);
    append_u8(bytes, static_cast<std::uint8_t>(side));
    append_u32(bytes, shares);
    append_chars(bytes, symbol, 8);
    append_u32(bytes, price);
    if (with_mpid) {
        append_chars(bytes, mpid, 4);
    }
    return bytes;
}

Bytes make_executed(
    std::uint64_t reference,
    std::uint32_t shares,
    bool with_price = false,
    std::uint32_t execution_price = 0
) {
    Bytes bytes;
    append_header(bytes, with_price ? 'C' : 'E');
    append_u64(bytes, reference);
    append_u32(bytes, shares);
    append_u64(bytes, 123456);
    if (with_price) {
        append_u8(bytes, static_cast<std::uint8_t>('Y'));
        append_u32(bytes, execution_price);
    }
    return bytes;
}

Bytes make_cancel(
    std::uint64_t reference,
    std::uint32_t canceled_shares
) {
    Bytes bytes;
    append_header(bytes, 'X');
    append_u64(bytes, reference);
    append_u32(bytes, canceled_shares);
    return bytes;
}

Bytes make_delete(std::uint64_t reference) {
    Bytes bytes;
    append_header(bytes, 'D');
    append_u64(bytes, reference);
    return bytes;
}

Bytes make_replace(
    std::uint64_t original_reference,
    std::uint64_t new_reference,
    std::uint32_t shares,
    std::uint32_t price
) {
    Bytes bytes;
    append_header(bytes, 'U');
    append_u64(bytes, original_reference);
    append_u64(bytes, new_reference);
    append_u32(bytes, shares);
    append_u32(bytes, price);
    return bytes;
}

Bytes make_trade(
    std::uint64_t reference,
    char side,
    std::uint32_t shares,
    std::string_view symbol,
    std::uint32_t price
) {
    Bytes bytes;
    append_header(bytes, 'P');
    append_u64(bytes, reference);
    append_u8(bytes, static_cast<std::uint8_t>(side));
    append_u32(bytes, shares);
    append_chars(bytes, symbol, 8);
    append_u32(bytes, price);
    append_u64(bytes, 987654);
    return bytes;
}

Bytes frame(const Bytes& payload) {
    Bytes framed;
    append_u16(framed, static_cast<std::uint16_t>(payload.size()));
    framed.insert(framed.end(), payload.begin(), payload.end());
    return framed;
}

void append_frame(Bytes& stream, const Bytes& payload) {
    const Bytes framed = frame(payload);
    stream.insert(stream.end(), framed.begin(), framed.end());
}

std::string as_string(const Bytes& bytes) {
    return std::string(
        reinterpret_cast<const char*>(bytes.data()),
        bytes.size()
    );
}

template <typename T>
const T& get_message(const lob::itch::ParseResult& result) {
    const T* message = std::get_if<T>(&result.message);
    if (message == nullptr) {
        ADD_FAILURE() << "unexpected ITCH message variant";
        static const T fallback{};
        return fallback;
    }
    return *message;
}

TEST(ItchParserTest, ReportsSupportedMessageLengths) {
    EXPECT_EQ(lob::itch::expected_message_length('S'), 12U);
    EXPECT_EQ(lob::itch::expected_message_length('R'), 39U);
    EXPECT_EQ(lob::itch::expected_message_length('A'), 36U);
    EXPECT_EQ(lob::itch::expected_message_length('F'), 40U);
    EXPECT_EQ(lob::itch::expected_message_length('E'), 31U);
    EXPECT_EQ(lob::itch::expected_message_length('C'), 36U);
    EXPECT_EQ(lob::itch::expected_message_length('X'), 23U);
    EXPECT_EQ(lob::itch::expected_message_length('D'), 19U);
    EXPECT_EQ(lob::itch::expected_message_length('U'), 35U);
    EXPECT_EQ(lob::itch::expected_message_length('P'), 44U);
    EXPECT_EQ(lob::itch::expected_message_length('Z'), std::nullopt);
}

TEST(ItchParserTest, ParsesAddOrderAndHeader) {
    const Bytes payload = make_add_order(
        0x0102030405060708ULL,
        'B',
        250,
        "AAPL",
        1'005'000,
        true,
        "NSDQ"
    );
    ASSERT_EQ(payload.size(), 40U);

    const lob::itch::ParseResult result = lob::itch::parse_message(payload);
    ASSERT_TRUE(result.ok) << result.error;

    const auto& message =
        get_message<lob::itch::AddOrder>(result);
    EXPECT_EQ(message.header.type, lob::itch::MessageType::AddOrderWithMpid);
    EXPECT_EQ(message.header.stock_locate, 7U);
    EXPECT_EQ(message.header.tracking_number, 42U);
    EXPECT_EQ(message.header.timestamp, 0x010203040506ULL);
    EXPECT_EQ(message.order_reference, 0x0102030405060708ULL);
    EXPECT_EQ(message.side, lob::Side::Buy);
    EXPECT_EQ(message.shares, 250U);
    EXPECT_EQ(message.price, 1'005'000U);
    EXPECT_TRUE(message.has_mpid);
    EXPECT_EQ(
        std::string_view(message.stock.data(), message.stock.size()),
        "AAPL    "
    );
    EXPECT_EQ(
        std::string_view(
            message.attribution.data(),
            message.attribution.size()
        ),
        "NSDQ"
    );
}

TEST(ItchParserTest, ParsesExecutionCancelDeleteAndReplace) {
    const auto executed = lob::itch::parse_message(
        make_executed(11, 25)
    );
    ASSERT_TRUE(executed.ok) << executed.error;
    const auto& execution =
        get_message<lob::itch::OrderExecuted>(executed);
    EXPECT_EQ(execution.order_reference, 11U);
    EXPECT_EQ(execution.executed_shares, 25U);
    EXPECT_EQ(execution.match_number, 123456U);
    EXPECT_FALSE(execution.has_price);

    const auto executed_with_price = lob::itch::parse_message(
        make_executed(12, 30, true, 999'000)
    );
    ASSERT_TRUE(executed_with_price.ok) << executed_with_price.error;
    const auto& priced =
        get_message<lob::itch::OrderExecuted>(executed_with_price);
    EXPECT_TRUE(priced.has_price);
    EXPECT_TRUE(priced.printable);
    EXPECT_EQ(priced.execution_price, 999'000U);

    const auto canceled = lob::itch::parse_message(make_cancel(13, 40));
    ASSERT_TRUE(canceled.ok) << canceled.error;
    const auto& cancel = get_message<lob::itch::OrderCancel>(canceled);
    EXPECT_EQ(cancel.order_reference, 13U);
    EXPECT_EQ(cancel.canceled_shares, 40U);

    const auto deleted = lob::itch::parse_message(make_delete(14));
    ASSERT_TRUE(deleted.ok) << deleted.error;
    EXPECT_EQ(
        get_message<lob::itch::OrderDelete>(deleted).order_reference,
        14U
    );

    const auto replaced = lob::itch::parse_message(
        make_replace(15, 16, 50, 1'002'000)
    );
    ASSERT_TRUE(replaced.ok) << replaced.error;
    const auto& replace =
        get_message<lob::itch::OrderReplace>(replaced);
    EXPECT_EQ(replace.original_order_reference, 15U);
    EXPECT_EQ(replace.new_order_reference, 16U);
    EXPECT_EQ(replace.shares, 50U);
    EXPECT_EQ(replace.price, 1'002'000U);
}

TEST(ItchParserTest, ParsesTradeSystemAndDirectoryMessages) {
    const auto trade = lob::itch::parse_message(
        make_trade(21, 'S', 100, "MSFT", 2'000'000)
    );
    ASSERT_TRUE(trade.ok) << trade.error;
    const auto& trade_message = get_message<lob::itch::TradeMessage>(trade);
    EXPECT_EQ(trade_message.order_reference, 21U);
    EXPECT_EQ(trade_message.side, lob::Side::Sell);
    EXPECT_EQ(trade_message.shares, 100U);
    EXPECT_EQ(trade_message.price, 2'000'000U);
    EXPECT_EQ(trade_message.match_number, 987654U);

    const auto system = lob::itch::parse_message(make_system_event());
    ASSERT_TRUE(system.ok) << system.error;
    EXPECT_EQ(get_message<lob::itch::SystemEvent>(system).event_code, 'O');

    const auto directory = lob::itch::parse_message(make_stock_directory());
    ASSERT_TRUE(directory.ok) << directory.error;
    const auto& directory_message =
        get_message<lob::itch::StockDirectory>(directory);
    EXPECT_EQ(
        std::string_view(
            directory_message.stock.data(),
            directory_message.stock.size()
        ),
        "AAPL    "
    );
}

TEST(ItchParserTest, RejectsEveryTruncatedPrefixOfSupportedMessages) {
    const std::vector<Bytes> messages = {
        make_system_event(),
        make_stock_directory(),
        make_add_order(1, 'B', 10, "AAPL", 100),
        make_add_order(2, 'S', 10, "AAPL", 101, true, "NSDQ"),
        make_executed(1, 5),
        make_executed(1, 5, true, 100),
        make_cancel(1, 5),
        make_delete(1),
        make_replace(1, 2, 10, 101),
        make_trade(1, 'B', 10, "AAPL", 100),
    };

    for (const Bytes& message : messages) {
        for (std::size_t length = 0; length < message.size(); ++length) {
            const Bytes truncated(message.begin(), message.begin() + length);
            const lob::itch::ParseResult result =
                lob::itch::parse_message(truncated);
            EXPECT_FALSE(result.ok)
                << "message size " << message.size()
                << ", truncated to " << length;
        }

        Bytes oversized = message;
        oversized.push_back(std::byte{0});
        EXPECT_FALSE(lob::itch::parse_message(oversized).ok);
    }
}

TEST(ItchParserTest, RejectsInvalidSideAndShortHeaders) {
    Bytes invalid_side = make_add_order(1, 'B', 10, "AAPL", 100);
    invalid_side[19] = static_cast<std::byte>('H');
    const lob::itch::ParseResult side_result =
        lob::itch::parse_message(invalid_side);
    EXPECT_FALSE(side_result.ok);

    const Bytes short_header(10, std::byte{0});
    const lob::itch::ParseResult short_result =
        lob::itch::parse_message(short_header);
    EXPECT_FALSE(short_result.ok);
}

TEST(ItchParserTest, UnknownMessageWithValidHeaderIsSkipped) {
    Bytes payload;
    append_header(payload, 'Z');
    payload.resize(20, std::byte{0});

    const lob::itch::ParseResult result = lob::itch::parse_message(payload);
    ASSERT_TRUE(result.ok) << result.error;
    EXPECT_NE(
        std::get_if<lob::itch::UnknownMessage>(&result.message),
        nullptr
    );
}

TEST(ItchReplayTest, ReadsLengthPrefixedFramesAndSkipsUnknownMessages) {
    Bytes stream;
    append_frame(stream, make_add_order(1, 'B', 100, "AAPL", 1'000'000));

    Bytes unknown;
    append_header(unknown, 'Z');
    unknown.resize(20, std::byte{0});
    append_frame(stream, unknown);

    append_frame(stream, make_executed(1, 40));

    std::istringstream input(as_string(stream), std::ios::binary);
    lob::itch::FeedHandler handler;
    const lob::itch::ReplayResult result =
        lob::itch::replay_itch(input, handler);

    ASSERT_TRUE(result.ok) << result.error;
    EXPECT_EQ(result.frames_read, 3U);
    EXPECT_EQ(result.stats.parsed_messages, 3U);
    EXPECT_EQ(result.stats.add_orders, 1U);
    EXPECT_EQ(result.stats.executions, 1U);
    EXPECT_EQ(result.stats.unknown_messages, 1U);

    const lob::OrderBook* book = handler.book_for("AAPL");
    ASSERT_NE(book, nullptr);
    ASSERT_NE(book->find_order(1), nullptr);
    EXPECT_EQ(book->find_order(1)->quantity, 60U);
    EXPECT_TRUE(book->validate());
}

TEST(ItchReplayTest, RejectsTruncatedFrameHeadersAndPayloads) {
    const Bytes valid = frame(
        make_add_order(1, 'B', 100, "AAPL", 1'000'000)
    );

    for (std::size_t length = 0; length < valid.size(); ++length) {
        const Bytes truncated(valid.begin(), valid.begin() + length);
        std::istringstream input(as_string(truncated), std::ios::binary);
        lob::itch::FeedHandler handler;
        const lob::itch::ReplayResult result =
            lob::itch::replay_itch(input, handler);

        if (length == 0) {
            EXPECT_TRUE(result.ok);
            EXPECT_EQ(result.frames_read, 0U);
        }
        else {
            EXPECT_FALSE(result.ok) << "truncated length " << length;
            EXPECT_EQ(result.error_frame, 1U);
        }
    }

    Bytes zero_length = {std::byte{0}, std::byte{0}};
    std::istringstream zero_input(as_string(zero_length), std::ios::binary);
    lob::itch::FeedHandler zero_handler;
    const lob::itch::ReplayResult zero_result =
        lob::itch::replay_itch(zero_input, zero_handler);
    EXPECT_FALSE(zero_result.ok);
}

TEST(ItchReplayTest, ReconstructsSeparateBooksWithoutMatching) {
    Bytes stream;
    append_frame(stream, make_stock_directory("AAPL"));
    append_frame(stream, make_add_order(1, 'B', 100, "AAPL", 1'000'000));
    append_frame(stream, make_add_order(2, 'S', 50, "AAPL", 1'010'000));
    append_frame(stream, make_executed(1, 30));
    append_frame(stream, make_cancel(2, 20));
    append_frame(stream, make_replace(2, 3, 40, 1'020'000));
    append_frame(stream, make_delete(1));
    append_frame(stream, make_add_order(4, 'B', 10, "MSFT", 500'000));
    append_frame(stream, make_add_order(5, 'B', 25, "AAPL", 1'030'000));
    append_frame(stream, make_trade(99, 'S', 5, "AAPL", 1'025'000));

    std::istringstream input(as_string(stream), std::ios::binary);
    lob::itch::FeedHandler handler;
    const lob::itch::ReplayResult result =
        lob::itch::replay_itch(input, handler);

    ASSERT_TRUE(result.ok) << result.error;
    EXPECT_EQ(result.frames_read, 10U);
    EXPECT_EQ(result.stats.add_orders, 4U);
    EXPECT_EQ(result.stats.executions, 1U);
    EXPECT_EQ(result.stats.cancellations, 1U);
    EXPECT_EQ(result.stats.replacements, 1U);
    EXPECT_EQ(result.stats.deletions, 1U);
    EXPECT_EQ(result.stats.trade_messages, 1U);
    EXPECT_EQ(result.stats.directory_messages, 1U);
    EXPECT_EQ(handler.book_count(), 2U);
    EXPECT_EQ(handler.tracked_order_count(), 3U);
    EXPECT_EQ(handler.symbols(), (std::vector<std::string>{"AAPL", "MSFT"}));

    const lob::OrderBook* aapl = handler.book_for("AAPL");
    ASSERT_NE(aapl, nullptr);
    EXPECT_TRUE(aapl->validate());
    EXPECT_TRUE(aapl->is_crossed());
    EXPECT_EQ(aapl->best_bid(), 1'030'000);
    EXPECT_EQ(aapl->best_ask(), 1'020'000);
    EXPECT_EQ(aapl->order_count(), 2U);
    EXPECT_EQ(aapl->quantity_at(lob::Side::Sell, 1'020'000), 40U);
    EXPECT_EQ(aapl->find_order(1), nullptr);
    EXPECT_EQ(aapl->find_order(2), nullptr);
    ASSERT_NE(aapl->find_order(3), nullptr);
    EXPECT_EQ(aapl->find_order(3)->side, lob::Side::Sell);

    const lob::OrderBook* msft = handler.book_for("MSFT");
    ASSERT_NE(msft, nullptr);
    EXPECT_EQ(msft->order_count(), 1U);
    EXPECT_FALSE(msft->is_crossed());
    EXPECT_TRUE(msft->validate());
}

TEST(ItchReplayTest, SkipsMessagesForUnknownOrderReferences) {
    Bytes stream;
    append_frame(stream, make_executed(999, 10));
    append_frame(stream, make_cancel(999, 5));
    append_frame(stream, make_delete(999));
    append_frame(stream, make_replace(999, 1000, 10, 100));

    std::istringstream input(as_string(stream), std::ios::binary);
    lob::itch::FeedHandler handler;
    const lob::itch::ReplayResult result =
        lob::itch::replay_itch(input, handler);

    ASSERT_TRUE(result.ok) << result.error;
    EXPECT_EQ(result.stats.unknown_order_messages, 4U);
    EXPECT_EQ(handler.tracked_order_count(), 0U);
}

TEST(ItchReplayTest, RemovesFilledAndCanceledOrdersFromRoutingIndex) {
    Bytes stream;
    append_frame(stream, make_add_order(1, 'B', 100, "AAPL", 1'000'000));
    append_frame(stream, make_add_order(2, 'S', 50, "AAPL", 1'010'000));
    append_frame(stream, make_executed(1, 100));
    append_frame(stream, make_cancel(2, 50));

    // The routing entries are gone, so these references can be inserted again.
    append_frame(stream, make_add_order(1, 'B', 25, "AAPL", 999'000));
    append_frame(stream, make_add_order(2, 'S', 10, "AAPL", 1'020'000));

    std::istringstream input(as_string(stream), std::ios::binary);
    lob::itch::FeedHandler handler;
    const lob::itch::ReplayResult result =
        lob::itch::replay_itch(input, handler);

    ASSERT_TRUE(result.ok) << result.error;
    EXPECT_EQ(result.stats.add_orders, 4U);
    EXPECT_EQ(result.stats.executions, 1U);
    EXPECT_EQ(result.stats.cancellations, 1U);
    EXPECT_EQ(handler.tracked_order_count(), 2U);

    const lob::OrderBook* book = handler.book_for("AAPL");
    ASSERT_NE(book, nullptr);
    EXPECT_EQ(book->order_count(), 2U);
    ASSERT_NE(book->find_order(1), nullptr);
    ASSERT_NE(book->find_order(2), nullptr);
    EXPECT_EQ(book->find_order(1)->quantity, 25U);
    EXPECT_EQ(book->find_order(2)->quantity, 10U);
    EXPECT_TRUE(book->validate());
}

TEST(ItchReplayTest, RejectsDuplicateOrderReferences) {
    Bytes stream;
    append_frame(stream, make_add_order(1, 'B', 100, "AAPL", 1'000'000));
    append_frame(stream, make_add_order(1, 'S', 50, "AAPL", 1'010'000));

    std::istringstream input(as_string(stream), std::ios::binary);
    lob::itch::FeedHandler handler;
    const lob::itch::ReplayResult result =
        lob::itch::replay_itch(input, handler);

    EXPECT_FALSE(result.ok);
    EXPECT_EQ(result.error_frame, 2U);
    EXPECT_NE(result.error.find("duplicate order reference"), std::string::npos);
}

TEST(ItchReplayTest, RejectsInvalidOrdersAndDirectoryEntries) {
    Bytes invalid_order_stream;
    append_frame(
        invalid_order_stream,
        make_add_order(1, 'B', 0, "AAPL", 1'000'000)
    );
    std::istringstream invalid_order_input(
        as_string(invalid_order_stream),
        std::ios::binary
    );
    lob::itch::FeedHandler invalid_order_handler;
    EXPECT_FALSE(
        lob::itch::replay_itch(invalid_order_input, invalid_order_handler).ok
    );

    Bytes invalid_directory_stream;
    append_frame(invalid_directory_stream, make_stock_directory("        "));
    std::istringstream invalid_directory_input(
        as_string(invalid_directory_stream),
        std::ios::binary
    );
    lob::itch::FeedHandler invalid_directory_handler;
    EXPECT_FALSE(
        lob::itch::replay_itch(
            invalid_directory_input,
            invalid_directory_handler
        ).ok
    );
}

}  // namespace
