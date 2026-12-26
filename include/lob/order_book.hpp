#pragma once

#include <compare>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <list>
#include <map>
#include <optional>
#include <unordered_map>
#include <vector>

namespace lob {

using OrderId = std::uint64_t;
using Price = std::int64_t;
using Quantity = std::uint64_t;

enum class Side : std::uint8_t {
    Buy,
    Sell,
};

struct Order {
    OrderId id{};
    Side side{Side::Buy};
    Price price{};
    Quantity quantity{};

    auto operator<=>(const Order&) const = default;
};

struct Trade {
    OrderId aggressor_id{};
    OrderId resting_id{};
    Side aggressor_side{Side::Buy};
    Price price{};
    Quantity quantity{};

    auto operator<=>(const Trade&) const = default;
};

enum class RejectReason : std::uint8_t {
    None,
    InvalidOrderId,
    InvalidPrice,
    InvalidQuantity,
    DuplicateOrderId,
};

struct ExecutionReport {
    bool accepted{false};
    RejectReason reject_reason{RejectReason::None};
    Quantity remaining_quantity{0};
    std::vector<Trade> trades;
};

struct DepthLevel {
    Price price{};
    Quantity quantity{};
    std::size_t order_count{};

    auto operator<=>(const DepthLevel&) const = default;
};

class OrderBook {
public:
    OrderBook() = default;
    OrderBook(const OrderBook&) = delete;
    OrderBook& operator=(const OrderBook&) = delete;
    OrderBook(OrderBook&&) = default;
    OrderBook& operator=(OrderBook&&) = default;

    [[nodiscard]] ExecutionReport add_order(const Order& order);
    // Inserts a resting order without matching. Intended for market-data
    // reconstruction, where locked or crossed books are valid states.
    [[nodiscard]] ExecutionReport add_resting_order(const Order& order);
    [[nodiscard]] bool cancel_order(OrderId order_id);
    [[nodiscard]] bool reduce_order(OrderId order_id, Quantity quantity);
    [[nodiscard]] ExecutionReport replace_order(
        OrderId order_id,
        Price new_price,
        Quantity new_quantity
    );

    [[nodiscard]] const Order* find_order(OrderId order_id) const;
    [[nodiscard]] std::optional<Price> best_bid() const;
    [[nodiscard]] std::optional<Price> best_ask() const;
    [[nodiscard]] std::optional<Price> spread() const;
    [[nodiscard]] Quantity quantity_at(Side side, Price price) const;
    [[nodiscard]] std::vector<DepthLevel> depth(
        Side side,
        std::size_t max_levels = 10
    ) const;

    [[nodiscard]] std::size_t order_count() const noexcept;
    [[nodiscard]] std::size_t level_count(Side side) const;
    [[nodiscard]] bool empty() const noexcept;
    [[nodiscard]] bool is_crossed() const;

    // Checks structural and index invariants. A crossed book is structurally
    // valid; use is_crossed() to detect locked or crossed markets.
    [[nodiscard]] bool validate() const;

private:
    using OrderList = std::list<Order>;

    struct PriceLevel {
        OrderList orders;
        Quantity total_quantity{0};
    };

    using BidLevels = std::map<Price, PriceLevel, std::greater<Price>>;
    using AskLevels = std::map<Price, PriceLevel, std::less<Price>>;

    struct OrderLocation {
        Side side;
        Price price;
        OrderList::iterator iterator;
    };

    BidLevels bids_;
    AskLevels asks_;
    std::unordered_map<OrderId, OrderLocation> locations_;

    template <typename Levels, typename Crosses>
    void match_against(
        Order& incoming,
        Levels& opposite_levels,
        Crosses crosses,
        std::vector<Trade>& trades
    );

    template <typename Levels>
    void erase_order(Levels& levels, const OrderLocation& location);

    void rest_order(const Order& order);
};

}  // namespace lob
