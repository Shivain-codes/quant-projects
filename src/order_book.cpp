#include "lob/order_book.hpp"

#include <algorithm>
#include <iterator>

namespace lob {
namespace {

[[nodiscard]] ExecutionReport rejected(RejectReason reason) {
    ExecutionReport report;
    report.reject_reason = reason;
    return report;
}

}  // namespace

ExecutionReport OrderBook::add_order(const Order& order) {
    if (order.id == 0) {
        return rejected(RejectReason::InvalidOrderId);
    }
    if (order.price <= 0) {
        return rejected(RejectReason::InvalidPrice);
    }
    if (order.quantity == 0) {
        return rejected(RejectReason::InvalidQuantity);
    }
    if (locations_.contains(order.id)) {
        return rejected(RejectReason::DuplicateOrderId);
    }

    ExecutionReport report;
    report.accepted = true;

    Order incoming = order;

    if (incoming.side == Side::Buy) {
        match_against(
            incoming,
            asks_,
            [](Price limit_price, Price best_ask) {
                return limit_price >= best_ask;
            },
            report.trades
        );
    }
    else {
        match_against(
            incoming,
            bids_,
            [](Price limit_price, Price best_bid) {
                return limit_price <= best_bid;
            },
            report.trades
        );
    }

    if (incoming.quantity > 0) {
        rest_order(incoming);
    }

    report.remaining_quantity = incoming.quantity;
    return report;
}

ExecutionReport OrderBook::add_resting_order(const Order& order) {
    if (order.id == 0) {
        return rejected(RejectReason::InvalidOrderId);
    }
    if (order.price <= 0) {
        return rejected(RejectReason::InvalidPrice);
    }
    if (order.quantity == 0) {
        return rejected(RejectReason::InvalidQuantity);
    }
    if (locations_.contains(order.id)) {
        return rejected(RejectReason::DuplicateOrderId);
    }

    ExecutionReport report;
    report.accepted = true;
    report.remaining_quantity = order.quantity;
    rest_order(order);
    return report;
}

bool OrderBook::cancel_order(OrderId order_id) {
    const auto location_it = locations_.find(order_id);
    if (location_it == locations_.end()) {
        return false;
    }

    const OrderLocation location = location_it->second;
    if (location.side == Side::Buy) {
        erase_order(bids_, location);
    }
    else {
        erase_order(asks_, location);
    }
    return true;
}

bool OrderBook::reduce_order(OrderId order_id, Quantity quantity) {
    if (quantity == 0) {
        return false;
    }

    const auto location_it = locations_.find(order_id);
    if (location_it == locations_.end()) {
        return false;
    }

    const OrderLocation location = location_it->second;
    Order& order = *location.iterator;
    if (quantity >= order.quantity) {
        if (location.side == Side::Buy) {
            erase_order(bids_, location);
        }
        else {
            erase_order(asks_, location);
        }
        return true;
    }

    order.quantity -= quantity;

    if (location.side == Side::Buy) {
        const auto level_it = bids_.find(location.price);
        level_it->second.total_quantity -= quantity;
    }
    else {
        const auto level_it = asks_.find(location.price);
        level_it->second.total_quantity -= quantity;
    }
    return true;
}

ExecutionReport OrderBook::replace_order(
    OrderId order_id,
    Price new_price,
    Quantity new_quantity
) {
    const auto location_it = locations_.find(order_id);
    if (location_it == locations_.end()) {
        return rejected(RejectReason::InvalidOrderId);
    }
    if (new_price <= 0) {
        return rejected(RejectReason::InvalidPrice);
    }
    if (new_quantity == 0) {
        return rejected(RejectReason::InvalidQuantity);
    }

    const Order replacement{
        .id = order_id,
        .side = location_it->second.side,
        .price = new_price,
        .quantity = new_quantity,
    };

    // Cancel/replace always creates a new FIFO position, even at the same price.
    if (!cancel_order(order_id)) {
        return rejected(RejectReason::InvalidOrderId);
    }
    return add_order(replacement);
}

const Order* OrderBook::find_order(OrderId order_id) const {
    const auto location_it = locations_.find(order_id);
    if (location_it == locations_.end()) {
        return nullptr;
    }
    return &(*location_it->second.iterator);
}

std::optional<Price> OrderBook::best_bid() const {
    if (bids_.empty()) {
        return std::nullopt;
    }
    return bids_.begin()->first;
}

std::optional<Price> OrderBook::best_ask() const {
    if (asks_.empty()) {
        return std::nullopt;
    }
    return asks_.begin()->first;
}

std::optional<Price> OrderBook::spread() const {
    const auto bid = best_bid();
    const auto ask = best_ask();
    if (!bid.has_value() || !ask.has_value()) {
        return std::nullopt;
    }
    return *ask - *bid;
}

Quantity OrderBook::quantity_at(Side side, Price price) const {
    if (side == Side::Buy) {
        const auto level_it = bids_.find(price);
        return level_it == bids_.end() ? 0 : level_it->second.total_quantity;
    }

    const auto level_it = asks_.find(price);
    return level_it == asks_.end() ? 0 : level_it->second.total_quantity;
}

std::vector<DepthLevel> OrderBook::depth(
    Side side,
    std::size_t max_levels
) const {
    std::vector<DepthLevel> result;
    result.reserve(std::min(max_levels, level_count(side)));

    const auto append_levels = [&result, max_levels](const auto& levels) {
        for (const auto& [price, level] : levels) {
            if (result.size() == max_levels) {
                break;
            }
            result.push_back(DepthLevel{
                .price = price,
                .quantity = level.total_quantity,
                .order_count = level.orders.size(),
            });
        }
    };

    if (side == Side::Buy) {
        append_levels(bids_);
    }
    else {
        append_levels(asks_);
    }
    return result;
}

std::size_t OrderBook::order_count() const noexcept {
    return locations_.size();
}

std::size_t OrderBook::level_count(Side side) const {
    return side == Side::Buy ? bids_.size() : asks_.size();
}

bool OrderBook::empty() const noexcept {
    return locations_.empty();
}

bool OrderBook::is_crossed() const {
    const auto bid = best_bid();
    const auto ask = best_ask();
    return bid.has_value() && ask.has_value() && *bid >= *ask;
}

bool OrderBook::validate() const {
    std::size_t indexed_orders = 0;

    const auto validate_levels = [this, &indexed_orders](
                                     const auto& levels,
                                     Side expected_side
                                 ) {
        for (const auto& [price, level] : levels) {
            if (level.orders.empty()) {
                return false;
            }

            Quantity level_quantity = 0;
            for (const Order& order : level.orders) {
                if (order.id == 0 || order.price != price ||
                    order.side != expected_side || order.quantity == 0) {
                    return false;
                }

                const auto location_it = locations_.find(order.id);
                if (location_it == locations_.end()) {
                    return false;
                }

                const OrderLocation& location = location_it->second;
                if (location.side != expected_side ||
                    location.price != price || &(*location.iterator) != &order) {
                    return false;
                }

                level_quantity += order.quantity;
                ++indexed_orders;
            }

            if (level_quantity != level.total_quantity) {
                return false;
            }
        }
        return true;
    };

    if (!validate_levels(bids_, Side::Buy) ||
        !validate_levels(asks_, Side::Sell)) {
        return false;
    }

    if (indexed_orders != locations_.size()) {
        return false;
    }

    return true;
}

template <typename Levels, typename Crosses>
void OrderBook::match_against(
    Order& incoming,
    Levels& opposite_levels,
    Crosses crosses,
    std::vector<Trade>& trades
) {
    while (incoming.quantity > 0 && !opposite_levels.empty()) {
        auto level_it = opposite_levels.begin();
        if (!crosses(incoming.price, level_it->first)) {
            break;
        }

        PriceLevel& level = level_it->second;
        while (incoming.quantity > 0 && !level.orders.empty()) {
            auto resting_it = level.orders.begin();
            Order& resting = *resting_it;
            const Quantity executed = std::min(
                incoming.quantity,
                resting.quantity
            );

            trades.push_back(Trade{
                .aggressor_id = incoming.id,
                .resting_id = resting.id,
                .aggressor_side = incoming.side,
                .price = level_it->first,
                .quantity = executed,
            });

            incoming.quantity -= executed;
            resting.quantity -= executed;
            level.total_quantity -= executed;

            if (resting.quantity == 0) {
                locations_.erase(resting.id);
                level.orders.erase(resting_it);
            }
        }

        if (level.orders.empty()) {
            opposite_levels.erase(level_it);
        }
    }
}

template <typename Levels>
void OrderBook::erase_order(Levels& levels, const OrderLocation& location) {
    const auto level_it = levels.find(location.price);
    if (level_it == levels.end()) {
        return;
    }

    PriceLevel& level = level_it->second;
    const OrderId order_id = location.iterator->id;
    level.total_quantity -= location.iterator->quantity;
    level.orders.erase(location.iterator);
    locations_.erase(order_id);

    if (level.orders.empty()) {
        levels.erase(level_it);
    }
}

void OrderBook::rest_order(const Order& order) {
    const auto add_to_levels = [this, &order](auto& levels) {
        auto [level_it, inserted] = levels.try_emplace(order.price);
        static_cast<void>(inserted);

        PriceLevel& level = level_it->second;
        level.orders.push_back(order);
        level.total_quantity += order.quantity;

        const auto order_it = std::prev(level.orders.end());
        locations_.emplace(
            order.id,
            OrderLocation{
                .side = order.side,
                .price = order.price,
                .iterator = order_it,
            }
        );
    };

    if (order.side == Side::Buy) {
        add_to_levels(bids_);
    }
    else {
        add_to_levels(asks_);
    }
}

}  // namespace lob
