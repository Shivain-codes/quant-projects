#include "lob/order_book.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstdint>
#include <map>
#include <random>
#include <utility>
#include <vector>

namespace {

using lob::ExecutionReport;
using lob::Order;
using lob::OrderBook;
using lob::OrderId;
using lob::Price;
using lob::Quantity;
using lob::RejectReason;
using lob::Side;
using lob::Trade;

Order make_order(
    OrderId id,
    Side side,
    Price price,
    Quantity quantity
) {
    return Order{
        .id = id,
        .side = side,
        .price = price,
        .quantity = quantity,
    };
}

class ReferenceBook {
private:
    struct RestingOrder {
        Order order;
    };

    static ExecutionReport rejected(RejectReason reason) {
        ExecutionReport report;
        report.reject_reason = reason;
        return report;
    }

    auto find(OrderId order_id) {
        return std::find_if(
            orders_.begin(),
            orders_.end(),
            [order_id](const RestingOrder& resting) {
                return resting.order.id == order_id;
            }
        );
    }

    auto find(OrderId order_id) const {
        return std::find_if(
            orders_.begin(),
            orders_.end(),
            [order_id](const RestingOrder& resting) {
                return resting.order.id == order_id;
            }
        );
    }

public:
    ExecutionReport add(const Order& order) {
        if (order.id == 0) {
            return rejected(RejectReason::InvalidOrderId);
        }
        if (order.price <= 0) {
            return rejected(RejectReason::InvalidPrice);
        }
        if (order.quantity == 0) {
            return rejected(RejectReason::InvalidQuantity);
        }
        if (find(order.id) != orders_.end()) {
            return rejected(RejectReason::DuplicateOrderId);
        }

        ExecutionReport report;
        report.accepted = true;

        Order incoming = order;
        while (incoming.quantity > 0) {
            auto best = orders_.end();

            for (auto it = orders_.begin(); it != orders_.end(); ++it) {
                const Order& resting = it->order;
                if (resting.side == incoming.side) {
                    continue;
                }

                const bool crosses = incoming.side == Side::Buy
                    ? incoming.price >= resting.price
                    : incoming.price <= resting.price;
                if (!crosses) {
                    continue;
                }

                if (best == orders_.end()) {
                    best = it;
                    continue;
                }

                const bool better_price = incoming.side == Side::Buy
                    ? resting.price < best->order.price
                    : resting.price > best->order.price;
                if (better_price) {
                    best = it;
                }
            }

            if (best == orders_.end()) {
                break;
            }

            Order& resting = best->order;
            const Quantity executed = std::min(
                incoming.quantity,
                resting.quantity
            );
            report.trades.push_back(Trade{
                .aggressor_id = incoming.id,
                .resting_id = resting.id,
                .aggressor_side = incoming.side,
                .price = resting.price,
                .quantity = executed,
            });

            incoming.quantity -= executed;
            resting.quantity -= executed;
            if (resting.quantity == 0) {
                orders_.erase(best);
            }
        }

        if (incoming.quantity > 0) {
            orders_.push_back(RestingOrder{.order = incoming});
        }
        report.remaining_quantity = incoming.quantity;
        return report;
    }

    bool cancel(OrderId order_id) {
        const auto it = find(order_id);
        if (it == orders_.end()) {
            return false;
        }
        orders_.erase(it);
        return true;
    }

    bool reduce(OrderId order_id, Quantity quantity) {
        if (quantity == 0) {
            return false;
        }

        const auto it = find(order_id);
        if (it == orders_.end()) {
            return false;
        }

        if (quantity >= it->order.quantity) {
            orders_.erase(it);
        }
        else {
            it->order.quantity -= quantity;
        }
        return true;
    }

    ExecutionReport replace(
        OrderId order_id,
        Price new_price,
        Quantity new_quantity
    ) {
        const auto it = find(order_id);
        if (it == orders_.end()) {
            return rejected(RejectReason::InvalidOrderId);
        }
        if (new_price <= 0) {
            return rejected(RejectReason::InvalidPrice);
        }
        if (new_quantity == 0) {
            return rejected(RejectReason::InvalidQuantity);
        }

        const Side side = it->order.side;
        orders_.erase(it);
        return add(make_order(order_id, side, new_price, new_quantity));
    }

    std::vector<lob::DepthLevel> depth(
        Side side,
        std::size_t max_levels
    ) const {
        std::map<Price, lob::DepthLevel> levels;
        for (const RestingOrder& resting : orders_) {
            if (resting.order.side != side) {
                continue;
            }

            auto [it, inserted] = levels.try_emplace(
                resting.order.price,
                lob::DepthLevel{
                    .price = resting.order.price,
                    .quantity = 0,
                    .order_count = 0,
                }
            );
            static_cast<void>(inserted);
            it->second.quantity += resting.order.quantity;
            ++it->second.order_count;
        }

        std::vector<lob::DepthLevel> result;
        const auto append = [&result, max_levels](const auto& level) {
            if (result.size() < max_levels) {
                result.push_back(level.second);
            }
        };

        if (side == Side::Buy) {
            for (auto it = levels.rbegin(); it != levels.rend(); ++it) {
                append(*it);
            }
        }
        else {
            for (const auto& level : levels) {
                append(level);
            }
        }
        return result;
    }

    const Order* find_order(OrderId order_id) const {
        const auto it = find(order_id);
        return it == orders_.end() ? nullptr : &it->order;
    }

    std::size_t order_count() const {
        return orders_.size();
    }

private:
    std::vector<RestingOrder> orders_;
};

void expect_same_report(
    const ExecutionReport& actual,
    const ExecutionReport& expected
) {
    EXPECT_EQ(actual.accepted, expected.accepted);
    EXPECT_EQ(actual.reject_reason, expected.reject_reason);
    EXPECT_EQ(actual.remaining_quantity, expected.remaining_quantity);
    EXPECT_EQ(actual.trades, expected.trades);
}

TEST(OrderBookTest, RejectsInvalidAndDuplicateOrders) {
    OrderBook book;

    const ExecutionReport invalid_id = book.add_order(
        make_order(0, Side::Buy, 100, 10)
    );
    EXPECT_FALSE(invalid_id.accepted);
    EXPECT_EQ(invalid_id.reject_reason, RejectReason::InvalidOrderId);

    const ExecutionReport invalid_price = book.add_order(
        make_order(1, Side::Buy, 0, 10)
    );
    EXPECT_FALSE(invalid_price.accepted);
    EXPECT_EQ(invalid_price.reject_reason, RejectReason::InvalidPrice);

    const ExecutionReport invalid_quantity = book.add_order(
        make_order(1, Side::Buy, 100, 0)
    );
    EXPECT_FALSE(invalid_quantity.accepted);
    EXPECT_EQ(invalid_quantity.reject_reason, RejectReason::InvalidQuantity);

    ASSERT_TRUE(book.add_order(make_order(1, Side::Buy, 100, 10)).accepted);
    const ExecutionReport duplicate = book.add_order(
        make_order(1, Side::Sell, 101, 10)
    );
    EXPECT_FALSE(duplicate.accepted);
    EXPECT_EQ(duplicate.reject_reason, RejectReason::DuplicateOrderId);
    EXPECT_EQ(book.order_count(), 1U);
    EXPECT_TRUE(book.validate());
}

TEST(OrderBookTest, RestsNonCrossingOrdersAndReportsTopOfBook) {
    OrderBook book;

    ASSERT_TRUE(book.add_order(make_order(1, Side::Buy, 99, 10)).accepted);
    ASSERT_TRUE(book.add_order(make_order(2, Side::Sell, 102, 20)).accepted);
    ASSERT_TRUE(book.add_order(make_order(3, Side::Buy, 100, 30)).accepted);

    EXPECT_EQ(book.best_bid(), 100);
    EXPECT_EQ(book.best_ask(), 102);
    EXPECT_EQ(book.spread(), 2);
    EXPECT_EQ(book.quantity_at(Side::Buy, 100), 30U);
    EXPECT_EQ(book.order_count(), 3U);
    EXPECT_EQ(book.level_count(Side::Buy), 2U);
    EXPECT_EQ(book.level_count(Side::Sell), 1U);
    EXPECT_TRUE(book.validate());
}

TEST(OrderBookTest, MatchesAnOrderCompletelyAtRestingPrice) {
    OrderBook book;
    ASSERT_TRUE(book.add_order(make_order(1, Side::Sell, 101, 40)).accepted);

    const ExecutionReport report = book.add_order(
        make_order(2, Side::Buy, 102, 40)
    );

    ASSERT_TRUE(report.accepted);
    EXPECT_EQ(report.remaining_quantity, 0U);
    ASSERT_EQ(report.trades.size(), 1U);
    EXPECT_EQ(report.trades.front(), (Trade{
        .aggressor_id = 2,
        .resting_id = 1,
        .aggressor_side = Side::Buy,
        .price = 101,
        .quantity = 40,
    }));
    EXPECT_TRUE(book.empty());
    EXPECT_TRUE(book.validate());
}

TEST(OrderBookTest, RestsTheUnfilledPartOfAnIncomingOrder) {
    OrderBook book;
    ASSERT_TRUE(book.add_order(make_order(1, Side::Sell, 101, 10)).accepted);

    const ExecutionReport report = book.add_order(
        make_order(2, Side::Buy, 101, 25)
    );

    ASSERT_TRUE(report.accepted);
    EXPECT_EQ(report.remaining_quantity, 15U);
    ASSERT_EQ(report.trades.size(), 1U);
    EXPECT_EQ(report.trades.front().quantity, 10U);
    EXPECT_EQ(book.best_bid(), 101);
    EXPECT_EQ(book.best_ask(), std::nullopt);
    EXPECT_EQ(book.quantity_at(Side::Buy, 101), 15U);
    EXPECT_TRUE(book.validate());
}

TEST(OrderBookTest, LeavesTheUnfilledPartOfARestingOrderInPlace) {
    OrderBook book;
    ASSERT_TRUE(book.add_order(make_order(1, Side::Sell, 101, 50)).accepted);

    const ExecutionReport report = book.add_order(
        make_order(2, Side::Buy, 101, 20)
    );

    ASSERT_TRUE(report.accepted);
    EXPECT_EQ(report.remaining_quantity, 0U);
    ASSERT_EQ(report.trades.size(), 1U);
    EXPECT_EQ(report.trades.front().quantity, 20U);

    const Order* resting = book.find_order(1);
    ASSERT_NE(resting, nullptr);
    EXPECT_EQ(resting->quantity, 30U);
    EXPECT_EQ(book.quantity_at(Side::Sell, 101), 30U);
    EXPECT_TRUE(book.validate());
}

TEST(OrderBookTest, UsesPriceTimePriorityAcrossLevelsAndOrders) {
    OrderBook book;
    ASSERT_TRUE(book.add_order(make_order(1, Side::Sell, 101, 10)).accepted);
    ASSERT_TRUE(book.add_order(make_order(2, Side::Sell, 101, 20)).accepted);
    ASSERT_TRUE(book.add_order(make_order(3, Side::Sell, 102, 15)).accepted);

    const ExecutionReport report = book.add_order(
        make_order(4, Side::Buy, 102, 40)
    );

    ASSERT_TRUE(report.accepted);
    EXPECT_EQ(report.remaining_quantity, 0U);
    ASSERT_EQ(report.trades.size(), 3U);

    EXPECT_EQ(report.trades[0].resting_id, 1U);
    EXPECT_EQ(report.trades[0].price, 101);
    EXPECT_EQ(report.trades[0].quantity, 10U);

    EXPECT_EQ(report.trades[1].resting_id, 2U);
    EXPECT_EQ(report.trades[1].price, 101);
    EXPECT_EQ(report.trades[1].quantity, 20U);

    EXPECT_EQ(report.trades[2].resting_id, 3U);
    EXPECT_EQ(report.trades[2].price, 102);
    EXPECT_EQ(report.trades[2].quantity, 10U);

    const Order* remaining = book.find_order(3);
    ASSERT_NE(remaining, nullptr);
    EXPECT_EQ(remaining->quantity, 5U);
    EXPECT_EQ(book.order_count(), 1U);
    EXPECT_TRUE(book.validate());
}

TEST(OrderBookTest, SellAggressorMatchesHighestBidFirst) {
    OrderBook book;
    ASSERT_TRUE(book.add_order(make_order(1, Side::Buy, 99, 10)).accepted);
    ASSERT_TRUE(book.add_order(make_order(2, Side::Buy, 100, 10)).accepted);

    const ExecutionReport report = book.add_order(
        make_order(3, Side::Sell, 99, 15)
    );

    ASSERT_TRUE(report.accepted);
    ASSERT_EQ(report.trades.size(), 2U);
    EXPECT_EQ(report.trades[0].resting_id, 2U);
    EXPECT_EQ(report.trades[0].price, 100);
    EXPECT_EQ(report.trades[0].quantity, 10U);
    EXPECT_EQ(report.trades[1].resting_id, 1U);
    EXPECT_EQ(report.trades[1].price, 99);
    EXPECT_EQ(report.trades[1].quantity, 5U);
    EXPECT_EQ(book.best_bid(), 99);
    EXPECT_EQ(book.quantity_at(Side::Buy, 99), 5U);
    EXPECT_TRUE(book.validate());
}

TEST(OrderBookTest, CancelsOrdersAndAllowsIdReuse) {
    OrderBook book;
    ASSERT_TRUE(book.add_order(make_order(1, Side::Buy, 100, 10)).accepted);

    EXPECT_FALSE(book.cancel_order(999));
    EXPECT_TRUE(book.cancel_order(1));
    EXPECT_FALSE(book.cancel_order(1));
    EXPECT_TRUE(book.empty());
    EXPECT_TRUE(book.validate());

    EXPECT_TRUE(book.add_order(make_order(1, Side::Sell, 101, 5)).accepted);
    EXPECT_EQ(book.best_ask(), 101);
    EXPECT_TRUE(book.validate());
}

TEST(OrderBookTest, ReduceKeepsQueuePriority) {
    OrderBook book;
    ASSERT_TRUE(book.add_order(make_order(1, Side::Sell, 101, 10)).accepted);
    ASSERT_TRUE(book.add_order(make_order(2, Side::Sell, 101, 10)).accepted);
    ASSERT_TRUE(book.reduce_order(1, 6));

    const ExecutionReport report = book.add_order(
        make_order(3, Side::Buy, 101, 6)
    );

    ASSERT_EQ(report.trades.size(), 2U);
    EXPECT_EQ(report.trades[0].resting_id, 1U);
    EXPECT_EQ(report.trades[0].quantity, 4U);
    EXPECT_EQ(report.trades[1].resting_id, 2U);
    EXPECT_EQ(report.trades[1].quantity, 2U);
    EXPECT_TRUE(book.validate());
}

TEST(OrderBookTest, ReduceToZeroOrBeyondCancelsOrder) {
    OrderBook book;
    ASSERT_TRUE(book.add_order(make_order(1, Side::Buy, 100, 10)).accepted);
    EXPECT_FALSE(book.reduce_order(1, 0));
    EXPECT_TRUE(book.reduce_order(1, 10));
    EXPECT_TRUE(book.empty());

    ASSERT_TRUE(book.add_order(make_order(2, Side::Buy, 100, 10)).accepted);
    EXPECT_TRUE(book.reduce_order(2, 20));
    EXPECT_TRUE(book.empty());
    EXPECT_FALSE(book.reduce_order(2, 1));
    EXPECT_TRUE(book.validate());
}

TEST(OrderBookTest, ReplaceAtSamePriceLosesQueuePriority) {
    OrderBook book;
    ASSERT_TRUE(book.add_order(make_order(1, Side::Sell, 101, 10)).accepted);
    ASSERT_TRUE(book.add_order(make_order(2, Side::Sell, 101, 10)).accepted);

    const ExecutionReport replacement = book.replace_order(1, 101, 10);
    ASSERT_TRUE(replacement.accepted);
    EXPECT_TRUE(replacement.trades.empty());

    const ExecutionReport report = book.add_order(
        make_order(3, Side::Buy, 101, 10)
    );
    ASSERT_EQ(report.trades.size(), 1U);
    EXPECT_EQ(report.trades[0].resting_id, 2U);
    EXPECT_TRUE(book.validate());
}

TEST(OrderBookTest, InvalidReplaceLeavesOriginalOrderUnchanged) {
    OrderBook book;
    ASSERT_TRUE(book.add_order(make_order(1, Side::Sell, 101, 10)).accepted);

    const ExecutionReport report = book.replace_order(1, 0, 20);
    EXPECT_FALSE(report.accepted);
    EXPECT_EQ(report.reject_reason, RejectReason::InvalidPrice);

    const Order* original = book.find_order(1);
    ASSERT_NE(original, nullptr);
    EXPECT_EQ(original->price, 101);
    EXPECT_EQ(original->quantity, 10U);
    EXPECT_TRUE(book.validate());
}

TEST(OrderBookTest, ReplaceCanCrossAndReturnTrades) {
    OrderBook book;
    ASSERT_TRUE(book.add_order(make_order(1, Side::Sell, 101, 10)).accepted);
    ASSERT_TRUE(book.add_order(make_order(2, Side::Buy, 99, 20)).accepted);

    const ExecutionReport report = book.replace_order(2, 101, 15);
    ASSERT_TRUE(report.accepted);
    ASSERT_EQ(report.trades.size(), 1U);
    EXPECT_EQ(report.trades[0].aggressor_id, 2U);
    EXPECT_EQ(report.trades[0].resting_id, 1U);
    EXPECT_EQ(report.trades[0].quantity, 10U);
    EXPECT_EQ(report.remaining_quantity, 5U);
    EXPECT_EQ(book.best_bid(), 101);
    EXPECT_TRUE(book.validate());
}

TEST(OrderBookTest, AggregatesDepthInPriceOrder) {
    OrderBook book;
    ASSERT_TRUE(book.add_order(make_order(1, Side::Buy, 99, 10)).accepted);
    ASSERT_TRUE(book.add_order(make_order(2, Side::Buy, 100, 20)).accepted);
    ASSERT_TRUE(book.add_order(make_order(3, Side::Buy, 100, 30)).accepted);
    ASSERT_TRUE(book.add_order(make_order(4, Side::Sell, 103, 15)).accepted);
    ASSERT_TRUE(book.add_order(make_order(5, Side::Sell, 102, 25)).accepted);

    const std::vector<lob::DepthLevel> bids = book.depth(Side::Buy);
    ASSERT_EQ(bids.size(), 2U);
    EXPECT_EQ(bids[0], (lob::DepthLevel{
        .price = 100,
        .quantity = 50,
        .order_count = 2,
    }));
    EXPECT_EQ(bids[1], (lob::DepthLevel{
        .price = 99,
        .quantity = 10,
        .order_count = 1,
    }));

    const std::vector<lob::DepthLevel> asks = book.depth(Side::Sell);
    ASSERT_EQ(asks.size(), 2U);
    EXPECT_EQ(asks[0].price, 102);
    EXPECT_EQ(asks[1].price, 103);
    EXPECT_TRUE(book.depth(Side::Buy, 0).empty());
    EXPECT_TRUE(book.validate());
}

TEST(OrderBookTest, RestingInsertionSupportsLockedAndCrossedBooks) {
    OrderBook book;
    ASSERT_TRUE(book.add_resting_order(
        make_order(1, Side::Buy, 101, 10)
    ).accepted);
    ASSERT_TRUE(book.add_resting_order(
        make_order(2, Side::Sell, 100, 20)
    ).accepted);

    EXPECT_TRUE(book.validate());
    EXPECT_TRUE(book.is_crossed());
    EXPECT_EQ(book.best_bid(), 101);
    EXPECT_EQ(book.best_ask(), 100);
    EXPECT_EQ(book.spread(), -1);
    EXPECT_EQ(book.order_count(), 2U);
}

TEST(OrderBookTest, MoveOperationsPreserveOrderIndex) {
    OrderBook original;
    ASSERT_TRUE(original.add_order(
        make_order(1, Side::Buy, 99, 10)
    ).accepted);
    ASSERT_TRUE(original.add_order(
        make_order(2, Side::Sell, 101, 20)
    ).accepted);

    OrderBook moved(std::move(original));
    EXPECT_TRUE(moved.validate());
    EXPECT_TRUE(moved.cancel_order(1));
    EXPECT_EQ(moved.find_order(1), nullptr);
    ASSERT_NE(moved.find_order(2), nullptr);
    EXPECT_EQ(moved.find_order(2)->quantity, 20U);

    OrderBook assigned;
    ASSERT_TRUE(assigned.add_order(make_order(3, Side::Buy, 98, 5)).accepted);
    assigned = std::move(moved);

    EXPECT_TRUE(assigned.validate());
    EXPECT_EQ(assigned.order_count(), 1U);
    EXPECT_TRUE(assigned.cancel_order(2));
    EXPECT_TRUE(assigned.empty());
}

TEST(OrderBookTest, MatchesSimpleReferenceModelUnderRandomOperations) {
    OrderBook actual;
    ReferenceBook expected;
    std::mt19937_64 random(0xC0FFEE);

    for (std::size_t step = 0; step < 20'000; ++step) {
        const OrderId id = 1 + random() % 128;
        const auto operation = random() % 100;

        if (operation < 45) {
            const Side side = random() % 2 == 0 ? Side::Buy : Side::Sell;
            const Price price = 95 + static_cast<Price>(random() % 11);
            const Quantity quantity = 1 + random() % 30;
            const Order order = make_order(id, side, price, quantity);

            const ExecutionReport actual_report = actual.add_order(order);
            const ExecutionReport expected_report = expected.add(order);
            expect_same_report(actual_report, expected_report);
        }
        else if (operation < 65) {
            EXPECT_EQ(actual.cancel_order(id), expected.cancel(id));
        }
        else if (operation < 85) {
            const Quantity quantity = 1 + random() % 20;
            EXPECT_EQ(
                actual.reduce_order(id, quantity),
                expected.reduce(id, quantity)
            );
        }
        else {
            const Price price = 95 + static_cast<Price>(random() % 11);
            const Quantity quantity = 1 + random() % 30;
            const ExecutionReport actual_report = actual.replace_order(
                id,
                price,
                quantity
            );
            const ExecutionReport expected_report = expected.replace(
                id,
                price,
                quantity
            );
            expect_same_report(actual_report, expected_report);
        }

        ASSERT_EQ(actual.order_count(), expected.order_count())
            << "step " << step;
        ASSERT_EQ(actual.depth(Side::Buy, 20), expected.depth(Side::Buy, 20))
            << "step " << step;
        ASSERT_EQ(actual.depth(Side::Sell, 20), expected.depth(Side::Sell, 20))
            << "step " << step;

        const Order* actual_order = actual.find_order(id);
        const Order* expected_order = expected.find_order(id);
        ASSERT_EQ(actual_order == nullptr, expected_order == nullptr)
            << "step " << step;
        if (actual_order != nullptr && expected_order != nullptr) {
            ASSERT_EQ(*actual_order, *expected_order) << "step " << step;
        }
        ASSERT_TRUE(actual.validate()) << "step " << step;
    }
}

}  // namespace
