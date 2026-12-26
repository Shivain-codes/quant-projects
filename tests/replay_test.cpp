#include "lob/replay.hpp"

#include <gtest/gtest.h>

#include <sstream>
#include <string>

namespace {

TEST(ReplayTest, ReplaysSampleAndWritesTrades) {
    std::istringstream input{
        "# sample\n"
        "ADD,1,BUY,9999,100\n"
        "ADD,2,BUY,10000,50\n"
        "ADD,3,SELL,10002,75\n"
        "ADD,4,SELL,10001,25\n"
        "ADD,5,BUY,10002,60\n"
        "CANCEL,2\n"
        "REDUCE,1,40\n"
        "REPLACE,3,10003,50\n"
    };
    std::ostringstream trades;

    lob::ReplayEngine engine;
    const lob::ReplayReport report = engine.run(input, &trades);

    ASSERT_TRUE(report.ok) << report.error;
    EXPECT_EQ(report.stats.lines_read, 9U);
    EXPECT_EQ(report.stats.commands_executed, 8U);
    EXPECT_EQ(report.stats.orders_added, 5U);
    EXPECT_EQ(report.stats.orders_cancelled, 1U);
    EXPECT_EQ(report.stats.orders_reduced, 1U);
    EXPECT_EQ(report.stats.orders_replaced, 1U);
    EXPECT_EQ(report.stats.rejected_commands, 0U);
    EXPECT_EQ(report.stats.trades_generated, 2U);

    EXPECT_EQ(
        trades.str(),
        "aggressor_id,resting_id,aggressor_side,price,quantity\n"
        "5,4,BUY,10001,25\n"
        "5,3,BUY,10002,35\n"
    );

    const lob::OrderBook& book = engine.book();
    EXPECT_EQ(book.order_count(), 2U);
    EXPECT_EQ(book.best_bid(), 9999);
    EXPECT_EQ(book.best_ask(), 10003);
    EXPECT_EQ(book.spread(), 4);
    EXPECT_TRUE(book.validate());
}

TEST(ReplayTest, EngineRejectionsAreCountedWithoutStoppingReplay) {
    std::istringstream input{
        "ADD,1,BUY,100,10\n"
        "ADD,1,SELL,101,10\n"
        "CANCEL,999\n"
        "REDUCE,999,5\n"
        "REPLACE,999,100,5\n"
    };

    lob::ReplayEngine engine;
    const lob::ReplayReport report = engine.run(input);

    EXPECT_TRUE(report.ok);
    EXPECT_EQ(report.stats.commands_executed, 5U);
    EXPECT_EQ(report.stats.orders_added, 1U);
    EXPECT_EQ(report.stats.rejected_commands, 4U);
    EXPECT_EQ(engine.book().order_count(), 1U);
}

TEST(ReplayTest, RejectsMalformedInputWithLineNumber) {
    const std::string invalid_inputs[] = {
        "ADD,1,BUY,100\n",
        "ADD,x,BUY,100,10\n",
        "ADD,1,HOLD,100,10\n",
        "ADD,1,BUY,100,10,extra\n",
        "CANCEL,1,2\n",
        "REDUCE,1,nope\n",
        "REPLACE,1,100\n",
        "UNKNOWN,1\n",
    };

    for (const std::string& text : invalid_inputs) {
        std::istringstream input{text};
        lob::ReplayEngine engine;
        const lob::ReplayReport report = engine.run(input);

        EXPECT_FALSE(report.ok) << text;
        EXPECT_EQ(report.error_line, 1U) << text;
        EXPECT_FALSE(report.error.empty()) << text;
    }
}

TEST(ReplayTest, ReportsTheCorrectLineAfterValidCommands) {
    std::istringstream input{
        "ADD,1,BUY,100,10\n"
        "CANCEL,1\n"
        "BAD\n"
    };

    lob::ReplayEngine engine;
    const lob::ReplayReport report = engine.run(input);

    EXPECT_FALSE(report.ok);
    EXPECT_EQ(report.error_line, 3U);
    EXPECT_EQ(report.stats.lines_read, 3U);
    EXPECT_EQ(report.stats.commands_executed, 2U);
}

TEST(ReplayTest, SameInputProducesSameTradesAndFinalBook) {
    const std::string text =
        "ADD,1,SELL,101,10\n"
        "ADD,2,SELL,101,20\n"
        "ADD,3,BUY,101,25\n"
        "ADD,4,BUY,100,5\n"
        "REDUCE,2,5\n"
        "REPLACE,4,102,10\n";

    lob::ReplayEngine first;
    lob::ReplayEngine second;
    std::istringstream first_input{text};
    std::istringstream second_input{text};
    std::ostringstream first_trades;
    std::ostringstream second_trades;

    const lob::ReplayReport first_report = first.run(
        first_input,
        &first_trades
    );
    const lob::ReplayReport second_report = second.run(
        second_input,
        &second_trades
    );

    ASSERT_TRUE(first_report.ok);
    ASSERT_TRUE(second_report.ok);
    EXPECT_EQ(first_trades.str(), second_trades.str());
    EXPECT_EQ(
        first.book().depth(lob::Side::Buy, 10),
        second.book().depth(lob::Side::Buy, 10)
    );
    EXPECT_EQ(
        first.book().depth(lob::Side::Sell, 10),
        second.book().depth(lob::Side::Sell, 10)
    );
}

}  // namespace
