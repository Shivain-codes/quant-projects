#pragma once

#include "lob/order_book.hpp"

#include <cstddef>
#include <iosfwd>
#include <string>

namespace lob {

struct ReplayStats {
    std::size_t lines_read{0};
    std::size_t commands_executed{0};
    std::size_t orders_added{0};
    std::size_t orders_cancelled{0};
    std::size_t orders_reduced{0};
    std::size_t orders_replaced{0};
    std::size_t rejected_commands{0};
    std::size_t trades_generated{0};
};

struct ReplayReport {
    ReplayStats stats;
    bool ok{true};
    std::size_t error_line{0};
    std::string error;
};

class ReplayEngine {
public:
    ReplayReport run(std::istream& input, std::ostream* trades_output = nullptr);
    void reset();

    [[nodiscard]] const OrderBook& book() const noexcept;

private:
    OrderBook book_;
};

}  // namespace lob
