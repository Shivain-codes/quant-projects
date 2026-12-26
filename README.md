# orderbook_lab

A C++20 limit order book, price-time-priority matching engine, and market-data replay toolkit. It includes a binary NASDAQ ITCH 5.0 parser for reconstructing per-symbol order books and a CSV replay tool for exercising the matching engine.

The project focuses on correctness and measurement: integer-only prices, stable order iterators, bounds-checked binary parsing, randomized comparison against a reference model, sanitizer coverage, and latency benchmarks with explicit timer limitations.

## Companion project

`pcap-reassembly/` contains **wirelens**, a C++20 PCAP parser and TCP stream reassembler with out-of-order handling, retransmission trimming, and real-capture validation. It lives on the `project/pcap-reassembly` branch so the two projects can be evaluated independently.

## Features

- Price-time-priority matching for limit orders
- Partial fills, multi-level sweeps, and execution at the resting price
- Cancellation, quantity reduction, and cancel/replace semantics
- Expected O(1) order lookup by ID
- Separate per-symbol books for market-data reconstruction
- ITCH 5.0 parsing for add, execute, cancel, delete, replace, trade, system-event, and stock-directory messages
- Length-prefixed binary frame handling with truncation checks
- CSV replay with deterministic trade output
- Randomized comparison against a simple reference model
- AddressSanitizer and UndefinedBehaviorSanitizer support
- Latency benchmarks with mean, p50, p90, p99, and p99.9

## Project layout

```text
include/lob/
  order_book.hpp       Matching engine and book API
  replay.hpp           CSV replay API
  itch.hpp             ITCH parser and feed-handler API
src/
  order_book.cpp
  replay.cpp
  itch.cpp
apps/
  replay_main.cpp      CSV replay CLI
  itch_replay_main.cpp ITCH replay CLI
bench/
  order_book_bench.cpp
tests/
  order_book_test.cpp
  replay_test.cpp
  itch_test.cpp
scripts/
  generate_sample_itch.py
  test_real_itch.py
```

## Build

Requirements:

- CMake 3.24 or newer
- Ninja or another CMake generator
- A C++20 compiler
- Network access on the first test build, to fetch GoogleTest

```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

On Apple Silicon macOS with Homebrew:

```bash
brew install cmake ninja
```

Run tests with AddressSanitizer and UndefinedBehaviorSanitizer:

```bash
cmake -S . -B build-sanitize -G Ninja \
  -DCMAKE_BUILD_TYPE=Debug \
  -DLOB_ENABLE_SANITIZERS=ON
cmake --build build-sanitize
ctest --test-dir build-sanitize --output-on-failure
```

## ITCH 5.0 replay

The `itch_replay` tool reads a binary file containing two-byte big-endian length-prefixed ITCH messages. This framing is used by common ITCH historical-file distributions. Compressed files must be decompressed first.

Generate a small synthetic file and replay it:

```bash
python3 scripts/generate_sample_itch.py /tmp/sample.itch
./build/itch_replay /tmp/sample.itch AAPL
./build/itch_replay /tmp/sample.itch MSFT
```

For a historical file:

```bash
gzip -dc 01302019.NASDAQ_ITCH50.gz > /tmp/market.itch
./build/itch_replay /tmp/market.itch AAPL
```

The parser checks the complete length of supported messages before reading fields. Unknown message types are skipped using their frame length. The feed handler supports:

| Type | Message | Book action |
| --- | --- | --- |
| `A`, `F` | Add order | Insert a displayed order |
| `E`, `C` | Order executed | Reduce or remove the order |
| `X` | Order cancel | Reduce or remove the order |
| `D` | Order delete | Remove the order |
| `U` | Order replace | Remove the old reference and insert the new one |
| `P` | Trade | Count only; non-displayed trades do not alter the book |
| `S`, `R` | System event, stock directory | Count and process metadata |

Messages for order references that are not in the book are counted and skipped. That permits replay to start partway through a session without aborting on an execution for an order added before the capture began.

ITCH prices are four-byte integers with four implied decimal places. The engine stores them as integer ticks. For example, `1005000` represents `100.5000`. No floating-point conversion is used.

Feed reconstruction uses `add_resting_order`, not the matching engine. Feed messages describe orders that have already been processed by the exchange, so replay must not generate new trades. Books may also be locked or crossed; `validate()` checks structural integrity, while `is_crossed()` reports whether best bid is greater than or equal to best ask.

## CSV matching replay

The CSV tool exercises the matching engine directly:

```bash
./build/orderbook_replay data/sample_orders.csv
./build/orderbook_replay data/sample_orders.csv trades.csv
cat data/sample_orders.csv | ./build/orderbook_replay -
```

| Command | Fields | Meaning |
| --- | --- | --- |
| `ADD` | `id,BUY\|SELL,price,quantity` | Submit a limit order |
| `CANCEL` | `id` | Remove a resting order |
| `REDUCE` | `id,quantity` | Reduce quantity without losing queue priority |
| `REPLACE` | `id,price,quantity` | Cancel and re-add, losing queue priority |

Blank lines and lines starting with `#` are ignored. Malformed input stops replay with a line number. Valid commands rejected by the book increment `rejected_commands`.

The trade log has this format:

```text
aggressor_id,resting_id,aggressor_side,price,quantity
```

## Design

Each side of a book is a `std::map` from price to a FIFO `std::list` of orders. Bids use descending price order and asks use ascending price order. An `unordered_map` indexes live order IDs to their side, price, and stable list iterator.

| Operation | Complexity |
| --- | --- |
| Best bid or ask | O(1) |
| Order lookup by ID | Expected O(1) |
| Add at a new price level | O(log L) |
| Cancel | O(log L) expected |
| Reduce | O(log L) expected |
| Match one resting order | O(1) amortized plus output cost |

`N` is the number of resting orders and `L` is the number of price levels. Cancellation uses expected O(1) ID lookup plus O(log L) to locate the price level.

Matching walks the best opposite price level in FIFO order. A trade executes at the resting order's price, and an unfilled incoming remainder rests at its limit price. `REPLACE` moves the order to the back of its price queue even when price and quantity are unchanged.

The book is move-only because its index stores iterators into its lists. Copying it with a default copy operation would leave those iterators pointing into the source book. A move test verifies that the index remains valid after moves.

## Verification

The test suite has 38 tests. It covers:

- Rejection paths and invalid input
- Exact and partial fills
- Both aggressor sides and multi-level sweeps
- FIFO priority and queue-position changes
- Cancellation, reduction, replacement, and ID reuse
- Locked and crossed books
- Move operations and iterator-index integrity
- Every truncated prefix of every supported ITCH message
- Truncated frame headers and payloads
- Unknown ITCH message types and unknown order references
- Per-symbol routing and order-reference cleanup
- Deterministic CSV replay and malformed CSV input

The randomized test runs 20,000 mixed operations against the optimized book and a deliberately simple vector-based reference model. It compares trades, remaining quantities, depth, individual orders, and structural invariants after every operation.

Run a specific test:

```bash
./build/tests/lob_tests \
  --gtest_filter=OrderBookTest.MatchesSimpleReferenceModelUnderRandomOperations
```

## Real NASDAQ data validation

A manual integration test uses the official NASDAQ TotalView-ITCH 5.0 file
`01302019.NASDAQ_ITCH50.gz`. The full session file is several GiB, so the script
downloads a 16 MiB prefix with an HTTP range request, decompresses it, and keeps
only complete frames. It aborts if the server ignores the range request rather
than downloading the full file.

```bash
python3 scripts/test_real_itch.py ./build/itch_replay AAPL
```

The script writes its sample under `/tmp/orderbook-lab-real-itch/` and is not
part of CTest because it requires network access.

Result on the development Apple M4 with Apple Clang 17:

| Metric | Result |
| --- | ---:|
| Complete real ITCH frames | 1,437,632 |
| Decompressed sample size | 39.753 MiB |
| Reconstructed books | 1,222 |
| Books passing structural validation | 1,222 / 1,222 |
| Live orders at the end of the sample | 7,415 |
| Messages with unknown order references | 0 |
| Release throughput | about 211 MiB/s |

The ASan/UBSan build also replayed the sample successfully and validated all
books. This is a bounded prefix of one session, not a full-day replay. The
script prints throughput for the machine running it.

## Benchmarks

```bash
./build/orderbook_bench --iterations 200000
```

The benchmark warms up first, keeps 100,000 resting orders in the add/cancel book, and measures:

- Adding a non-marketable order
- Cancelling a resting order
- Matching one aggressive order against one resting order

Each operation is timed with `std::chrono::steady_clock`. On the Apple M4 used during development, the clock advances in roughly 42 ns steps, so samples below one tick can appear as zero and percentiles are quantized. The reported throughput is derived from mean per-operation latency and includes timer overhead. Record the CPU, compiler, build type, and background load with any result.

Example resume wording, with placeholders for your own measured values:

> Built a C++20 matching engine and ITCH 5.0 market-data replay tool with per-symbol order books; validated 38 tests, including 20,000 randomized operations against a reference model and truncation tests under ASan/UBSan; replayed 1.44 million real NASDAQ ITCH messages across 1,222 symbols with zero unresolved order references.

## Current limitations

- Limit orders only in the matching engine; no market orders or self-trade prevention
- ITCH support covers the book-related messages listed above, not every ITCH message type
- Only length-prefixed ITCH framing is accepted; transport protocols such as MoldUDP64 are not handled
- No persistence, networking, risk controls, or order-entry protocol
- `std::map` and `std::list` favor correctness and stable iterators over cache locality
- Replay is single-threaded and uses heap allocation for orders and trade reports

Useful next steps are an object pool for orders, a flat-price-level book for comparison, and an ITCH parser benchmark that measures throughput on a full session file.
