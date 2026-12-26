# wirelens

A C++20 PCAP parser and TCP stream reassembly engine. It reads classic capture files, parses Ethernet, VLAN, IPv4, TCP, and UDP, and reconstructs bidirectional TCP payload streams from sequence numbers.

The project is a companion to the order-book and ITCH replay work in this repository. It focuses on a different part of market-data infrastructure: capture processing, network protocols, out-of-order data, and bounded memory use.

## Features

- Classic PCAP input with little-endian and big-endian files
- Microsecond and nanosecond timestamp formats
- Ethernet II, 802.1Q VLAN tags, and raw IPv4 link types
- IPv4, TCP, and UDP parsing with bounds checks
- Bidirectional TCP stream reconstruction
- SYN and FIN sequence-number handling
- Sequence-number wraparound support
- Out-of-order segment buffering
- Retransmission trimming and duplicate suppression
- Overlapping-segment handling
- Per-stream and global buffering limits
- Payload checksums and optional payload export
- Throughput benchmark and sanitizer coverage

## Build and test

From this directory:

```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

From the repository root:

```bash
cmake -S pcap-reassembly -B pcap-reassembly/build \
  -G Ninja \
  -DCMAKE_BUILD_TYPE=Release
cmake --build pcap-reassembly/build
ctest --test-dir pcap-reassembly/build --output-on-failure
```

Sanitizer build:

```bash
cmake -S . -B build-sanitize -G Ninja \
  -DCMAKE_BUILD_TYPE=Debug \
  -DWIRELEN_ENABLE_SANITIZERS=ON
cmake --build build-sanitize
ctest --test-dir build-sanitize --output-on-failure
```

Requirements are CMake 3.24, a C++20 compiler, and network access on the first test build to fetch GoogleTest.

## Usage

Generate the included synthetic sample:

```bash
python3 scripts/generate_sample_capture.py data/sample.pcap
./build/wirelens data/sample.pcap --list-streams
```

Export reassembled stream payloads and a manifest:

```bash
./build/wirelens capture.pcap --output-dir /tmp/streams
cat /tmp/streams/streams.csv
```

Other options:

```text
--list-streams     Print every stream instead of the first ten
--strict           Return a failure if malformed packets are present
--max-streams N    Limit the number of tracked stream directions
--output-dir DIR   Write each stream payload and streams.csv
```

Benchmark a capture:

```bash
./build/wirelens_bench capture.pcap --iterations 500
```

## Architecture

```text
PCAP file
   |
   v
PcapReader
   |  reads global header and packet records
   v
parse_packet
   |  Ethernet/VLAN or raw IPv4
   |  IPv4 -> TCP/UDP
   v
ReassemblyEngine
   |
   +-- canonical Flow key: unordered endpoint pair
   |
   +-- direction-specific StreamState
          |
          +-- base sequence and next relative offset
          +-- contiguous payload checksum/bytes
          +-- pending out-of-order segments
```

The reader streams packet records rather than loading the entire capture. Parsing uses spans into the current packet buffer. Payload bytes are copied only when they enter reassembly state or are exported.

Each direction of a connection has independent sequence state. The first SYN establishes the data sequence base. If capture starts midstream, the first observed payload byte establishes the base instead.

Relative offsets make sequence wraparound explicit:

```text
syn sequence = 0xFFFFFFFE
base         = 0xFFFFFFFF
next data    = 0xFFFFFFFF  -> offset 0
wrapped data = 0x00000002  -> offset 3
```

Out-of-order segments are buffered by relative offset. When the missing bytes arrive, the engine delivers the contiguous range and drains any newly completed segments. Retransmitted prefixes are trimmed before delivery. The pending map is bounded per stream and globally.

The engine can run without storing payloads. In that mode it still tracks sequence state, byte counts, and an FNV-1a checksum. `--output-dir` enables payload capture.

## Statistics

| Metric | Meaning |
|---|---|
| `out-of-order` | Segments that arrived beyond the next expected offset |
| `gaps detected` | Gap events observed while processing segments |
| `retransmitted segs` | Segments with bytes already delivered or covered |
| `retransmitted bytes` | Bytes trimmed because they overlapped delivered data |
| `duplicate bytes` | Bytes discarded as duplicates or covered by other segments |
| `buffered segments` | Segments still waiting for missing bytes at end of capture |
| `dropped segments` | Segments rejected by stream or buffering limits |

A capture can finish with buffered segments when it ends before the missing data arrives. That is a property of the capture, not an engine-invariant failure.

## Real-capture validation

The manual script downloads seven small captures from the Wireshark test-capture repository and runs wirelens on each. It also extracts the `http-ooo.pcap` stream and verifies the expected HTTP requests appear in order.

```bash
python3 scripts/test_real_captures.py ./build/wirelens
```

The script writes captures under `/tmp/wirelens-real-captures/`. It is not part of CTest because it needs network access.

| Capture | Packets | Streams | Reassembled bytes | Out-of-order | Retransmitted |
|---|---:|---:|---:|---:|---:|
| `gitOverTCP.pcap` | 4 | 2 | 278 | 0 | 0 |
| `http.pcap` | 1 | 1 | 153 | 0 | 0 |
| `http-ooo.pcap` | 16 | 1 | 287 | 4 | 1 |
| `http-ooo2.pcap` | 7 | 1 | 44 | 1 | 2 |
| `http2-data-reassembly.pcap` | 44 | 2 | 78,453 | 0 | 1 |
| `tcp-badsegments.pcap` | 25 | 2 | 192 | 9 | 2 |
| `tls-renegotiation.pcap` | 53 | 2 | 8,561 | 0 | 0 |

All captures produced valid engine state, including under ASan/UBSan. The `http-ooo.pcap` payload check verified 287 bytes in order, starting with `PUT /1 HTTP/1.1` and including `GET /2 HTTP/1.1`.

## Benchmark

One 500-iteration run on `http2-data-reassembly.pcap` using the Apple M4 development machine and Apple Clang 17:

| Metric | Result |
|---|---:|
| Capture size | 81,423 bytes |
| Packets per iteration | 44 |
| Elapsed | 0.049 s |
| Throughput | about 797 MiB/s |
| Packet rate | about 448,000 packets/s |
| Time per packet | about 2.23 us |

The benchmark includes PCAP reading, packet parsing, reassembly, and checksum calculation. It runs entirely from memory and does not include file I/O. Results vary with CPU, compiler, and background load.

## Verification

CTest has 23 checks: 22 GoogleTest cases plus the benchmark smoke test. Coverage includes:

- Little-endian and big-endian PCAP
- Microsecond and nanosecond timestamps
- Truncated global headers, packet headers, and payloads
- Ethernet, VLAN, IPv4, TCP, and UDP parsing
- Raw IPv4 link types
- Invalid header lengths and truncated payloads
- In-order and out-of-order streams
- Retransmitted prefixes and duplicate segments
- Overlapping out-of-order segments
- Sequence-number wraparound
- SYN payload and FIN handling
- Bidirectional streams
- Stream and buffer limits
- RST state
- 10,000 arbitrary packet-byte inputs
- 5,000 random TCP segment sequences with invariant checks

## Limitations

- Classic PCAP only; pcapng is not supported
- Ethernet, raw IPv4 (link type 101), and LINKTYPE_IPV4 (228) only
- IPv4 fragments are counted and skipped, not reassembled
- IPv6 packets are skipped as unsupported
- TCP and IP checksums are not validated
- TCP timestamps, SACK, and window scaling are not interpreted
- Streams larger than 4 GiB need sequence-space handling beyond the current relative-offset model
- Payload capture is disabled unless `--output-dir` is used

## Resume wording

> Built a C++20 PCAP parser and TCP stream reassembler with sequence-wrap handling, retransmission trimming, and bounded out-of-order buffering; passed 23 tests under ASan/UBSan and validated seven real Wireshark captures, including byte-for-byte HTTP payload verification.
