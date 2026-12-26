#pragma once

#include "wirelens/pcap.hpp"

#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace wirelens {

struct Endpoint {
    std::array<std::uint8_t, 4> address{};
    std::uint16_t port{0};

    auto operator<=>(const Endpoint&) const = default;
};

struct Flow {
    Endpoint first;
    Endpoint second;

    auto operator<=>(const Flow&) const = default;
};

struct StreamId {
    Flow flow;
    bool reverse{false};

    auto operator<=>(const StreamId&) const = default;
};

[[nodiscard]] StreamId make_stream_id(
    const Endpoint& source,
    const Endpoint& destination
);

struct ReassemblyOptions {
    std::size_t max_streams{100'000};
    std::size_t max_buffered_bytes_per_stream{16U * 1024U * 1024U};
    std::size_t max_total_buffered_bytes{256U * 1024U * 1024U};
    bool capture_payload{false};
};

struct ReassemblyStats {
    std::uint64_t tcp_segments{0};
    std::uint64_t udp_datagrams{0};
    std::uint64_t payload_bytes{0};
    std::uint64_t out_of_order_segments{0};
    std::uint64_t retransmitted_segments{0};
    std::uint64_t retransmitted_bytes{0};
    std::uint64_t duplicate_bytes{0};
    std::uint64_t gaps_detected{0};
    std::uint64_t buffered_segments{0};
    std::uint64_t buffered_bytes{0};
    std::uint64_t dropped_segments{0};
    std::uint64_t rst_segments{0};
};

struct StreamSummary {
    StreamId id;
    Endpoint source;
    Endpoint destination;
    std::uint64_t payload_bytes{0};
    std::uint64_t segments{0};
    std::uint64_t out_of_order_segments{0};
    std::uint64_t retransmitted_segments{0};
    std::uint64_t buffered_bytes{0};
    std::uint64_t checksum{0};
    bool syn_seen{false};
    bool fin_seen{false};
    bool rst_seen{false};
};

class ReassemblyEngine {
public:
    explicit ReassemblyEngine(ReassemblyOptions options = {});

    void process_tcp(
        const Ipv4Packet& ipv4,
        const TcpSegment& segment
    );
    void process_udp(const UdpDatagram& datagram);

    [[nodiscard]] const ReassemblyStats& stats() const noexcept;
    [[nodiscard]] std::vector<StreamSummary> streams() const;
    [[nodiscard]] std::optional<StreamSummary> stream(
        const StreamId& id
    ) const;
    [[nodiscard]] std::span<const std::byte> payload(
        const StreamId& id
    ) const;

    [[nodiscard]] bool validate() const;

private:
    struct BufferedSegment {
        std::uint32_t offset{0};
        Bytes data;
        bool fin{false};
        bool rst{false};

        [[nodiscard]] std::uint32_t end_offset() const noexcept;
    };

    struct StreamState {
        Endpoint source;
        Endpoint destination;
        bool initialized{false};
        std::uint32_t base_sequence{0};
        std::uint32_t next_offset{0};
        bool syn_seen{false};
        bool fin_seen{false};
        bool rst_seen{false};
        std::uint64_t segments{0};
        std::uint64_t out_of_order_segments{0};
        std::uint64_t retransmitted_segments{0};
        std::uint64_t payload_bytes{0};
        std::uint64_t checksum{0};
        std::size_t buffered_bytes{0};
        std::map<std::uint32_t, BufferedSegment> pending;
        Bytes captured_payload;
    };

    ReassemblyOptions options_;
    ReassemblyStats stats_;
    std::map<StreamId, StreamState> streams_;

    [[nodiscard]] StreamState* find_or_create_stream(
        const Endpoint& source,
        const Endpoint& destination
    );

    void deliver(
        StreamState& state,
        std::uint32_t offset,
        std::span<const std::byte> data,
        bool fin,
        bool rst
    );
    void buffer_segment(
        StreamState& state,
        std::uint32_t offset,
        std::span<const std::byte> data,
        bool fin,
        bool rst
    );
    void drain_pending(StreamState& state);
    void append_payload(
        StreamState& state,
        std::span<const std::byte> data
    );
};

}  // namespace wirelens
