#pragma once

#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <iosfwd>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace wirelens {

using Bytes = std::vector<std::byte>;

struct PcapInfo {
    std::uint16_t version_major{0};
    std::uint16_t version_minor{0};
    std::int32_t timezone_offset{0};
    std::uint32_t timestamp_accuracy{0};
    std::uint32_t snapshot_length{0};
    std::uint32_t link_type{0};
    bool little_endian{false};
    bool nanosecond_resolution{false};

    auto operator<=>(const PcapInfo&) const = default;
};

struct PcapPacket {
    std::uint64_t timestamp_ns{0};
    std::uint32_t captured_length{0};
    std::uint32_t original_length{0};
    std::uint32_t link_type{1};
    Bytes data;
};

class PcapReader {
public:
    PcapReader() = default;

    [[nodiscard]] bool open(std::istream& input, std::string& error);
    [[nodiscard]] bool read_next(
        PcapPacket& packet,
        bool& end_of_file,
        std::string& error
    );

    [[nodiscard]] const PcapInfo& info() const noexcept;

private:
    std::istream* input_{nullptr};
    PcapInfo info_;
    bool little_endian_{false};
    bool nanosecond_resolution_{false};
};

struct EthernetFrame {
    std::array<std::uint8_t, 6> source{};
    std::array<std::uint8_t, 6> destination{};
    std::uint16_t ether_type{0};
    std::uint16_t vlan_count{0};
    std::array<std::uint16_t, 2> vlan_ids{};
    std::span<const std::byte> payload;
};

struct Ipv4Packet {
    std::array<std::uint8_t, 4> source{};
    std::array<std::uint8_t, 4> destination{};
    std::uint8_t protocol{0};
    std::uint8_t ttl{0};
    std::uint16_t identification{0};
    std::uint16_t total_length{0};
    std::uint16_t fragment_field{0};
    std::span<const std::byte> payload;

    [[nodiscard]] bool fragmented() const noexcept;
};

struct TcpSegment {
    std::uint16_t source_port{0};
    std::uint16_t destination_port{0};
    std::uint32_t sequence{0};
    std::uint32_t acknowledgment{0};
    std::uint8_t flags{0};
    std::uint16_t window{0};
    std::span<const std::byte> payload;

    [[nodiscard]] bool syn() const noexcept;
    [[nodiscard]] bool ack() const noexcept;
    [[nodiscard]] bool fin() const noexcept;
    [[nodiscard]] bool rst() const noexcept;
    [[nodiscard]] bool psh() const noexcept;
};

struct UdpDatagram {
    std::uint16_t source_port{0};
    std::uint16_t destination_port{0};
    std::uint16_t length{0};
    std::span<const std::byte> payload;
};

struct ParsedPacket {
    EthernetFrame ethernet;
    std::optional<Ipv4Packet> ipv4;
    std::optional<TcpSegment> tcp;
    std::optional<UdpDatagram> udp;
};

enum class ParseStatus {
    Ok,
    Unsupported,
    Fragment,
    Malformed,
};

[[nodiscard]] ParseStatus parse_ethernet_frame(
    std::span<const std::byte> bytes,
    EthernetFrame& frame,
    std::string& error
);

[[nodiscard]] ParseStatus parse_ipv4_packet(
    std::span<const std::byte> bytes,
    Ipv4Packet& packet,
    std::string& error
);

[[nodiscard]] ParseStatus parse_tcp_segment(
    std::span<const std::byte> bytes,
    TcpSegment& segment,
    std::string& error
);

[[nodiscard]] ParseStatus parse_udp_datagram(
    std::span<const std::byte> bytes,
    UdpDatagram& datagram,
    std::string& error
);

[[nodiscard]] ParseStatus parse_packet(
    const PcapPacket& packet,
    ParsedPacket& parsed,
    std::string& error
);

}  // namespace wirelens
