#include "wirelens/pcap.hpp"

#include <array>
#include <istream>
#include <limits>

namespace wirelens {
namespace {

constexpr std::size_t kMaxCapturedLength = 64U * 1024U * 1024U;

[[nodiscard]] std::uint8_t byte_value(
    std::span<const std::byte> bytes,
    std::size_t offset
) {
    return std::to_integer<std::uint8_t>(bytes[offset]);
}

[[nodiscard]] std::uint16_t read_u16_be(
    std::span<const std::byte> bytes,
    std::size_t offset
) {
    return static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(byte_value(bytes, offset)) << 8U) |
        static_cast<std::uint16_t>(byte_value(bytes, offset + 1))
    );
}

[[nodiscard]] std::uint32_t read_u32(
    std::span<const std::byte> bytes,
    std::size_t offset,
    bool little_endian
) {
    if (little_endian) {
        return static_cast<std::uint32_t>(byte_value(bytes, offset)) |
               (static_cast<std::uint32_t>(byte_value(bytes, offset + 1))
                << 8U) |
               (static_cast<std::uint32_t>(byte_value(bytes, offset + 2))
                << 16U) |
               (static_cast<std::uint32_t>(byte_value(bytes, offset + 3))
                << 24U);
    }

    return (static_cast<std::uint32_t>(byte_value(bytes, offset)) << 24U) |
           (static_cast<std::uint32_t>(byte_value(bytes, offset + 1)) << 16U) |
           (static_cast<std::uint32_t>(byte_value(bytes, offset + 2)) << 8U) |
           static_cast<std::uint32_t>(byte_value(bytes, offset + 3));
}

[[nodiscard]] std::uint16_t read_u16(
    std::span<const std::byte> bytes,
    std::size_t offset,
    bool little_endian
) {
    if (little_endian) {
        return static_cast<std::uint16_t>(
            static_cast<std::uint16_t>(byte_value(bytes, offset)) |
            (static_cast<std::uint16_t>(byte_value(bytes, offset + 1)) << 8U)
        );
    }
    return read_u16_be(bytes, offset);
}

}  // namespace

bool PcapReader::open(std::istream& input, std::string& error) {
    input_ = &input;
    little_endian_ = false;
    nanosecond_resolution_ = false;
    info_ = PcapInfo{};

    std::array<std::byte, 4> magic{};
    input_->read(reinterpret_cast<char*>(magic.data()), 4);
    if (input_->gcount() != 4) {
        error = "failed to read the 4-byte PCAP magic";
        return false;
    }

    const auto b0 = std::to_integer<std::uint8_t>(magic[0]);
    const auto b1 = std::to_integer<std::uint8_t>(magic[1]);
    const auto b2 = std::to_integer<std::uint8_t>(magic[2]);
    const auto b3 = std::to_integer<std::uint8_t>(magic[3]);

    if (b0 == 0xD4 && b1 == 0xC3 && b2 == 0xB2 && b3 == 0xA1) {
        little_endian_ = true;
    }
    else if (b0 == 0xA1 && b1 == 0xB2 && b2 == 0xC3 && b3 == 0xD4) {
        little_endian_ = false;
    }
    else if (b0 == 0x4D && b1 == 0x3C && b2 == 0xB2 && b3 == 0xA1) {
        little_endian_ = true;
        nanosecond_resolution_ = true;
    }
    else if (b0 == 0xA1 && b1 == 0xB2 && b2 == 0x3C && b3 == 0x4D) {
        little_endian_ = false;
        nanosecond_resolution_ = true;
    }
    else {
        error = "unsupported capture magic; expected classic PCAP, not pcapng";
        return false;
    }

    std::array<std::byte, 20> rest{};
    input_->read(reinterpret_cast<char*>(rest.data()), 20);
    if (input_->gcount() != 20) {
        error = "truncated PCAP global header";
        return false;
    }

    const std::span<const std::byte> header(rest);
    info_.version_major = read_u16(header, 0, little_endian_);
    info_.version_minor = read_u16(header, 2, little_endian_);
    info_.timezone_offset = static_cast<std::int32_t>(
        read_u32(header, 4, little_endian_)
    );
    info_.timestamp_accuracy = read_u32(header, 8, little_endian_);
    info_.snapshot_length = read_u32(header, 12, little_endian_);
    info_.link_type = read_u32(header, 16, little_endian_);
    info_.little_endian = little_endian_;
    info_.nanosecond_resolution = nanosecond_resolution_;

    if (info_.version_major != 2 || info_.version_minor != 4) {
        error = "unsupported PCAP version " +
                std::to_string(info_.version_major) + "." +
                std::to_string(info_.version_minor);
        return false;
    }
    if (info_.snapshot_length == 0) {
        error = "PCAP snapshot length is zero";
        return false;
    }

    return true;
}

bool PcapReader::read_next(
    PcapPacket& packet,
    bool& end_of_file,
    std::string& error
) {
    end_of_file = false;
    if (input_ == nullptr) {
        error = "PCAP reader is not open";
        return false;
    }

    std::array<std::byte, 16> header{};
    input_->read(reinterpret_cast<char*>(header.data()), 16);
    const std::streamsize header_bytes = input_->gcount();

    if (header_bytes == 0 && input_->eof()) {
        end_of_file = true;
        return true;
    }
    if (header_bytes != 16) {
        error = "truncated PCAP packet header";
        return false;
    }

    const std::span<const std::byte> header_span(header);
    const std::uint32_t seconds =
        read_u32(header_span, 0, little_endian_);
    const std::uint32_t fraction =
        read_u32(header_span, 4, little_endian_);
    packet.captured_length = read_u32(header_span, 8, little_endian_);
    packet.original_length = read_u32(header_span, 12, little_endian_);

    if (packet.captured_length > kMaxCapturedLength) {
        error = "PCAP packet exceeds the 64 MiB capture limit";
        return false;
    }
    if (packet.original_length < packet.captured_length) {
        error = "PCAP original packet length is smaller than captured length";
        return false;
    }

    const std::uint64_t fraction_ns =
        static_cast<std::uint64_t>(fraction) *
        (nanosecond_resolution_ ? 1ULL : 1'000ULL);
    packet.timestamp_ns =
        static_cast<std::uint64_t>(seconds) * 1'000'000'000ULL + fraction_ns;
    packet.link_type = info_.link_type;

    packet.data.resize(packet.captured_length);
    if (packet.captured_length > 0) {
        input_->read(
            reinterpret_cast<char*>(packet.data.data()),
            static_cast<std::streamsize>(packet.data.size())
        );
        if (input_->gcount() !=
            static_cast<std::streamsize>(packet.data.size())) {
            error = "truncated PCAP packet payload";
            return false;
        }
    }

    return true;
}

const PcapInfo& PcapReader::info() const noexcept {
    return info_;
}

ParseStatus parse_ethernet_frame(
    std::span<const std::byte> bytes,
    EthernetFrame& frame,
    std::string& error
) {
    if (bytes.size() < 14) {
        error = "Ethernet frame is shorter than 14 bytes";
        return ParseStatus::Malformed;
    }

    for (std::size_t i = 0; i < 6; ++i) {
        frame.destination[i] = byte_value(bytes, i);
        frame.source[i] = byte_value(bytes, 6 + i);
    }

    std::size_t offset = 12;
    frame.ether_type = read_u16_be(bytes, offset);
    offset += 2;

    while (frame.ether_type == 0x8100 || frame.ether_type == 0x88A8) {
        if (bytes.size() < offset + 4) {
            error = "truncated VLAN tag";
            return ParseStatus::Malformed;
        }

        const std::uint16_t tci = read_u16_be(bytes, offset);
        if (frame.vlan_count < frame.vlan_ids.size()) {
            frame.vlan_ids[frame.vlan_count] =
                static_cast<std::uint16_t>(tci & 0x0FFFU);
        }
        ++frame.vlan_count;
        frame.ether_type = read_u16_be(bytes, offset + 2);
        offset += 4;
    }

    frame.payload = bytes.subspan(offset);
    return ParseStatus::Ok;
}

ParseStatus parse_ipv4_packet(
    std::span<const std::byte> bytes,
    Ipv4Packet& packet,
    std::string& error
) {
    if (bytes.size() < 20) {
        error = "IPv4 packet is shorter than 20 bytes";
        return ParseStatus::Malformed;
    }

    const std::uint8_t version_ihl = byte_value(bytes, 0);
    const std::uint8_t version = static_cast<std::uint8_t>(version_ihl >> 4U);
    const std::size_t header_length =
        static_cast<std::size_t>(version_ihl & 0x0FU) * 4U;

    if (version != 4 || header_length < 20 || header_length > bytes.size()) {
        error = "invalid IPv4 version or header length";
        return ParseStatus::Malformed;
    }

    packet.total_length = read_u16_be(bytes, 2);
    if (packet.total_length < header_length ||
        packet.total_length > bytes.size()) {
        error = "invalid or truncated IPv4 total length";
        return ParseStatus::Malformed;
    }

    packet.identification = read_u16_be(bytes, 4);
    packet.fragment_field = read_u16_be(bytes, 6);
    packet.ttl = byte_value(bytes, 8);
    packet.protocol = byte_value(bytes, 9);

    for (std::size_t i = 0; i < 4; ++i) {
        packet.source[i] = byte_value(bytes, 12 + i);
        packet.destination[i] = byte_value(bytes, 16 + i);
    }

    packet.payload = bytes.subspan(
        header_length,
        static_cast<std::size_t>(packet.total_length) - header_length
    );
    return ParseStatus::Ok;
}

ParseStatus parse_tcp_segment(
    std::span<const std::byte> bytes,
    TcpSegment& segment,
    std::string& error
) {
    if (bytes.size() < 20) {
        error = "TCP segment is shorter than 20 bytes";
        return ParseStatus::Malformed;
    }

    segment.source_port = read_u16_be(bytes, 0);
    segment.destination_port = read_u16_be(bytes, 2);
    segment.sequence = read_u32(bytes, 4, false);
    segment.acknowledgment = read_u32(bytes, 8, false);

    const std::size_t header_length =
        static_cast<std::size_t>(byte_value(bytes, 12) >> 4U) * 4U;
    if (header_length < 20 || header_length > bytes.size()) {
        error = "invalid TCP data offset";
        return ParseStatus::Malformed;
    }

    segment.flags = byte_value(bytes, 13);
    segment.window = read_u16_be(bytes, 14);
    segment.payload = bytes.subspan(header_length);
    return ParseStatus::Ok;
}

ParseStatus parse_udp_datagram(
    std::span<const std::byte> bytes,
    UdpDatagram& datagram,
    std::string& error
) {
    if (bytes.size() < 8) {
        error = "UDP datagram is shorter than 8 bytes";
        return ParseStatus::Malformed;
    }

    datagram.source_port = read_u16_be(bytes, 0);
    datagram.destination_port = read_u16_be(bytes, 2);
    datagram.length = read_u16_be(bytes, 4);

    if (datagram.length < 8 || datagram.length > bytes.size()) {
        error = "invalid or truncated UDP length";
        return ParseStatus::Malformed;
    }

    datagram.payload = bytes.subspan(
        8,
        static_cast<std::size_t>(datagram.length) - 8
    );
    return ParseStatus::Ok;
}

ParseStatus parse_packet(
    const PcapPacket& packet,
    ParsedPacket& parsed,
    std::string& error
) {
    parsed = ParsedPacket{};

    std::span<const std::byte> ipv4_bytes;
    if (packet.link_type == 1) {
        const ParseStatus ethernet_status =
            parse_ethernet_frame(packet.data, parsed.ethernet, error);
        if (ethernet_status != ParseStatus::Ok) {
            return ethernet_status;
        }

        if (parsed.ethernet.ether_type != 0x0800) {
            return ParseStatus::Unsupported;
        }
        ipv4_bytes = parsed.ethernet.payload;
    }
    else if (packet.link_type == 101 || packet.link_type == 228) {
        if (packet.data.empty()) {
            error = "raw IP packet is empty";
            return ParseStatus::Malformed;
        }
        if ((byte_value(packet.data, 0) >> 4U) != 4) {
            return ParseStatus::Unsupported;
        }
        ipv4_bytes = packet.data;
    }
    else {
        return ParseStatus::Unsupported;
    }

    parsed.ipv4.emplace();
    const ParseStatus ipv4_status =
        parse_ipv4_packet(ipv4_bytes, *parsed.ipv4, error);
    if (ipv4_status != ParseStatus::Ok) {
        return ipv4_status;
    }

    if (parsed.ipv4->fragmented()) {
        return ParseStatus::Fragment;
    }

    if (parsed.ipv4->protocol == 6) {
        parsed.tcp.emplace();
        return parse_tcp_segment(parsed.ipv4->payload, *parsed.tcp, error);
    }

    if (parsed.ipv4->protocol == 17) {
        parsed.udp.emplace();
        return parse_udp_datagram(parsed.ipv4->payload, *parsed.udp, error);
    }

    return ParseStatus::Unsupported;
}

bool Ipv4Packet::fragmented() const noexcept {
    return (fragment_field & 0x3FFFU) != 0;
}

bool TcpSegment::syn() const noexcept {
    return (flags & 0x02U) != 0;
}

bool TcpSegment::ack() const noexcept {
    return (flags & 0x10U) != 0;
}

bool TcpSegment::fin() const noexcept {
    return (flags & 0x01U) != 0;
}

bool TcpSegment::rst() const noexcept {
    return (flags & 0x04U) != 0;
}

bool TcpSegment::psh() const noexcept {
    return (flags & 0x08U) != 0;
}

}  // namespace wirelens
