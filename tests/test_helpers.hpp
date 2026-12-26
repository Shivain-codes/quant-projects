#pragma once

#include "wirelens/pcap.hpp"
#include "wirelens/reassembly.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace wirelens::test {

inline void append_u8(Bytes& bytes, std::uint8_t value) {
    bytes.push_back(static_cast<std::byte>(value));
}

inline void append_u16_be(Bytes& bytes, std::uint16_t value) {
    append_u8(bytes, static_cast<std::uint8_t>(value >> 8U));
    append_u8(bytes, static_cast<std::uint8_t>(value & 0xFFU));
}

inline void append_u32_be(Bytes& bytes, std::uint32_t value) {
    append_u8(bytes, static_cast<std::uint8_t>(value >> 24U));
    append_u8(bytes, static_cast<std::uint8_t>((value >> 16U) & 0xFFU));
    append_u8(bytes, static_cast<std::uint8_t>((value >> 8U) & 0xFFU));
    append_u8(bytes, static_cast<std::uint8_t>(value & 0xFFU));
}

inline void append_u16(
    Bytes& bytes,
    std::uint16_t value,
    bool little_endian
) {
    if (little_endian) {
        append_u8(bytes, static_cast<std::uint8_t>(value & 0xFFU));
        append_u8(bytes, static_cast<std::uint8_t>(value >> 8U));
    }
    else {
        append_u16_be(bytes, value);
    }
}

inline void append_u32(
    Bytes& bytes,
    std::uint32_t value,
    bool little_endian
) {
    if (little_endian) {
        append_u8(bytes, static_cast<std::uint8_t>(value & 0xFFU));
        append_u8(bytes, static_cast<std::uint8_t>((value >> 8U) & 0xFFU));
        append_u8(bytes, static_cast<std::uint8_t>((value >> 16U) & 0xFFU));
        append_u8(bytes, static_cast<std::uint8_t>(value >> 24U));
    }
    else {
        append_u32_be(bytes, value);
    }
}

inline void append_ipv4(
    Bytes& bytes,
    const std::array<std::uint8_t, 4>& source,
    const std::array<std::uint8_t, 4>& destination
) {
    for (std::size_t i = 0; i < 4; ++i) {
        append_u8(bytes, source[i]);
    }
    for (std::size_t i = 0; i < 4; ++i) {
        append_u8(bytes, destination[i]);
    }
}

struct TcpPacketOptions {
    std::uint16_t identification{1};
    std::uint8_t ttl{64};
    std::uint16_t fragment_field{0x4000};
    std::uint16_t window{65535};
};

inline Bytes make_tcp_packet(
    const std::array<std::uint8_t, 4>& source_ip,
    const std::array<std::uint8_t, 4>& destination_ip,
    std::uint16_t source_port,
    std::uint16_t destination_port,
    std::uint32_t sequence,
    std::uint32_t acknowledgment,
    std::uint8_t flags,
    std::span<const std::byte> payload = {},
    const TcpPacketOptions& options = {}
) {
    Bytes bytes;
    bytes.reserve(54 + payload.size());

    for (std::size_t i = 0; i < 12; ++i) {
        append_u8(bytes, static_cast<std::uint8_t>(i));
    }
    append_u16_be(bytes, 0x0800);

    append_u8(bytes, 0x45);
    append_u8(bytes, 0x00);
    append_u16_be(
        bytes,
        static_cast<std::uint16_t>(20 + 20 + payload.size())
    );
    append_u16_be(bytes, options.identification);
    append_u16_be(bytes, options.fragment_field);
    append_u8(bytes, options.ttl);
    append_u8(bytes, 6);
    append_u16_be(bytes, 0);
    append_ipv4(bytes, source_ip, destination_ip);

    append_u16_be(bytes, source_port);
    append_u16_be(bytes, destination_port);
    append_u32_be(bytes, sequence);
    append_u32_be(bytes, acknowledgment);
    append_u8(bytes, 0x50);
    append_u8(bytes, flags);
    append_u16_be(bytes, options.window);
    append_u16_be(bytes, 0);
    append_u16_be(bytes, 0);

    bytes.insert(bytes.end(), payload.begin(), payload.end());
    return bytes;
}

inline Bytes make_udp_packet(
    const std::array<std::uint8_t, 4>& source_ip,
    const std::array<std::uint8_t, 4>& destination_ip,
    std::uint16_t source_port,
    std::uint16_t destination_port,
    std::span<const std::byte> payload
) {
    Bytes bytes;
    for (std::size_t i = 0; i < 12; ++i) {
        append_u8(bytes, static_cast<std::uint8_t>(i));
    }
    append_u16_be(bytes, 0x0800);

    append_u8(bytes, 0x45);
    append_u8(bytes, 0x00);
    append_u16_be(
        bytes,
        static_cast<std::uint16_t>(20 + 8 + payload.size())
    );
    append_u16_be(bytes, 1);
    append_u16_be(bytes, 0x4000);
    append_u8(bytes, 64);
    append_u8(bytes, 17);
    append_u16_be(bytes, 0);
    append_ipv4(bytes, source_ip, destination_ip);

    append_u16_be(bytes, source_port);
    append_u16_be(bytes, destination_port);
    append_u16_be(bytes, static_cast<std::uint16_t>(8 + payload.size()));
    append_u16_be(bytes, 0);
    bytes.insert(bytes.end(), payload.begin(), payload.end());
    return bytes;
}

inline Bytes make_pcap(
    const std::vector<Bytes>& packets,
    bool little_endian = true,
    bool nanosecond = false,
    std::uint32_t link_type = 1
) {
    Bytes bytes;

    if (little_endian && !nanosecond) {
        append_u8(bytes, 0xD4);
        append_u8(bytes, 0xC3);
        append_u8(bytes, 0xB2);
        append_u8(bytes, 0xA1);
    }
    else if (!little_endian && !nanosecond) {
        append_u8(bytes, 0xA1);
        append_u8(bytes, 0xB2);
        append_u8(bytes, 0xC3);
        append_u8(bytes, 0xD4);
    }
    else if (little_endian) {
        append_u8(bytes, 0x4D);
        append_u8(bytes, 0x3C);
        append_u8(bytes, 0xB2);
        append_u8(bytes, 0xA1);
    }
    else {
        append_u8(bytes, 0xA1);
        append_u8(bytes, 0xB2);
        append_u8(bytes, 0x3C);
        append_u8(bytes, 0x4D);
    }

    append_u16(bytes, 2, little_endian);
    append_u16(bytes, 4, little_endian);
    append_u32(bytes, 0, little_endian);
    append_u32(bytes, 0, little_endian);
    append_u32(bytes, 65535, little_endian);
    append_u32(bytes, link_type, little_endian);

    for (std::size_t i = 0; i < packets.size(); ++i) {
        append_u32(bytes, static_cast<std::uint32_t>(i + 1), little_endian);
        append_u32(bytes, nanosecond ? 2U : 2'000U, little_endian);
        append_u32(
            bytes,
            static_cast<std::uint32_t>(packets[i].size()),
            little_endian
        );
        append_u32(
            bytes,
            static_cast<std::uint32_t>(packets[i].size()),
            little_endian
        );
        bytes.insert(bytes.end(), packets[i].begin(), packets[i].end());
    }
    return bytes;
}

inline std::string as_string(const Bytes& bytes) {
    return std::string(
        reinterpret_cast<const char*>(bytes.data()),
        bytes.size()
    );
}

inline Bytes as_bytes(std::string_view text) {
    Bytes bytes;
    bytes.reserve(text.size());
    for (const char c : text) {
        bytes.push_back(static_cast<std::byte>(c));
    }
    return bytes;
}

inline std::istringstream as_stream(const Bytes& bytes) {
    return std::istringstream(as_string(bytes), std::ios::binary);
}

inline Ipv4Packet make_ipv4(
    const std::array<std::uint8_t, 4>& source,
    const std::array<std::uint8_t, 4>& destination
) {
    Ipv4Packet ipv4;
    ipv4.source = source;
    ipv4.destination = destination;
    return ipv4;
}

inline TcpSegment make_segment(
    std::uint16_t source_port,
    std::uint16_t destination_port,
    std::uint32_t sequence,
    std::uint8_t flags,
    std::span<const std::byte> payload = {}
) {
    TcpSegment segment;
    segment.source_port = source_port;
    segment.destination_port = destination_port;
    segment.sequence = sequence;
    segment.flags = flags;
    segment.payload = payload;
    return segment;
}

inline Endpoint make_endpoint(
    const std::array<std::uint8_t, 4>& address,
    std::uint16_t port
) {
    Endpoint endpoint;
    endpoint.address = address;
    endpoint.port = port;
    return endpoint;
}

}  // namespace wirelens::test
