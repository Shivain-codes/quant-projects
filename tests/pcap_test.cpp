#include "test_helpers.hpp"

#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <random>
#include <string>
#include <vector>

namespace {

using namespace wirelens;
using namespace wirelens::test;

TEST(PcapReaderTest, ReadsLittleEndianMicrosecondCapture) {
    const Bytes payload = as_bytes("GET / HTTP/1.1\r\n");
    const Bytes packet = make_tcp_packet(
        {192, 168, 1, 10},
        {93, 184, 216, 34},
        12345,
        80,
        1000,
        0,
        0x02,
        payload
    );
    const Bytes capture = make_pcap({packet});
    auto stream = as_stream(capture);

    PcapReader reader;
    std::string error;
    ASSERT_TRUE(reader.open(stream, error)) << error;
    EXPECT_EQ(reader.info().version_major, 2U);
    EXPECT_EQ(reader.info().version_minor, 4U);
    EXPECT_EQ(reader.info().link_type, 1U);
    EXPECT_TRUE(reader.info().little_endian);
    EXPECT_FALSE(reader.info().nanosecond_resolution);

    PcapPacket read_packet;
    bool end_of_file = false;
    ASSERT_TRUE(reader.read_next(read_packet, end_of_file, error)) << error;
    EXPECT_FALSE(end_of_file);
    EXPECT_EQ(read_packet.timestamp_ns, 1'002'000'000ULL);
    EXPECT_EQ(read_packet.captured_length, packet.size());
    EXPECT_EQ(read_packet.original_length, packet.size());
    EXPECT_EQ(read_packet.data, packet);

    ASSERT_TRUE(reader.read_next(read_packet, end_of_file, error)) << error;
    EXPECT_TRUE(end_of_file);
}

TEST(PcapReaderTest, ReadsBigEndianNanosecondCapture) {
    const Bytes packet = make_udp_packet(
        {10, 0, 0, 1},
        {10, 0, 0, 2},
        53,
        53,
        as_bytes("dns")
    );
    const Bytes capture = make_pcap({packet}, false, true);
    auto stream = as_stream(capture);

    PcapReader reader;
    std::string error;
    ASSERT_TRUE(reader.open(stream, error)) << error;
    EXPECT_FALSE(reader.info().little_endian);
    EXPECT_TRUE(reader.info().nanosecond_resolution);

    PcapPacket read_packet;
    bool end_of_file = false;
    ASSERT_TRUE(reader.read_next(read_packet, end_of_file, error)) << error;
    EXPECT_EQ(read_packet.timestamp_ns, 1'000'000'002ULL);
    EXPECT_EQ(read_packet.data, packet);
}

TEST(PcapReaderTest, RejectsBadMagicAndTruncatedHeaders) {
    Bytes bad_magic = {
        std::byte{0x0A},
        std::byte{0x0D},
        std::byte{0x0D},
        std::byte{0x0A},
        std::byte{0},
        std::byte{0},
        std::byte{0},
        std::byte{0},
    };
    auto bad_stream = as_stream(bad_magic);
    PcapReader reader;
    std::string error;
    EXPECT_FALSE(reader.open(bad_stream, error));

    const Bytes capture = make_pcap({});
    for (std::size_t length = 0; length < 24; ++length) {
        const Bytes truncated(capture.begin(), capture.begin() + length);
        auto truncated_stream = as_stream(truncated);
        PcapReader truncated_reader;
        EXPECT_FALSE(truncated_reader.open(truncated_stream, error))
            << "length " << length;
    }
}

TEST(PcapReaderTest, RejectsTruncatedPacketHeadersAndPayloads) {
    const Bytes packet = make_tcp_packet(
        {10, 0, 0, 1},
        {10, 0, 0, 2},
        1234,
        80,
        1,
        0,
        0x02,
        as_bytes("payload")
    );
    const Bytes capture = make_pcap({packet});

    for (std::size_t length = 24; length < capture.size(); ++length) {
        const Bytes truncated(capture.begin(), capture.begin() + length);
        auto stream = as_stream(truncated);
        PcapReader reader;
        std::string error;
        ASSERT_TRUE(reader.open(stream, error)) << error;

        PcapPacket read_packet;
        bool end_of_file = false;
        if (length == 24) {
            ASSERT_TRUE(reader.read_next(read_packet, end_of_file, error))
                << error;
            EXPECT_TRUE(end_of_file);
        }
        else {
            EXPECT_FALSE(reader.read_next(read_packet, end_of_file, error))
                << "truncated capture length " << length;
        }
    }
}

TEST(PacketParserTest, ParsesEthernetIpv4TcpAndPayload) {
    const Bytes payload = as_bytes("hello");
    const Bytes bytes = make_tcp_packet(
        {192, 168, 1, 10},
        {93, 184, 216, 34},
        12345,
        443,
        0xAABBCCDD,
        0x11223344,
        0x18,
        payload
    );

    PcapPacket packet;
    packet.data = bytes;
    ParsedPacket parsed;
    std::string error;
    const ParseStatus status = parse_packet(packet, parsed, error);

    ASSERT_EQ(status, ParseStatus::Ok) << error;
    ASSERT_TRUE(parsed.ipv4.has_value());
    ASSERT_TRUE(parsed.tcp.has_value());
    EXPECT_EQ(parsed.ethernet.ether_type, 0x0800);
    EXPECT_EQ(parsed.ipv4->source, (std::array<std::uint8_t, 4>{192, 168, 1, 10}));
    EXPECT_EQ(parsed.ipv4->destination,
              (std::array<std::uint8_t, 4>{93, 184, 216, 34}));
    EXPECT_EQ(parsed.ipv4->protocol, 6);
    EXPECT_EQ(parsed.tcp->source_port, 12345);
    EXPECT_EQ(parsed.tcp->destination_port, 443);
    EXPECT_EQ(parsed.tcp->sequence, 0xAABBCCDD);
    EXPECT_EQ(parsed.tcp->acknowledgment, 0x11223344);
    EXPECT_TRUE(parsed.tcp->ack());
    EXPECT_TRUE(parsed.tcp->psh());
    EXPECT_EQ(
        std::string(
            reinterpret_cast<const char*>(parsed.tcp->payload.data()),
            parsed.tcp->payload.size()
        ),
        "hello"
    );
}

TEST(PacketParserTest, ParsesVlanTags) {
    const Bytes inner = make_tcp_packet(
        {10, 0, 0, 1},
        {10, 0, 0, 2},
        1234,
        80,
        1,
        0,
        0x02
    );

    Bytes frame;
    for (std::size_t i = 0; i < 12; ++i) {
        append_u8(frame, static_cast<std::uint8_t>(i));
    }
    append_u16_be(frame, 0x8100);
    append_u16_be(frame, 42);
    append_u16_be(frame, 0x0800);
    frame.insert(frame.end(), inner.begin() + 14, inner.end());

    EthernetFrame ethernet;
    std::string error;
    const ParseStatus status = parse_ethernet_frame(frame, ethernet, error);

    ASSERT_EQ(status, ParseStatus::Ok) << error;
    EXPECT_EQ(ethernet.vlan_count, 1U);
    EXPECT_EQ(ethernet.vlan_ids[0], 42U);
    EXPECT_EQ(ethernet.ether_type, 0x0800);
}

TEST(PacketParserTest, ParsesUdpDatagrams) {
    const Bytes bytes = make_udp_packet(
        {10, 0, 0, 1},
        {8, 8, 8, 8},
        12345,
        53,
        as_bytes("dns")
    );

    PcapPacket packet;
    packet.data = bytes;
    ParsedPacket parsed;
    std::string error;
    ASSERT_EQ(parse_packet(packet, parsed, error), ParseStatus::Ok) << error;
    ASSERT_TRUE(parsed.udp.has_value());
    EXPECT_EQ(parsed.udp->source_port, 12345);
    EXPECT_EQ(parsed.udp->destination_port, 53);
    EXPECT_EQ(parsed.udp->length, 11U);
    EXPECT_EQ(
        std::string(
            reinterpret_cast<const char*>(parsed.udp->payload.data()),
            parsed.udp->payload.size()
        ),
        "dns"
    );
}

TEST(PacketParserTest, ParsesRawIpv4LinkTypes) {
    const Bytes ethernet_packet = make_tcp_packet(
        {10, 0, 0, 1},
        {10, 0, 0, 2},
        1234,
        80,
        1,
        0,
        0x02,
        as_bytes("raw")
    );
    const Bytes raw_ipv4(
        ethernet_packet.begin() + 14,
        ethernet_packet.end()
    );

    for (const std::uint32_t link_type : {101U, 228U}) {
        PcapPacket packet;
        packet.link_type = link_type;
        packet.data = raw_ipv4;
        ParsedPacket parsed;
        std::string error;

        ASSERT_EQ(parse_packet(packet, parsed, error), ParseStatus::Ok)
            << "link type " << link_type << ": " << error;
        ASSERT_TRUE(parsed.tcp.has_value());
        EXPECT_EQ(parsed.tcp->source_port, 1234);
        EXPECT_EQ(parsed.tcp->destination_port, 80);
        EXPECT_EQ(
            std::string(
                reinterpret_cast<const char*>(parsed.tcp->payload.data()),
                parsed.tcp->payload.size()
            ),
            "raw"
        );
    }
}

TEST(PacketParserTest, DetectsFragmentsAndUnsupportedProtocols) {
    TcpPacketOptions options;
    options.fragment_field = 0x2000;
    Bytes fragmented = make_tcp_packet(
        {10, 0, 0, 1},
        {10, 0, 0, 2},
        1234,
        80,
        1,
        0,
        0x02,
        {},
        options
    );

    PcapPacket packet;
    packet.data = fragmented;
    ParsedPacket parsed;
    std::string error;
    EXPECT_EQ(parse_packet(packet, parsed, error), ParseStatus::Fragment);

    Bytes non_ipv4 = make_udp_packet(
        {10, 0, 0, 1},
        {10, 0, 0, 2},
        1,
        2,
        {}
    );
    non_ipv4[12] = static_cast<std::byte>(0x86);
    non_ipv4[13] = static_cast<std::byte>(0xDD);
    packet.data = non_ipv4;
    EXPECT_EQ(parse_packet(packet, parsed, error), ParseStatus::Unsupported);
}

TEST(PacketParserTest, RejectsMalformedHeadersAndLengths) {
    const Bytes valid = make_tcp_packet(
        {10, 0, 0, 1},
        {10, 0, 0, 2},
        1234,
        80,
        1,
        0,
        0x02,
        as_bytes("abc")
    );

    PcapPacket packet;
    ParsedPacket parsed;
    std::string error;

    packet.data = Bytes(valid.begin(), valid.begin() + 10);
    EXPECT_EQ(parse_packet(packet, parsed, error), ParseStatus::Malformed);

    packet.data = valid;
    packet.data[14] = static_cast<std::byte>(0x44);
    EXPECT_EQ(parse_packet(packet, parsed, error), ParseStatus::Malformed);

    packet.data = valid;
    packet.data[16] = static_cast<std::byte>(0x10);
    packet.data[17] = static_cast<std::byte>(0x00);
    EXPECT_EQ(parse_packet(packet, parsed, error), ParseStatus::Malformed);

    packet.data = valid;
    packet.data[14 + 20 + 12] = static_cast<std::byte>(0x40);
    EXPECT_EQ(parse_packet(packet, parsed, error), ParseStatus::Malformed);

    Bytes udp = make_udp_packet(
        {10, 0, 0, 1},
        {10, 0, 0, 2},
        1,
        2,
        as_bytes("abc")
    );
    udp[14 + 20 + 4] = static_cast<std::byte>(0);
    udp[14 + 20 + 5] = static_cast<std::byte>(4);
    packet.data = udp;
    EXPECT_EQ(parse_packet(packet, parsed, error), ParseStatus::Malformed);
}

TEST(PacketParserTest, HandlesArbitraryBytesWithoutCrashing) {
    std::mt19937 random(0xC0FFEE);
    PcapPacket packet;
    ParsedPacket parsed;
    std::string error;

    for (std::size_t iteration = 0; iteration < 10'000; ++iteration) {
        const std::size_t length = random() % 160;
        packet.data.resize(length);
        for (std::byte& byte : packet.data) {
            byte = static_cast<std::byte>(random() & 0xFFU);
        }

        const std::uint32_t link_types[] = {1, 101, 228, 999};
        packet.link_type = link_types[random() % 4];
        const ParseStatus status =
            parse_packet(packet, parsed, error);

        EXPECT_TRUE(
            status == ParseStatus::Ok ||
            status == ParseStatus::Unsupported ||
            status == ParseStatus::Fragment ||
            status == ParseStatus::Malformed
        );
    }
}
}  // namespace
