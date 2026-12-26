#include "test_helpers.hpp"

#include <gtest/gtest.h>

#include <cstdint>
#include <random>
#include <string>
#include <vector>

namespace {

using namespace wirelens;
using namespace wirelens::test;

constexpr std::uint8_t kSyn = 0x02;
constexpr std::uint8_t kAck = 0x10;
constexpr std::uint8_t kFin = 0x01;
constexpr std::uint8_t kRst = 0x04;

const std::array<std::uint8_t, 4> kClientIp{10, 0, 0, 1};
const std::array<std::uint8_t, 4> kServerIp{10, 0, 0, 2};
constexpr std::uint16_t kClientPort = 12345;
constexpr std::uint16_t kServerPort = 80;

std::string payload_string(
    const ReassemblyEngine& engine,
    const StreamId& id
) {
    const auto payload = engine.payload(id);
    return std::string(
        reinterpret_cast<const char*>(payload.data()),
        payload.size()
    );
}

TEST(ReassemblyTest, ReassemblesInOrderStreamAndFin) {
    ReassemblyOptions options;
    options.capture_payload = true;
    ReassemblyEngine engine(options);

    const Ipv4Packet ipv4 = make_ipv4(kClientIp, kServerIp);
    const auto syn = make_segment(kClientPort, kServerPort, 1000, kSyn);
    engine.process_tcp(ipv4, syn);

    const Bytes hello = as_bytes("hello");
    const auto data =
        make_segment(kClientPort, kServerPort, 1001, kAck, hello);
    engine.process_tcp(ipv4, data);

    const auto fin =
        make_segment(kClientPort, kServerPort, 1006, kAck | kFin);
    engine.process_tcp(ipv4, fin);

    const StreamId id = make_stream_id(
        make_endpoint(kClientIp, kClientPort),
        make_endpoint(kServerIp, kServerPort)
    );
    const auto summary = engine.stream(id);

    ASSERT_TRUE(summary.has_value());
    EXPECT_EQ(summary->payload_bytes, 5U);
    EXPECT_TRUE(summary->syn_seen);
    EXPECT_TRUE(summary->fin_seen);
    EXPECT_FALSE(summary->rst_seen);
    EXPECT_EQ(payload_string(engine, id), "hello");
    EXPECT_TRUE(engine.validate());
}

TEST(ReassemblyTest, ReassemblesOutOfOrderSegments) {
    ReassemblyOptions options;
    options.capture_payload = true;
    ReassemblyEngine engine(options);

    const Ipv4Packet ipv4 = make_ipv4(kClientIp, kServerIp);
    engine.process_tcp(
        ipv4,
        make_segment(kClientPort, kServerPort, 1000, kSyn)
    );

    const Bytes def = as_bytes("def");
    const Bytes abc = as_bytes("abc");
    engine.process_tcp(
        ipv4,
        make_segment(kClientPort, kServerPort, 1004, kAck, def)
    );
    engine.process_tcp(
        ipv4,
        make_segment(kClientPort, kServerPort, 1001, kAck, abc)
    );

    const StreamId id = make_stream_id(
        make_endpoint(kClientIp, kClientPort),
        make_endpoint(kServerIp, kServerPort)
    );
    const auto summary = engine.stream(id);

    ASSERT_TRUE(summary.has_value());
    EXPECT_EQ(payload_string(engine, id), "abcdef");
    EXPECT_EQ(summary->out_of_order_segments, 1U);
    EXPECT_EQ(engine.stats().gaps_detected, 1U);
    EXPECT_EQ(engine.stats().buffered_segments, 0U);
    EXPECT_EQ(engine.stats().buffered_bytes, 0U);
    EXPECT_TRUE(engine.validate());
}

TEST(ReassemblyTest, TrimsRetransmittedPrefix) {
    ReassemblyOptions options;
    options.capture_payload = true;
    ReassemblyEngine engine(options);

    const Ipv4Packet ipv4 = make_ipv4(kClientIp, kServerIp);
    engine.process_tcp(
        ipv4,
        make_segment(kClientPort, kServerPort, 1000, kSyn)
    );

    const Bytes abc = as_bytes("abc");
    const Bytes bcx = as_bytes("bcX");
    engine.process_tcp(
        ipv4,
        make_segment(kClientPort, kServerPort, 1001, kAck, abc)
    );
    engine.process_tcp(
        ipv4,
        make_segment(kClientPort, kServerPort, 1002, kAck, bcx)
    );

    const StreamId id = make_stream_id(
        make_endpoint(kClientIp, kClientPort),
        make_endpoint(kServerIp, kServerPort)
    );
    const auto summary = engine.stream(id);

    ASSERT_TRUE(summary.has_value());
    EXPECT_EQ(payload_string(engine, id), "abcX");
    EXPECT_EQ(summary->retransmitted_segments, 1U);
    EXPECT_EQ(engine.stats().retransmitted_bytes, 2U);
    EXPECT_TRUE(engine.validate());
}

TEST(ReassemblyTest, SuppressesFullyDuplicateSegments) {
    ReassemblyOptions options;
    options.capture_payload = true;
    ReassemblyEngine engine(options);

    const Ipv4Packet ipv4 = make_ipv4(kClientIp, kServerIp);
    engine.process_tcp(
        ipv4,
        make_segment(kClientPort, kServerPort, 1000, kSyn)
    );

    const Bytes abc = as_bytes("abc");
    engine.process_tcp(
        ipv4,
        make_segment(kClientPort, kServerPort, 1001, kAck, abc)
    );
    engine.process_tcp(
        ipv4,
        make_segment(kClientPort, kServerPort, 1001, kAck, abc)
    );

    const StreamId id = make_stream_id(
        make_endpoint(kClientIp, kClientPort),
        make_endpoint(kServerIp, kServerPort)
    );
    EXPECT_EQ(payload_string(engine, id), "abc");
    EXPECT_EQ(engine.stats().duplicate_bytes, 3U);
    EXPECT_TRUE(engine.validate());
}

TEST(ReassemblyTest, ReassemblesOverlappingOutOfOrderSegments) {
    ReassemblyOptions options;
    options.capture_payload = true;
    ReassemblyEngine engine(options);

    const Ipv4Packet ipv4 = make_ipv4(kClientIp, kServerIp);
    engine.process_tcp(
        ipv4,
        make_segment(kClientPort, kServerPort, 1000, kSyn)
    );

    const Bytes def = as_bytes("def");
    const Bytes fgh = as_bytes("fgh");
    const Bytes abc = as_bytes("abc");
    engine.process_tcp(
        ipv4,
        make_segment(kClientPort, kServerPort, 1004, kAck, def)
    );
    engine.process_tcp(
        ipv4,
        make_segment(kClientPort, kServerPort, 1006, kAck, fgh)
    );
    engine.process_tcp(
        ipv4,
        make_segment(kClientPort, kServerPort, 1001, kAck, abc)
    );

    const StreamId id = make_stream_id(
        make_endpoint(kClientIp, kClientPort),
        make_endpoint(kServerIp, kServerPort)
    );
    EXPECT_EQ(payload_string(engine, id), "abcdefgh");
    EXPECT_TRUE(engine.validate());
}

TEST(ReassemblyTest, HandlesSequenceNumberWrap) {
    ReassemblyOptions options;
    options.capture_payload = true;
    ReassemblyEngine engine(options);

    const Ipv4Packet ipv4 = make_ipv4(kClientIp, kServerIp);
    engine.process_tcp(
        ipv4,
        make_segment(
            kClientPort,
            kServerPort,
            0xFFFFFFFEU,
            kSyn
        )
    );

    const Bytes abc = as_bytes("abc");
    const Bytes def = as_bytes("def");
    engine.process_tcp(
        ipv4,
        make_segment(
            kClientPort,
            kServerPort,
            0xFFFFFFFFU,
            kAck,
            abc
        )
    );
    engine.process_tcp(
        ipv4,
        make_segment(kClientPort, kServerPort, 2, kAck, def)
    );

    const StreamId id = make_stream_id(
        make_endpoint(kClientIp, kClientPort),
        make_endpoint(kServerIp, kServerPort)
    );
    EXPECT_EQ(payload_string(engine, id), "abcdef");
    EXPECT_TRUE(engine.validate());
}

TEST(ReassemblyTest, AcceptsPayloadOnSyn) {
    ReassemblyOptions options;
    options.capture_payload = true;
    ReassemblyEngine engine(options);

    const Ipv4Packet ipv4 = make_ipv4(kClientIp, kServerIp);
    const Bytes data = as_bytes("A");
    engine.process_tcp(
        ipv4,
        make_segment(kClientPort, kServerPort, 500, kSyn, data)
    );

    const StreamId id = make_stream_id(
        make_endpoint(kClientIp, kClientPort),
        make_endpoint(kServerIp, kServerPort)
    );
    EXPECT_EQ(payload_string(engine, id), "A");
    EXPECT_TRUE(engine.validate());
}

TEST(ReassemblyTest, KeepsDirectionsInSeparateStreams) {
    ReassemblyOptions options;
    options.capture_payload = true;
    ReassemblyEngine engine(options);

    const Ipv4Packet client_to_server = make_ipv4(kClientIp, kServerIp);
    const Ipv4Packet server_to_client = make_ipv4(kServerIp, kClientIp);
    engine.process_tcp(
        client_to_server,
        make_segment(kClientPort, kServerPort, 100, kSyn)
    );
    engine.process_tcp(
        server_to_client,
        make_segment(kServerPort, kClientPort, 5000, kSyn | kAck)
    );

    const Bytes ping = as_bytes("ping");
    const Bytes pong = as_bytes("pong");
    engine.process_tcp(
        client_to_server,
        make_segment(kClientPort, kServerPort, 101, kAck, ping)
    );
    engine.process_tcp(
        server_to_client,
        make_segment(kServerPort, kClientPort, 5001, kAck, pong)
    );

    const StreamId client_id = make_stream_id(
        make_endpoint(kClientIp, kClientPort),
        make_endpoint(kServerIp, kServerPort)
    );
    const StreamId server_id = make_stream_id(
        make_endpoint(kServerIp, kServerPort),
        make_endpoint(kClientIp, kClientPort)
    );

    EXPECT_EQ(engine.streams().size(), 2U);
    EXPECT_EQ(payload_string(engine, client_id), "ping");
    EXPECT_EQ(payload_string(engine, server_id), "pong");
    EXPECT_TRUE(engine.validate());
}

TEST(ReassemblyTest, EnforcesStreamAndBufferLimits) {
    ReassemblyOptions options;
    options.capture_payload = true;
    options.max_streams = 1;
    options.max_buffered_bytes_per_stream = 4;
    ReassemblyEngine engine(options);

    const Ipv4Packet ipv4 = make_ipv4(kClientIp, kServerIp);
    engine.process_tcp(
        ipv4,
        make_segment(kClientPort, kServerPort, 1000, kSyn)
    );

    const Bytes large = as_bytes("abcdef");
    engine.process_tcp(
        ipv4,
        make_segment(kClientPort, kServerPort, 1004, kAck, large)
    );

    const Ipv4Packet other_ipv4 = make_ipv4(kClientIp, kServerIp);
    engine.process_tcp(
        other_ipv4,
        make_segment(kClientPort + 1, kServerPort, 2000, kSyn)
    );

    EXPECT_EQ(engine.streams().size(), 1U);
    EXPECT_EQ(engine.stats().dropped_segments, 2U);
    EXPECT_EQ(engine.stats().buffered_bytes, 0U);
    EXPECT_TRUE(engine.validate());
}

TEST(ReassemblyTest, TracksRstSegments) {
    ReassemblyOptions options;
    options.capture_payload = true;
    ReassemblyEngine engine(options);

    const Ipv4Packet ipv4 = make_ipv4(kClientIp, kServerIp);
    engine.process_tcp(
        ipv4,
        make_segment(kClientPort, kServerPort, 1000, kSyn)
    );
    engine.process_tcp(
        ipv4,
        make_segment(kClientPort, kServerPort, 1001, kAck | kRst)
    );

    const StreamId id = make_stream_id(
        make_endpoint(kClientIp, kClientPort),
        make_endpoint(kServerIp, kServerPort)
    );
    const auto summary = engine.stream(id);
    ASSERT_TRUE(summary.has_value());
    EXPECT_TRUE(summary->rst_seen);
    EXPECT_EQ(engine.stats().rst_segments, 1U);
    EXPECT_TRUE(engine.validate());
}

TEST(ReassemblyTest, RandomSegmentsMaintainInvariants) {
    std::mt19937 random(0xBAD5EED);
    ReassemblyOptions options;
    options.capture_payload = true;
    options.max_streams = 64;
    options.max_buffered_bytes_per_stream = 1024;
    options.max_total_buffered_bytes = 4096;
    ReassemblyEngine engine(options);

    for (std::size_t iteration = 0; iteration < 5'000; ++iteration) {
        Ipv4Packet ipv4;
        ipv4.source = {
            static_cast<std::uint8_t>(random() & 0xFFU),
            static_cast<std::uint8_t>(random() & 0xFFU),
            static_cast<std::uint8_t>(random() & 0xFFU),
            static_cast<std::uint8_t>(random() & 0xFFU),
        };
        ipv4.destination = {
            static_cast<std::uint8_t>(random() & 0xFFU),
            static_cast<std::uint8_t>(random() & 0xFFU),
            static_cast<std::uint8_t>(random() & 0xFFU),
            static_cast<std::uint8_t>(random() & 0xFFU),
        };

        const std::uint16_t source_port =
            static_cast<std::uint16_t>(random() & 0xFFFFU);
        const std::uint16_t destination_port =
            static_cast<std::uint16_t>(random() & 0xFFFFU);
        const std::uint32_t sequence = random();
        const std::uint8_t flags =
            static_cast<std::uint8_t>(random() & 0x1FU);
        const std::size_t payload_size = random() % 33;
        Bytes payload(payload_size);
        for (std::byte& byte : payload) {
            byte = static_cast<std::byte>(random() & 0xFFU);
        }

        engine.process_tcp(
            ipv4,
            make_segment(
                source_port,
                destination_port,
                sequence,
                flags,
                payload
            )
        );

        ASSERT_TRUE(engine.validate()) << "iteration " << iteration;
    }
}

}  // namespace
