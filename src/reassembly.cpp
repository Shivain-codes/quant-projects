#include "wirelens/reassembly.hpp"

#include <algorithm>
#include <limits>
#include <utility>

namespace wirelens {
namespace {

constexpr std::uint64_t kFnvOffsetBasis = 14695981039346656037ULL;
constexpr std::uint64_t kFnvPrime = 1099511628211ULL;

[[nodiscard]] Endpoint make_endpoint(
    const std::array<std::uint8_t, 4>& address,
    std::uint16_t port
) {
    Endpoint endpoint;
    endpoint.address = address;
    endpoint.port = port;
    return endpoint;
}

}  // namespace

StreamId make_stream_id(
    const Endpoint& source,
    const Endpoint& destination
) {
    if (source <= destination) {
        return StreamId{
            .flow = Flow{.first = source, .second = destination},
            .reverse = false,
        };
    }

    return StreamId{
        .flow = Flow{.first = destination, .second = source},
        .reverse = true,
    };
}

ReassemblyEngine::ReassemblyEngine(ReassemblyOptions options)
    : options_(options) {}

void ReassemblyEngine::process_tcp(
    const Ipv4Packet& ipv4,
    const TcpSegment& segment
) {
    ++stats_.tcp_segments;

    const Endpoint source = make_endpoint(
        ipv4.source,
        segment.source_port
    );
    const Endpoint destination = make_endpoint(
        ipv4.destination,
        segment.destination_port
    );

    StreamState* const state = find_or_create_stream(source, destination);
    if (state == nullptr) {
        ++stats_.dropped_segments;
        return;
    }

    ++state->segments;

    if (segment.rst()) {
        ++stats_.rst_segments;
        state->rst_seen = true;
    }

    if (!state->initialized) {
        if (segment.syn()) {
            state->base_sequence = segment.sequence + 1U;
            state->initialized = true;
            state->syn_seen = true;
        }
        else if (!segment.payload.empty()) {
            state->base_sequence = segment.sequence;
            state->initialized = true;
        }
        else if (segment.fin()) {
            state->base_sequence = segment.sequence;
            state->initialized = true;
        }
        else {
            return;
        }
    }
    else if (segment.syn()) {
        state->syn_seen = true;
    }

    const std::uint32_t offset =
        segment.sequence - state->base_sequence +
        (segment.syn() ? 1U : 0U);

    if (segment.payload.empty() && !segment.fin()) {
        return;
    }

    deliver(*state, offset, segment.payload, segment.fin(), segment.rst());
}

void ReassemblyEngine::process_udp(const UdpDatagram& datagram) {
    static_cast<void>(datagram);
    ++stats_.udp_datagrams;
}

const ReassemblyStats& ReassemblyEngine::stats() const noexcept {
    return stats_;
}

std::vector<StreamSummary> ReassemblyEngine::streams() const {
    std::vector<StreamSummary> result;
    result.reserve(streams_.size());

    for (const auto& [id, state] : streams_) {
        result.push_back(StreamSummary{
            .id = id,
            .source = state.source,
            .destination = state.destination,
            .payload_bytes = state.payload_bytes,
            .segments = state.segments,
            .out_of_order_segments = state.out_of_order_segments,
            .retransmitted_segments = state.retransmitted_segments,
            .buffered_bytes = state.buffered_bytes,
            .checksum = state.checksum,
            .syn_seen = state.syn_seen,
            .fin_seen = state.fin_seen,
            .rst_seen = state.rst_seen,
        });
    }
    return result;
}

std::optional<StreamSummary> ReassemblyEngine::stream(
    const StreamId& id
) const {
    const auto it = streams_.find(id);
    if (it == streams_.end()) {
        return std::nullopt;
    }

    const StreamState& state = it->second;
    return StreamSummary{
        .id = id,
        .source = state.source,
        .destination = state.destination,
        .payload_bytes = state.payload_bytes,
        .segments = state.segments,
        .out_of_order_segments = state.out_of_order_segments,
        .retransmitted_segments = state.retransmitted_segments,
        .buffered_bytes = state.buffered_bytes,
        .checksum = state.checksum,
        .syn_seen = state.syn_seen,
        .fin_seen = state.fin_seen,
        .rst_seen = state.rst_seen,
    };
}

std::span<const std::byte> ReassemblyEngine::payload(
    const StreamId& id
) const {
    const auto it = streams_.find(id);
    if (it == streams_.end() || !options_.capture_payload) {
        return {};
    }
    return it->second.captured_payload;
}

bool ReassemblyEngine::validate() const {
    std::uint64_t total_payload_bytes = 0;
    std::uint64_t total_buffered_bytes = 0;
    std::uint64_t total_buffered_segments = 0;

    for (const auto& [id, state] : streams_) {
        static_cast<void>(id);

        if (state.payload_bytes != state.next_offset) {
            return false;
        }
        if (options_.capture_payload &&
            state.captured_payload.size() != state.payload_bytes) {
            return false;
        }
        if (state.buffered_bytes > options_.max_buffered_bytes_per_stream) {
            return false;
        }

        std::size_t stream_buffered_bytes = 0;
        for (const auto& [offset, segment] : state.pending) {
            if (offset != segment.offset) {
                return false;
            }
            stream_buffered_bytes += segment.data.size();
        }

        if (stream_buffered_bytes != state.buffered_bytes) {
            return false;
        }

        total_payload_bytes += state.payload_bytes;
        total_buffered_bytes += state.buffered_bytes;
        total_buffered_segments += state.pending.size();
    }

    return total_payload_bytes == stats_.payload_bytes &&
           total_buffered_bytes == stats_.buffered_bytes &&
           total_buffered_segments == stats_.buffered_segments;
}

ReassemblyEngine::StreamState* ReassemblyEngine::find_or_create_stream(
    const Endpoint& source,
    const Endpoint& destination
) {
    const StreamId id = make_stream_id(source, destination);
    const auto existing = streams_.find(id);
    if (existing != streams_.end()) {
        return &existing->second;
    }

    if (streams_.size() >= options_.max_streams) {
        return nullptr;
    }

    auto [it, inserted] = streams_.try_emplace(id);
    static_cast<void>(inserted);

    StreamState& state = it->second;
    state.source = source;
    state.destination = destination;
    return &state;
}

void ReassemblyEngine::deliver(
    StreamState& state,
    std::uint32_t offset,
    std::span<const std::byte> data,
    bool fin,
    bool rst
) {
    if (rst) {
        state.rst_seen = true;
    }

    const std::uint64_t end_wide =
        static_cast<std::uint64_t>(offset) + data.size();
    if (end_wide > std::numeric_limits<std::uint32_t>::max()) {
        ++stats_.dropped_segments;
        return;
    }
    const auto end = static_cast<std::uint32_t>(end_wide);

    if (end <= state.next_offset) {
        if (!data.empty()) {
            ++stats_.retransmitted_segments;
            ++state.retransmitted_segments;
            stats_.retransmitted_bytes += data.size();
            stats_.duplicate_bytes += data.size();
        }
        if (fin && end <= state.next_offset) {
            state.fin_seen = true;
        }
        return;
    }

    if (offset < state.next_offset) {
        const std::size_t trim = state.next_offset - offset;
        ++stats_.retransmitted_segments;
        ++state.retransmitted_segments;
        stats_.retransmitted_bytes += trim;
        data = data.subspan(trim);
        offset = state.next_offset;
    }

    if (offset > state.next_offset) {
        ++stats_.out_of_order_segments;
        ++state.out_of_order_segments;
        ++stats_.gaps_detected;
        buffer_segment(state, offset, data, fin, rst);
        return;
    }

    append_payload(state, data);
    state.next_offset += static_cast<std::uint32_t>(data.size());
    if (fin) {
        state.fin_seen = true;
    }
    drain_pending(state);
}

void ReassemblyEngine::buffer_segment(
    StreamState& state,
    std::uint32_t offset,
    std::span<const std::byte> data,
    bool fin,
    bool rst
) {
    if (data.empty() && !fin && !rst) {
        return;
    }

    const std::size_t new_bytes = data.size();
    if (state.buffered_bytes + new_bytes >
            options_.max_buffered_bytes_per_stream ||
        stats_.buffered_bytes + new_bytes >
            options_.max_total_buffered_bytes) {
        ++stats_.dropped_segments;
        return;
    }

    const auto existing = state.pending.find(offset);
    if (existing == state.pending.end()) {
        state.pending.emplace(
            offset,
            BufferedSegment{
                .offset = offset,
                .data = Bytes(data.begin(), data.end()),
                .fin = fin,
                .rst = rst,
            }
        );
        state.buffered_bytes += new_bytes;
        stats_.buffered_bytes += new_bytes;
        ++stats_.buffered_segments;
        return;
    }

    BufferedSegment& segment = existing->second;
    const std::uint32_t existing_end = segment.end_offset();
    const std::uint64_t new_end_wide =
        static_cast<std::uint64_t>(offset) + data.size();

    if (new_end_wide > existing_end) {
        const std::size_t skip = existing_end - offset;
        const auto extension = data.subspan(skip);
        segment.data.insert(
            segment.data.end(),
            extension.begin(),
            extension.end()
        );
        state.buffered_bytes += extension.size();
        stats_.buffered_bytes += extension.size();
    }
    else {
        stats_.duplicate_bytes += data.size();
    }

    segment.fin = segment.fin || fin;
    segment.rst = segment.rst || rst;
}

void ReassemblyEngine::drain_pending(StreamState& state) {
    while (!state.pending.empty()) {
        auto it = state.pending.upper_bound(state.next_offset);
        if (it == state.pending.begin()) {
            break;
        }
        --it;

        BufferedSegment segment = std::move(it->second);
        state.pending.erase(it);
        state.buffered_bytes -= segment.data.size();
        stats_.buffered_bytes -= segment.data.size();
        --stats_.buffered_segments;

        const std::uint32_t end = segment.end_offset();
        if (segment.fin && end <= state.next_offset) {
            state.fin_seen = true;
        }
        if (segment.rst) {
            state.rst_seen = true;
        }

        if (end <= state.next_offset) {
            stats_.duplicate_bytes += segment.data.size();
            continue;
        }

        std::span<const std::byte> data(segment.data);
        if (segment.offset < state.next_offset) {
            const std::size_t trim = state.next_offset - segment.offset;
            stats_.retransmitted_bytes += trim;
            data = data.subspan(trim);
        }

        append_payload(state, data);
        state.next_offset += static_cast<std::uint32_t>(data.size());
        if (segment.fin) {
            state.fin_seen = true;
        }
    }
}

void ReassemblyEngine::append_payload(
    StreamState& state,
    std::span<const std::byte> data
) {
    if (data.empty()) {
        return;
    }

    if (state.payload_bytes == 0) {
        state.checksum = kFnvOffsetBasis;
    }
    for (const std::byte byte : data) {
        state.checksum ^= std::to_integer<std::uint8_t>(byte);
        state.checksum *= kFnvPrime;
    }

    if (options_.capture_payload) {
        state.captured_payload.insert(
            state.captured_payload.end(),
            data.begin(),
            data.end()
        );
    }

    state.payload_bytes += data.size();
    stats_.payload_bytes += data.size();
}

std::uint32_t ReassemblyEngine::BufferedSegment::end_offset() const noexcept {
    return offset + static_cast<std::uint32_t>(data.size());
}

}  // namespace wirelens
