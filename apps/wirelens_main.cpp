#include "wirelens/pcap.hpp"
#include "wirelens/reassembly.hpp"

#include <algorithm>
#include <charconv>
#include <cstddef>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

namespace {

using wirelens::ParseStatus;

struct CliOptions {
    std::string input_path;
    std::string output_directory;
    bool list_streams{false};
    bool strict{false};
    std::size_t max_streams{100'000};
};

void print_usage(const char* program) {
    std::cerr << "Usage: " << program
              << " <input.pcap> [--output-dir DIR] [--list-streams]"
              << " [--strict] [--max-streams N]\n";
}

bool parse_size(std::string_view text, std::size_t& value) {
    const char* const begin = text.data();
    const char* const end = begin + text.size();
    const auto result = std::from_chars(begin, end, value);
    return result.ec == std::errc{} && result.ptr == end;
}

bool parse_options(int argc, char** argv, CliOptions& options) {
    if (argc < 2) {
        return false;
    }

    options.input_path = argv[1];
    for (int i = 2; i < argc; ++i) {
        const std::string_view argument = argv[i];
        if (argument == "--output-dir" && i + 1 < argc) {
            options.output_directory = argv[++i];
        }
        else if (argument == "--list-streams") {
            options.list_streams = true;
        }
        else if (argument == "--strict") {
            options.strict = true;
        }
        else if (argument == "--max-streams" && i + 1 < argc) {
            if (!parse_size(argv[++i], options.max_streams)) {
                return false;
            }
        }
        else {
            return false;
        }
    }
    return true;
}

std::string format_address(const std::array<std::uint8_t, 4>& address) {
    return std::to_string(address[0]) + "." +
           std::to_string(address[1]) + "." +
           std::to_string(address[2]) + "." +
           std::to_string(address[3]);
}

std::string format_endpoint(const wirelens::Endpoint& endpoint) {
    return format_address(endpoint.address) + ":" +
           std::to_string(endpoint.port);
}

}  // namespace

int main(int argc, char** argv) {
    CliOptions options;
    if (!parse_options(argc, argv, options)) {
        print_usage(argv[0]);
        return 2;
    }

    std::ifstream input(options.input_path, std::ios::binary);
    if (!input.is_open()) {
        std::cerr << "Cannot open capture file: " << options.input_path << '\n';
        return 1;
    }

    wirelens::PcapReader reader;
    std::string error;
    if (!reader.open(input, error)) {
        std::cerr << "PCAP error: " << error << '\n';
        return 1;
    }

    const std::uint32_t link_type = reader.info().link_type;
    if (link_type != 1 && link_type != 101 && link_type != 228) {
        std::cerr << "Unsupported PCAP link type " << link_type << '\n'
                  << "Supported types: Ethernet (1), raw IP (101), "
                  << "LINKTYPE_IPV4 (228)\n";
        return 1;
    }

    wirelens::ReassemblyOptions reassembly_options;
    reassembly_options.capture_payload = !options.output_directory.empty();
    reassembly_options.max_streams = options.max_streams;

    wirelens::ReassemblyEngine engine(reassembly_options);

    std::uint64_t packets = 0;
    std::uint64_t captured_bytes = 0;
    std::uint64_t unsupported_packets = 0;
    std::uint64_t fragmented_packets = 0;
    std::uint64_t malformed_packets = 0;

    while (true) {
        wirelens::PcapPacket packet;
        bool end_of_file = false;
        if (!reader.read_next(packet, end_of_file, error)) {
            std::cerr << "PCAP read failed: " << error << '\n';
            return 1;
        }
        if (end_of_file) {
            break;
        }

        ++packets;
        captured_bytes += packet.data.size();

        wirelens::ParsedPacket parsed;
        const ParseStatus status = wirelens::parse_packet(
            packet,
            parsed,
            error
        );

        if (status == ParseStatus::Ok) {
            if (parsed.tcp.has_value() && parsed.ipv4.has_value()) {
                engine.process_tcp(*parsed.ipv4, *parsed.tcp);
            }
            else if (parsed.udp.has_value()) {
                engine.process_udp(*parsed.udp);
            }
        }
        else if (status == ParseStatus::Unsupported) {
            ++unsupported_packets;
        }
        else if (status == ParseStatus::Fragment) {
            ++fragmented_packets;
        }
        else {
            ++malformed_packets;
        }
    }

    const wirelens::ReassemblyStats& stats = engine.stats();
    std::vector<wirelens::StreamSummary> streams = engine.streams();

    std::cout << "PCAP summary\n"
              << "  file:                 " << options.input_path << '\n'
              << "  version:              " << reader.info().version_major
              << '.' << reader.info().version_minor << '\n'
              << "  link type:            " << reader.info().link_type
              << '\n'
              << "  byte order:           "
              << (reader.info().little_endian ? "little" : "big") << '\n'
              << "  timestamp resolution: "
              << (reader.info().nanosecond_resolution ? "ns" : "us") << '\n'
              << "  packets:              " << packets << '\n'
              << "  captured bytes:       " << captured_bytes << '\n'
              << "  TCP segments:         " << stats.tcp_segments << '\n'
              << "  UDP datagrams:        " << stats.udp_datagrams << '\n'
              << "  unsupported packets:  " << unsupported_packets << '\n'
              << "  IPv4 fragments:       " << fragmented_packets << '\n'
              << "  malformed packets:    " << malformed_packets << '\n'
              << "  streams:              " << streams.size() << '\n'
              << "  reassembled bytes:    " << stats.payload_bytes << '\n'
              << "  out-of-order:         " << stats.out_of_order_segments
              << '\n'
              << "  gaps detected:        " << stats.gaps_detected << '\n'
              << "  retransmitted segs:   " << stats.retransmitted_segments
              << '\n'
              << "  retransmitted bytes:  " << stats.retransmitted_bytes
              << '\n'
              << "  duplicate bytes:      " << stats.duplicate_bytes << '\n'
              << "  buffered segments:    " << stats.buffered_segments << '\n'
              << "  buffered bytes:       " << stats.buffered_bytes << '\n'
              << "  dropped segments:     " << stats.dropped_segments << '\n'
              << "  RST segments:         " << stats.rst_segments << '\n'
              << "  engine valid:         "
              << (engine.validate() ? "yes" : "no") << '\n';

    if (!engine.validate()) {
        return 1;
    }
    if (options.strict && malformed_packets > 0) {
        std::cerr << "Strict mode: malformed packets were present\n";
        return 1;
    }

    if (!options.output_directory.empty()) {
        const std::filesystem::path directory(options.output_directory);
        std::error_code filesystem_error;
        std::filesystem::create_directories(directory, filesystem_error);
        if (filesystem_error) {
            std::cerr << "Cannot create output directory: "
                      << filesystem_error.message() << '\n';
            return 1;
        }

        std::ofstream manifest(directory / "streams.csv");
        if (!manifest.is_open()) {
            std::cerr << "Cannot write stream manifest\n";
            return 1;
        }
        manifest << "index,source,destination,bytes,checksum,syn,fin,rst,file\n";

        for (std::size_t i = 0; i < streams.size(); ++i) {
            const wirelens::StreamSummary& stream = streams[i];
            const std::string filename =
                "stream_" + std::to_string(i) + ".bin";
            std::ofstream output(directory / filename, std::ios::binary);
            if (!output.is_open()) {
                std::cerr << "Cannot write stream payload: " << filename
                          << '\n';
                return 1;
            }

            const auto payload = engine.payload(stream.id);
            output.write(
                reinterpret_cast<const char*>(payload.data()),
                static_cast<std::streamsize>(payload.size())
            );
            if (!output.good()) {
                std::cerr << "Failed while writing stream payload: "
                          << filename << '\n';
                return 1;
            }

            manifest << i << ','
                     << format_endpoint(stream.source) << ','
                     << format_endpoint(stream.destination) << ','
                     << stream.payload_bytes << ','
                     << stream.checksum << ','
                     << (stream.syn_seen ? "yes" : "no") << ','
                     << (stream.fin_seen ? "yes" : "no") << ','
                     << (stream.rst_seen ? "yes" : "no") << ','
                     << filename << '\n';
        }
    }

    const std::size_t display_count = options.list_streams
        ? streams.size()
        : std::min<std::size_t>(streams.size(), 10);
    if (display_count > 0) {
        std::cout << "\nStreams\n";
        for (std::size_t i = 0; i < display_count; ++i) {
            const auto& stream = streams[i];
            std::cout << "  " << i << "  "
                      << format_endpoint(stream.source) << " -> "
                      << format_endpoint(stream.destination)
                      << "  bytes=" << stream.payload_bytes
                      << "  segments=" << stream.segments
                      << "  ooo=" << stream.out_of_order_segments
                      << "  retrans=" << stream.retransmitted_segments
                      << "  fin=" << (stream.fin_seen ? "yes" : "no")
                      << '\n';
        }
        if (display_count < streams.size()) {
            std::cout << "  ... use --list-streams to show all "
                      << streams.size() << " streams\n";
        }
    }

    return 0;
}
