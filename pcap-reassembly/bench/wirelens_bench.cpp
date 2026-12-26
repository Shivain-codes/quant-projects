#include "wirelens/pcap.hpp"
#include "wirelens/reassembly.hpp"

#include <charconv>
#include <chrono>
#include <cstddef>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <iterator>
#include <string>
#include <string_view>

namespace {

bool parse_iterations(std::string_view text, std::size_t& value) {
    const char* const begin = text.data();
    const char* const end = begin + text.size();
    const auto result = std::from_chars(begin, end, value);
    return result.ec == std::errc{} && result.ptr == end &&
           value > 0 && value <= 100'000;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2 || argc > 4) {
        std::cerr << "Usage: " << argv[0]
                  << " <input.pcap> [--iterations N]\n";
        return 2;
    }

    std::size_t iterations = 20;
    if (argc == 4) {
        if (std::string_view(argv[2]) != "--iterations" ||
            !parse_iterations(argv[3], iterations)) {
            std::cerr << "Iterations must be between 1 and 100,000\n";
            return 2;
        }
    }
    else if (argc == 3) {
        std::cerr << "Usage: " << argv[0]
                  << " <input.pcap> [--iterations N]\n";
        return 2;
    }

    std::ifstream input(argv[1], std::ios::binary);
    if (!input.is_open()) {
        std::cerr << "Cannot open capture file: " << argv[1] << '\n';
        return 1;
    }

    const std::string data(
        (std::istreambuf_iterator<char>(input)),
        std::istreambuf_iterator<char>()
    );

    std::uint64_t total_packets = 0;
    std::uint64_t checksum = 0;
    const auto start = std::chrono::steady_clock::now();

    for (std::size_t iteration = 0; iteration < iterations; ++iteration) {
        std::istringstream stream(data, std::ios::binary);
        wirelens::PcapReader reader;
        std::string error;
        if (!reader.open(stream, error)) {
            std::cerr << "Invalid benchmark capture: " << error << '\n';
            return 1;
        }
        const std::uint32_t link_type = reader.info().link_type;
        if (link_type != 1 && link_type != 101 && link_type != 228) {
            std::cerr << "Unsupported benchmark link type: "
                      << link_type << '\n';
            return 1;
        }

        wirelens::ReassemblyEngine engine;
        while (true) {
            wirelens::PcapPacket packet;
            bool end_of_file = false;
            if (!reader.read_next(packet, end_of_file, error)) {
                std::cerr << "Benchmark read failed: " << error << '\n';
                return 1;
            }
            if (end_of_file) {
                break;
            }

            ++total_packets;
            wirelens::ParsedPacket parsed;
            const wirelens::ParseStatus status =
                wirelens::parse_packet(packet, parsed, error);
            if (status == wirelens::ParseStatus::Ok &&
                parsed.ipv4.has_value()) {
                if (parsed.tcp.has_value()) {
                    engine.process_tcp(*parsed.ipv4, *parsed.tcp);
                }
                else if (parsed.udp.has_value()) {
                    engine.process_udp(*parsed.udp);
                }
            }
        }

        for (const auto& stream_summary : engine.streams()) {
            checksum += stream_summary.checksum;
        }
        if (!engine.validate()) {
            std::cerr << "Benchmark produced an invalid engine state\n";
            return 1;
        }
    }

    const auto end = std::chrono::steady_clock::now();
    const double elapsed_seconds =
        std::chrono::duration<double>(end - start).count();
    const double mebibytes =
        static_cast<double>(data.size() * iterations) /
        (1024.0 * 1024.0);
    const double packets_per_second =
        elapsed_seconds > 0.0
        ? static_cast<double>(total_packets) / elapsed_seconds
        : 0.0;
    const double ns_per_packet =
        total_packets > 0
        ? (elapsed_seconds * 1'000'000'000.0) /
              static_cast<double>(total_packets)
        : 0.0;

    std::cout << "wirelens benchmark\n"
              << "  file:        " << argv[1] << '\n'
              << "  iterations:  " << iterations << '\n'
              << "  packets:     " << total_packets << '\n'
              << std::fixed << std::setprecision(3)
              << "  elapsed:     " << elapsed_seconds << " s\n"
              << "  throughput:  "
              << (mebibytes / elapsed_seconds) << " MiB/s\n"
              << "  packet rate: " << packets_per_second << " packets/s\n"
              << "  time/packet: " << ns_per_packet << " ns\n"
              << "  checksum:    " << checksum << '\n';

    return 0;
}
