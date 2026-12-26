#!/usr/bin/env python3
"""Generate a small synthetic PCAP with TCP, UDP, and out-of-order data."""

from pathlib import Path
import struct
import sys


def ethernet_ipv4(protocol: int, payload: bytes, identification: int) -> bytes:
    ethernet = bytes(range(12)) + b"\x08\x00"
    ipv4 = (
        b"\x45\x00"
        + struct.pack(">H", 20 + len(payload))
        + struct.pack(">H", identification)
        + b"\x40\x00\x40"
        + bytes([protocol])
        + b"\x00\x00"
        + bytes([192, 168, 1, 10])
        + bytes([93, 184, 216, 34])
    )
    return ethernet + ipv4 + payload


def tcp_segment(
    source_port: int,
    destination_port: int,
    sequence: int,
    acknowledgment: int,
    flags: int,
    payload: bytes,
) -> bytes:
    tcp = (
        struct.pack(">H", source_port)
        + struct.pack(">H", destination_port)
        + struct.pack(">I", sequence)
        + struct.pack(">I", acknowledgment)
        + b"\x50"
        + bytes([flags])
        + b"\xff\xff\x00\x00\x00\x00"
    )
    return ethernet_ipv4(6, tcp + payload, identification=1)


def udp_datagram(
    source_port: int,
    destination_port: int,
    payload: bytes,
) -> bytes:
    udp = (
        struct.pack(">H", source_port)
        + struct.pack(">H", destination_port)
        + struct.pack(">H", 8 + len(payload))
        + b"\x00\x00"
    )
    return ethernet_ipv4(17, udp + payload, identification=2)


def main() -> int:
    output = (
        Path(sys.argv[1])
        if len(sys.argv) > 1
        else Path(__file__).resolve().parents[1] / "data" / "sample.pcap"
    )

    packets = [
        tcp_segment(12345, 80, 1000, 0, 0x02, b""),
        tcp_segment(80, 12345, 5000, 1001, 0x12, b""),
        tcp_segment(12345, 80, 1004, 5001, 0x10, b"def"),
        tcp_segment(12345, 80, 1001, 5001, 0x10, b"abc"),
        udp_datagram(12345, 53, b"dns"),
    ]

    capture = b"".join(
        [
            b"\xd4\xc3\xb2\xa1",
            struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1),
        ]
    )
    for index, packet in enumerate(packets, start=1):
        capture += struct.pack("<IIII", index, 0, len(packet), len(packet))
        capture += packet

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(capture)
    print(f"wrote {len(packets)} packets to {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
