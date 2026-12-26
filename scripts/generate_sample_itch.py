#!/usr/bin/env python3
"""Generate a small synthetic ITCH 5.0 file for exercising itch_replay."""

import struct
import sys
from pathlib import Path


def header(message_type: bytes, timestamp: int = 34_200_000_000_000) -> bytes:
    return (
        message_type
        + struct.pack(">H", 1)
        + struct.pack(">H", 0)
        + timestamp.to_bytes(6, "big")
    )


def frame(payload: bytes) -> bytes:
    return struct.pack(">H", len(payload)) + payload


def add_order(
    reference: int,
    side: bytes,
    shares: int,
    symbol: str,
    price: int,
) -> bytes:
    return header(b"A") + b"".join(
        [
            struct.pack(">Q", reference),
            side,
            struct.pack(">I", shares),
            symbol.encode().ljust(8, b" "),
            struct.pack(">I", price),
        ]
    )


def executed(reference: int, shares: int) -> bytes:
    return header(b"E") + b"".join(
        [
            struct.pack(">Q", reference),
            struct.pack(">I", shares),
            struct.pack(">Q", 1001),
        ]
    )


def cancel(reference: int, shares: int) -> bytes:
    return header(b"X") + struct.pack(">Q", reference) + struct.pack(">I", shares)


def replace(original: int, new: int, shares: int, price: int) -> bytes:
    return header(b"U") + b"".join(
        [
            struct.pack(">Q", original),
            struct.pack(">Q", new),
            struct.pack(">I", shares),
            struct.pack(">I", price),
        ]
    )


def delete(reference: int) -> bytes:
    return header(b"D") + struct.pack(">Q", reference)


def main() -> int:
    output = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("sample.itch")

    messages = [
        header(b"S") + b"O",
        header(b"R") + b"AAPL    " + bytes(20),
        add_order(1, b"B", 100, "AAPL", 1_000_000),
        add_order(2, b"B", 80, "AAPL", 999_000),
        add_order(3, b"S", 60, "AAPL", 1_010_000),
        add_order(4, b"S", 120, "MSFT", 2_000_000),
        executed(1, 25),
        cancel(2, 30),
        replace(3, 5, 45, 1_005_000),
        delete(4),
    ]

    output.write_bytes(b"".join(frame(message) for message in messages))
    print(f"wrote {len(messages)} messages to {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
