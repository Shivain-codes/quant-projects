#!/usr/bin/env python3
"""Download a bounded prefix of a real NASDAQ ITCH 5.0 file and test replay.

The official full-session file is several GiB. This script downloads the first
16 MiB with an HTTP range request, decompresses the prefix, keeps only complete
ITCH frames, and runs itch_replay. It never downloads the full file.
"""

from __future__ import annotations

from pathlib import Path
import subprocess
import sys
import urllib.request
import zlib

URL = (
    "https://emi.nasdaq.com/ITCH/Nasdaq%20ITCH/"
    "01302019.NASDAQ_ITCH50.gz"
)
COMPRESSED_BYTES = 16 * 1024 * 1024
OUTPUT_DIRECTORY = Path("/tmp/orderbook-lab-real-itch")


def download_prefix() -> bytes:
    request = urllib.request.Request(
        URL,
        headers={"Range": f"bytes=0-{COMPRESSED_BYTES - 1}"},
    )
    with urllib.request.urlopen(request, timeout=180) as response:
        if response.status != 206:
            raise RuntimeError(
                f"server did not honor the range request: HTTP {response.status}"
            )
        data = response.read(COMPRESSED_BYTES)

    if len(data) != COMPRESSED_BYTES:
        raise RuntimeError(
            f"expected {COMPRESSED_BYTES} bytes, received {len(data)}"
        )
    return data


def decompress_prefix(compressed: bytes) -> bytes:
    decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
    return decompressor.decompress(compressed) + decompressor.flush()


def complete_frames(raw: bytes) -> tuple[bytes, int]:
    offset = 0
    frames = 0

    while offset + 2 <= len(raw):
        length = int.from_bytes(raw[offset : offset + 2], "big")
        if length == 0 or offset + 2 + length > len(raw):
            break
        offset += 2 + length
        frames += 1

    return raw[:offset], frames


def main() -> int:
    repository = Path(__file__).resolve().parents[1]
    binary = (
        Path(sys.argv[1]).resolve()
        if len(sys.argv) > 1
        else repository / "build" / "itch_replay"
    )
    symbol = sys.argv[2] if len(sys.argv) > 2 else None

    if not binary.is_file():
        print(f"itch_replay binary not found: {binary}", file=sys.stderr)
        print("Build the project first, or pass the binary path.", file=sys.stderr)
        return 1

    OUTPUT_DIRECTORY.mkdir(parents=True, exist_ok=True)
    compressed_path = OUTPUT_DIRECTORY / "prefix.gz"
    sample_path = OUTPUT_DIRECTORY / "sample.itch"

    print(f"Downloading {COMPRESSED_BYTES:,} compressed bytes from NASDAQ...")
    compressed = download_prefix()
    compressed_path.write_bytes(compressed)

    raw = decompress_prefix(compressed)
    sample, frames = complete_frames(raw)
    sample_path.write_bytes(sample)

    print(
        f"Prepared {frames:,} complete frames "
        f"({len(sample):,} bytes) at {sample_path}"
    )

    command = [str(binary), str(sample_path)]
    if symbol is not None:
        command.append(symbol)

    subprocess.run(command, check=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
