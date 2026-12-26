#!/usr/bin/env python3
"""Run wirelens against small real captures from the Wireshark repository."""

from __future__ import annotations

from pathlib import Path
import re
import subprocess
import sys
import tempfile
import urllib.request

CAPTURES = {
    "gitOverTCP.pcap": (
        "https://raw.githubusercontent.com/wireshark/wireshark/master/"
        "test/captures/gitOverTCP.pcap"
    ),
    "http.pcap": (
        "https://raw.githubusercontent.com/wireshark/wireshark/master/"
        "test/captures/http.pcap"
    ),
    "http-ooo.pcap": (
        "https://raw.githubusercontent.com/wireshark/wireshark/master/"
        "test/captures/http-ooo.pcap"
    ),
    "http-ooo2.pcap": (
        "https://raw.githubusercontent.com/wireshark/wireshark/master/"
        "test/captures/http-ooo2.pcap"
    ),
    "http2-data-reassembly.pcap": (
        "https://raw.githubusercontent.com/wireshark/wireshark/master/"
        "test/captures/http2-data-reassembly.pcap"
    ),
    "tcp-badsegments.pcap": (
        "https://raw.githubusercontent.com/wireshark/wireshark/master/"
        "test/captures/tcp-badsegments.pcap"
    ),
    "tls-renegotiation.pcap": (
        "https://raw.githubusercontent.com/wireshark/wireshark/master/"
        "test/captures/tls-renegotiation.pcap"
    ),
}

OUTPUT_DIRECTORY = Path("/tmp/wirelens-real-captures")


def metric(output: str, label: str) -> int:
    match = re.search(rf"^\s*{re.escape(label)}\s+(\d+)\s*$", output, re.M)
    if match is None:
        raise RuntimeError(f"missing metric {label!r} in wirelens output")
    return int(match.group(1))


def run_capture(binary: Path, path: Path) -> dict[str, int | str]:
    result = subprocess.run(
        [str(binary), str(path)],
        check=True,
        capture_output=True,
        text=True,
    )
    if "engine valid:         yes" not in result.stdout:
        raise RuntimeError(f"engine validation failed for {path.name}")

    return {
        "name": path.name,
        "packets": metric(result.stdout, "packets:"),
        "streams": metric(result.stdout, "streams:"),
        "bytes": metric(result.stdout, "reassembled bytes:"),
        "out_of_order": metric(result.stdout, "out-of-order:"),
        "retransmitted": metric(result.stdout, "retransmitted segs:"),
        "malformed": metric(result.stdout, "malformed packets:"),
    }


def verify_http_ooo_payload(binary: Path, capture: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="wirelens-payload-") as directory:
        subprocess.run(
            [
                str(binary),
                str(capture),
                "--output-dir",
                directory,
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        payload_path = Path(directory) / "stream_0.bin"
        payload = payload_path.read_bytes()

    if len(payload) != 287:
        raise RuntimeError(f"unexpected http-ooo payload length: {len(payload)}")
    if not payload.startswith(b"PUT /1 HTTP/1.1\r\n"):
        raise RuntimeError("http-ooo payload does not start with PUT /1")
    if b"GET /2 HTTP/1.1\r\n" not in payload:
        raise RuntimeError("http-ooo payload is missing GET /2")


def main() -> int:
    repository = Path(__file__).resolve().parents[1]
    binary = (
        Path(sys.argv[1]).resolve()
        if len(sys.argv) > 1
        else repository / "build" / "wirelens"
    )
    if not binary.is_file():
        print(f"wirelens binary not found: {binary}", file=sys.stderr)
        return 1

    OUTPUT_DIRECTORY.mkdir(parents=True, exist_ok=True)
    results = []

    for name, url in CAPTURES.items():
        destination = OUTPUT_DIRECTORY / name
        if not destination.exists():
            print(f"Downloading {name}...")
            urllib.request.urlretrieve(url, destination)
        results.append(run_capture(binary, destination))

    verify_http_ooo_payload(
        binary,
        OUTPUT_DIRECTORY / "http-ooo.pcap",
    )

    print(
        f"{'capture':32} {'packets':>8} {'streams':>8} "
        f"{'bytes':>10} {'ooo':>5} {'retrans':>8} {'bad':>5}"
    )
    for result in results:
        print(
            f"{result['name']:32} {result['packets']:>8} "
            f"{result['streams']:>8} {result['bytes']:>10} "
            f"{result['out_of_order']:>5} "
            f"{result['retransmitted']:>8} {result['malformed']:>5}"
        )
    print("http-ooo payload verified: 287 bytes in order")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
