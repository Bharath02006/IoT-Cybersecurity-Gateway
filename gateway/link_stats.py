"""Read Windows interface counters for the configured capture adapter.

Windows exposes interface counters through the built-in .NET network
statistics, selected by the configured adapter name.

Received packets are unicast plus non-unicast. Transmitted packets are
unicast plus non-unicast. These are adapter counters, not HTTP POST counts.

Rates are the change between two readings divided by the measured elapsed
time. This module does not watch the Wi-Fi adapter.
"""

import argparse
import json
import math
import subprocess
import sys
import time
from dataclasses import dataclass

from gateway.network_config import ADAPTER_NAME


# Built-in Windows query; use the configured name so Wi-Fi cannot be selected.
STATISTICS_SCRIPT = r"""
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new()
$adapterName = $env:GATEWAY_ADAPTER_NAME
$nics = @(
    [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() |
    Where-Object { $_.Name -eq $adapterName }
)
if ($nics.Count -eq 0) {
    Write-Output '{"error":"missing_adapter"}'
    exit 2
}
if ($nics.Count -gt 1) {
    Write-Output '{"error":"ambiguous_adapter"}'
    exit 3
}
try {
    $stats = $nics[0].GetIPv4Statistics()
} catch {
    Write-Output '{"error":"counters_unavailable"}'
    exit 4
}
[PSCustomObject]@{
    name = $nics[0].Name
    received_bytes = [int64]$stats.BytesReceived
    transmitted_bytes = [int64]$stats.BytesSent
    received_unicast_packets = [int64]$stats.UnicastPacketsReceived
    received_non_unicast_packets = [int64]$stats.NonUnicastPacketsReceived
    transmitted_unicast_packets = [int64]$stats.UnicastPacketsSent
    transmitted_non_unicast_packets = [int64]$stats.NonUnicastPacketsSent
} | ConvertTo-Json -Compress
"""


class LinkStatsError(Exception):
    """Capture-adapter counters could not be read or turned into a rate."""


@dataclass(frozen=True)
class CounterReading:
    """One cumulative reading from the configured adapter."""

    received_packets: int
    transmitted_packets: int
    received_bytes: int
    transmitted_bytes: int
    monotonic_seconds: float

    @property
    def total_packets(self):
        return self.received_packets + self.transmitted_packets

    @property
    def total_bytes(self):
        return self.received_bytes + self.transmitted_bytes


@dataclass(frozen=True)
class RateResult:
    """Rates between two readings. Rates are absent when a counter resets."""

    elapsed_seconds: float
    counter_reset: bool
    received_packets_per_second: float | None
    transmitted_packets_per_second: float | None
    packets_per_second: float | None
    received_bytes_per_second: float | None
    transmitted_bytes_per_second: float | None
    bytes_per_second: float | None


def rates_from_readings(previous, current):
    """Return packets per second and bytes per second between two readings.

    Elapsed time is current.monotonic_seconds minus previous.monotonic_seconds.
    A counter that decreases is treated as a reset, and no rate is returned.
    """
    elapsed = current.monotonic_seconds - previous.monotonic_seconds
    if not math.isfinite(elapsed) or elapsed <= 0:
        raise LinkStatsError("elapsed time must be positive")

    pairs = (
        (previous.received_packets, current.received_packets),
        (previous.transmitted_packets, current.transmitted_packets),
        (previous.received_bytes, current.received_bytes),
        (previous.transmitted_bytes, current.transmitted_bytes),
    )
    if any(new < old for old, new in pairs):
        return RateResult(
            elapsed_seconds=elapsed,
            counter_reset=True,
            received_packets_per_second=None,
            transmitted_packets_per_second=None,
            packets_per_second=None,
            received_bytes_per_second=None,
            transmitted_bytes_per_second=None,
            bytes_per_second=None,
        )

    received_packets = (current.received_packets - previous.received_packets) / elapsed
    transmitted_packets = (current.transmitted_packets - previous.transmitted_packets) / elapsed
    received_bytes = (current.received_bytes - previous.received_bytes) / elapsed
    transmitted_bytes = (current.transmitted_bytes - previous.transmitted_bytes) / elapsed
    return RateResult(
        elapsed_seconds=elapsed,
        counter_reset=False,
        received_packets_per_second=received_packets,
        transmitted_packets_per_second=transmitted_packets,
        packets_per_second=received_packets + transmitted_packets,
        received_bytes_per_second=received_bytes,
        transmitted_bytes_per_second=transmitted_bytes,
        bytes_per_second=received_bytes + transmitted_bytes,
    )


def reading_from_payload(payload, monotonic_seconds):
    """Build a reading from one statistics object. Used by tests and the reader."""
    if not isinstance(payload, dict):
        raise LinkStatsError("adapter statistics must be an object")
    if payload.get("error") == "missing_adapter":
        raise LinkStatsError(f"adapter named {ADAPTER_NAME} was not found")
    if payload.get("error") == "ambiguous_adapter":
        raise LinkStatsError(f"more than one adapter is named {ADAPTER_NAME}")
    if payload.get("error") == "counters_unavailable":
        raise LinkStatsError(f"counters for {ADAPTER_NAME} are unavailable")
    if "error" in payload:
        raise LinkStatsError(f"counters for {ADAPTER_NAME} are unavailable")

    name = payload.get("name")
    if name != ADAPTER_NAME:
        raise LinkStatsError(f"statistics were not for the adapter named {ADAPTER_NAME}")

    if not math.isfinite(monotonic_seconds):
        raise LinkStatsError("reading time must be a finite number")

    received_unicast = _whole_number(payload, "received_unicast_packets")
    received_non_unicast = _whole_number(payload, "received_non_unicast_packets")
    transmitted_unicast = _whole_number(payload, "transmitted_unicast_packets")
    transmitted_non_unicast = _whole_number(payload, "transmitted_non_unicast_packets")
    return CounterReading(
        received_packets=received_unicast + received_non_unicast,
        transmitted_packets=transmitted_unicast + transmitted_non_unicast,
        received_bytes=_whole_number(payload, "received_bytes"),
        transmitted_bytes=_whole_number(payload, "transmitted_bytes"),
        monotonic_seconds=float(monotonic_seconds),
    )


def read_ethernet2_counters(runner=None, clock=None):
    """Read current counters for the configured adapter, not the Wi-Fi adapter."""
    if runner is None:
        runner = _run_powershell
    if clock is None:
        clock = time.monotonic

    try:
        return_code, stdout, stderr = runner(STATISTICS_SCRIPT)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise LinkStatsError(f"counters for {ADAPTER_NAME} are unavailable") from error

    text = stdout.strip()
    if not text:
        detail = stderr.strip() or f"reader exited with status {return_code}"
        raise LinkStatsError(f"counters for {ADAPTER_NAME} are unavailable: {detail}")

    try:
        payload = json.loads(text)
    except json.JSONDecodeError as error:
        raise LinkStatsError(f"counters for {ADAPTER_NAME} are unavailable") from error

    if return_code != 0 and "error" not in payload:
        raise LinkStatsError(f"counters for {ADAPTER_NAME} are unavailable")
    return reading_from_payload(payload, clock())


def format_report(previous, current, rate):
    """Text for one measured interval. Labels the counts as adapter counters."""
    lines = [
        "Configured adapter counters. These are Ethernet packet and byte counts, not HTTP POST counts.",
        f"Elapsed seconds: {rate.elapsed_seconds:.3f}",
        f"Received packets: {current.received_packets}",
        f"Transmitted packets: {current.transmitted_packets}",
        f"Received bytes: {current.received_bytes}",
        f"Transmitted bytes: {current.transmitted_bytes}",
    ]
    if rate.counter_reset:
        lines.append("Counter reset detected. No rate calculated for this interval.")
        return "\n".join(lines)

    lines.extend(
        [
            f"Received packets per second: {rate.received_packets_per_second:.3f}",
            f"Transmitted packets per second: {rate.transmitted_packets_per_second:.3f}",
            f"Packets per second: {rate.packets_per_second:.3f}",
            f"Received bytes per second: {rate.received_bytes_per_second:.3f}",
            f"Transmitted bytes per second: {rate.transmitted_bytes_per_second:.3f}",
            f"Bytes per second: {rate.bytes_per_second:.3f}",
        ]
    )
    return "\n".join(lines)


def main(argv=None):
    """Print a few live configured intervals and then exit."""
    parser = argparse.ArgumentParser(
        description="Show live configured-adapter packet and byte rates. Does not read Wi-Fi."
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=2.0,
        help="seconds to wait between counter readings (default: 2)",
    )
    parser.add_argument(
        "--samples",
        type=int,
        default=3,
        help="number of rate intervals to print (default: 3)",
    )
    args = parser.parse_args(argv)
    if not math.isfinite(args.interval) or args.interval <= 0:
        print("configured measurement failed: interval must be a positive number")
        return 1
    if args.samples < 1:
        print("configured measurement failed: samples must be at least 1")
        return 1

    try:
        previous = read_ethernet2_counters()
        print("Configured adapter counters. These are Ethernet packet and byte counts, not HTTP POST counts.")
        print(
            "First reading: "
            f"received packets {previous.received_packets}, "
            f"transmitted packets {previous.transmitted_packets}, "
            f"received bytes {previous.received_bytes}, "
            f"transmitted bytes {previous.transmitted_bytes}"
        )
        for _ in range(args.samples):
            time.sleep(args.interval)
            current = read_ethernet2_counters()
            rate = rates_from_readings(previous, current)
            print()
            print(format_report(previous, current, rate))
            previous = current
    except LinkStatsError as error:
        print(f"Configured-adapter measurement failed: {error}")
        return 1
    return 0


def _whole_number(payload, name):
    if name not in payload:
        raise LinkStatsError(f"configured counter {name} is unavailable")
    value = payload[name]
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise LinkStatsError(f"configured counter {name} is unavailable")
    if isinstance(value, float) and not value.is_integer():
        raise LinkStatsError(f"configured counter {name} is unavailable")
    if not math.isfinite(value):
        raise LinkStatsError(f"configured counter {name} is unavailable")
    number = int(value)
    if number < 0:
        raise LinkStatsError(f"configured counter {name} is unavailable")
    return number


def _run_powershell(script):
    completed = subprocess.run(
        [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            script,
        ],
        capture_output=True,
        timeout=30,
    )
    return completed.returncode, _decode_output(completed.stdout), _decode_output(completed.stderr)


def _decode_output(raw):
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff") or b"\x00" in raw[:80]:
        return raw.decode("utf-16", errors="replace")
    return raw.decode("utf-8", errors="replace")


if __name__ == "__main__":
    sys.exit(main())
