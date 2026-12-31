"""Collect a quiet-traffic baseline from the configured Windows adapter."""

import argparse
import csv
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import sys
import time
import uuid

from gateway.link_stats import ADAPTER_NAME, LinkStatsError, read_ethernet2_counters
from gateway.windows import WindowError, measure_window
from gateway.rules import (
    FLOW_BASELINE_FIELDS,
    FLOW_BASELINE_LABEL,
    FLOW_CAPTURE_COMPLETENESS,
    FLOW_MEASUREMENT_SOURCE,
    DEFAULT_SCAPY_FLOW_BASELINE_PATH,
    LOCAL_BASELINE_PATH,
    LOCAL_FLOW_BASELINE_PATH,
    SCAPY_FLOW_BASELINE_FIELDS,
    SCAPY_FLOW_BASELINE_LABEL,
    SCAPY_FLOW_CAPTURE_STATUS,
    SCAPY_FLOW_MEASUREMENT_SOURCE,
)
from gateway.port_observe import build_scapy_measurement_window


BASELINE_LABEL = "quiet_traffic_baseline"
DEFAULT_OUTPUT = LOCAL_BASELINE_PATH
CSV_FIELDS = (
    "timestamp_utc",
    "baseline_label",
    "adapter",
    "elapsed_seconds",
    "received_packets",
    "transmitted_packets",
    "total_packets",
    "received_bytes",
    "transmitted_bytes",
    "total_bytes",
    "received_packets_per_second",
    "transmitted_packets_per_second",
    "packets_per_second",
    "received_bytes_per_second",
    "transmitted_bytes_per_second",
    "bytes_per_second",
    "received_average_bytes_per_packet",
    "transmitted_average_bytes_per_packet",
    "average_bytes_per_packet",
    "counter_reset",
)


def collect_quiet_baseline(
    duration_seconds,
    interval_seconds,
    output_path=DEFAULT_OUTPUT,
    *,
    read_counter=read_ethernet2_counters,
    monotonic=time.monotonic,
    sleep=time.sleep,
    timestamp_factory=None,
):
    """Collect real configured readings and write completed windows to CSV.

    The output is written only after collection succeeds, preventing a failed
    or interrupted run from being mistaken for a complete baseline.
    """
    _validate_duration(duration_seconds, "duration")
    _validate_duration(interval_seconds, "interval")

    path = Path(output_path)
    if path.exists():
        raise FileExistsError(f"baseline output already exists: {path}")

    if timestamp_factory is None:
        timestamp_factory = _utc_timestamp

    deadline = monotonic() + duration_seconds
    previous = read_counter()
    rows = []

    while True:
        remaining = deadline - monotonic()
        if remaining <= 0:
            break
        sleep(min(interval_seconds, remaining))
        current = read_counter()
        measurement = measure_window([previous, current])
        rows.append(_csv_row(timestamp_factory(), measurement))
        previous = current

    if not rows:
        raise ValueError("collection ended before a complete measurement window was recorded")

    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=CSV_FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    return len(rows)


def collect_flow_aware_baseline(
    duration_seconds,
    interval_seconds,
    output_path=LOCAL_FLOW_BASELINE_PATH,
    *,
    window_provider,
    timestamp_factory=None,
):
    """Write a separate baseline from validated PktMon flow measurement windows.

    ``window_provider(seconds)`` must use the existing PktMon capture path and
    return its complete per-window result. No adapter counters are read here.
    The output is created only after every requested window validates.
    """
    _validate_duration(duration_seconds, "duration")
    _validate_duration(interval_seconds, "interval")
    if not callable(window_provider):
        raise ValueError("window_provider must be callable")
    path = Path(output_path)
    if path.exists():
        raise FileExistsError(f"flow baseline output already exists: {path}")

    rows = []
    scheduled = 0.0
    while scheduled < duration_seconds:
        requested = min(interval_seconds, duration_seconds - scheduled)
        window = window_provider(requested)
        timestamp = (
            timestamp_factory()
            if timestamp_factory is not None
            else window.get("timestamp_utc") if isinstance(window, dict) else None
        )
        rows.append(_validated_flow_baseline_row(timestamp, window))
        scheduled += requested

    if not rows:
        raise ValueError("collection ended before a flow baseline window was recorded")
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=FLOW_BASELINE_FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    return len(rows)


def collect_scapy_flow_baseline(
    duration_seconds,
    interval_seconds=5,
    output_path=DEFAULT_SCAPY_FLOW_BASELINE_PATH,
    *,
    window_provider,
    timestamp_factory=None,
):
    """Persist validated five-second Scapy windows to a separate CSV.

    The CSV is written only after every requested window passes validation.
    This baseline describes captured records; it does not attest to complete
    physical capture or Npcap packet-loss statistics.
    """
    _validate_duration(duration_seconds, "duration")
    _validate_duration(interval_seconds, "interval")
    if interval_seconds != 5:
        raise ValueError("Scapy flow baseline windows must be exactly 5 seconds")
    if duration_seconds % 5 != 0:
        raise ValueError("Scapy flow baseline duration must contain whole 5-second windows")
    if not callable(window_provider):
        raise ValueError("window_provider must be callable")
    path = Path(output_path)
    if path.exists():
        raise FileExistsError(f"Scapy flow baseline output already exists: {path}")
    rows = []
    for _ in range(int(duration_seconds // 5)):
        window = window_provider(5)
        timestamp = (
            timestamp_factory() if timestamp_factory is not None
            else window.get("timestamp_utc") if isinstance(window, dict) else None
        )
        rows.append(_validated_scapy_baseline_row(timestamp, window))
    if not rows:
        raise ValueError("collection ended before a Scapy flow baseline window was recorded")
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=SCAPY_FLOW_BASELINE_FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    return len(rows)


def scapy_baseline_window_provider(capture_service, *, policy=None):
    """Adapt the existing live capture service into non-overlapping 5s windows.

    This function never starts or owns a capture thread. The caller supplies
    the already-running LivePacketCapture instance.
    """
    if not callable(getattr(capture_service, "event_cursor", None)) or not callable(
        getattr(capture_service, "collect_window", None)
    ):
        raise ValueError("capture_service must be the running Scapy packet service")
    cursor = [capture_service.event_cursor()]
    index = [0]
    run_id = uuid.uuid4().hex

    def provider(seconds):
        if seconds != 5:
            raise ValueError("Scapy flow baseline windows must be exactly 5 seconds")
        capture = capture_service.collect_window(cursor[0], 5)
        cursor[0] = capture.get("to_event_id", cursor[0])
        window = build_scapy_measurement_window(
            capture,
            timestamp_utc=_utc_timestamp(),
            policy=policy,
            capture_id=f"scapy-baseline-{run_id}-window-{index[0]}",
            window_index=index[0],
        )
        index[0] += 1
        return window

    return provider


def _validated_scapy_baseline_row(timestamp, window):
    if not isinstance(timestamp, str) or not timestamp.strip():
        raise ValueError("Scapy flow baseline window is missing timestamp_utc")
    if not isinstance(window, dict):
        raise ValueError("Scapy flow baseline provider returned an invalid window")
    measurement = window.get("flow_traffic_measurement")
    capture = window.get("capture_window")
    interface = window.get("interface")
    if (
        not isinstance(measurement, dict)
        or measurement.get("status") != "measured"
        or measurement.get("baseline_eligible") is not True
        or measurement.get("measurement_source") != SCAPY_FLOW_MEASUREMENT_SOURCE
        or measurement.get("capture_completeness") != SCAPY_FLOW_CAPTURE_STATUS
        or measurement.get("incomplete_reasons") != []
    ):
        raise ValueError("Scapy flow baseline measurement is missing or incomplete")
    if (
        not isinstance(capture, dict)
        or capture.get("event_sequence_complete") is not True
        or capture.get("missing_event_count") != 0
        or not isinstance(capture.get("capture_status"), dict)
        or capture["capture_status"].get("status") != "available"
    ):
        raise ValueError("Scapy flow baseline capture window is incomplete")
    if not isinstance(interface, dict) or interface != measurement.get("interface"):
        raise ValueError("Scapy flow baseline interface identity is missing or mismatched")
    event_ids = measurement.get("event_ids")
    event_count = measurement.get("event_count")
    if (
        not isinstance(event_ids, list)
        or isinstance(event_count, bool) or not isinstance(event_count, int)
        or event_count != len(event_ids)
        or any(isinstance(value, bool) or not isinstance(value, int) for value in event_ids)
        or event_ids != sorted(set(event_ids))
    ):
        raise ValueError("Scapy flow baseline event identities are missing or duplicated")
    mismatch = measurement.get("configured_esp32_source_ip_mismatch_count")
    if isinstance(mismatch, bool) or mismatch != 0:
        raise ValueError("Scapy flow baseline has a configured ESP32 IP mismatch")
    elapsed = _valid_flow_number(measurement.get("elapsed_seconds"), "elapsed_seconds")
    if not math.isclose(elapsed, 5.0, rel_tol=0, abs_tol=0.25):
        raise ValueError("Scapy flow baseline window duration is not approximately 5 seconds")
    packets = _valid_flow_integer(measurement.get("packets"), "packets")
    byte_count = _valid_flow_integer(measurement.get("bytes"), "bytes")
    packet_rate = _valid_flow_number(measurement.get("packets_per_second"), "packets_per_second")
    byte_rate = _valid_flow_number(measurement.get("bytes_per_second"), "bytes_per_second")
    if not math.isclose(packet_rate, packets / elapsed, rel_tol=1e-9, abs_tol=1e-9):
        raise ValueError("Scapy baseline packet rate does not match captured counts")
    if not math.isclose(byte_rate, byte_count / elapsed, rel_tol=1e-9, abs_tol=1e-9):
        raise ValueError("Scapy baseline byte rate does not match captured counts")
    excluded = _valid_flow_integer(
        measurement.get("excluded_expected_esp32_receiver_packet_count"),
        "excluded_expected_esp32_receiver_packet_count",
    )
    identity_json = json.dumps(interface, sort_keys=True, separators=(",", ":"))
    return {
        "timestamp_utc": timestamp,
        "baseline_label": SCAPY_FLOW_BASELINE_LABEL,
        "adapter": ADAPTER_NAME,
        "measurement_source": SCAPY_FLOW_MEASUREMENT_SOURCE,
        "measurement_status": measurement["status"],
        "capture_completeness": SCAPY_FLOW_CAPTURE_STATUS,
        "interface_identity": identity_json,
        "elapsed_seconds": elapsed,
        "packets": packets,
        "bytes": byte_count,
        "packets_per_second": packet_rate,
        "bytes_per_second": byte_rate,
        "excluded_expected_esp32_receiver_packet_count": excluded,
        "configured_esp32_source_ip_mismatch_count": mismatch,
        "event_count": event_count,
    }


def _validated_flow_baseline_row(timestamp, window):
    if not isinstance(timestamp, str) or not timestamp.strip():
        raise ValueError("flow baseline window is missing timestamp_utc")
    if not isinstance(window, dict):
        raise ValueError("flow baseline provider returned an invalid window")
    component_id = window.get("component_id")
    if isinstance(component_id, bool) or not isinstance(component_id, int) or component_id < 1:
        raise ValueError("flow baseline window has an invalid component_id")
    evidence = window.get("pktmon_event_evidence")
    if (
        not isinstance(evidence, dict)
        or evidence.get("reconciled") is not True
        or evidence.get("status") != "reconciled"
    ):
        raise ValueError("flow baseline window lacks reconciled PktMon evidence")
    if evidence.get("status") != "reconciled":
        raise ValueError("flow baseline PktMon evidence is not reconciled")
    for name in ("events_lost", "buffers_lost"):
        value = evidence.get(name)
        if isinstance(value, bool) or value != 0:
            raise ValueError(f"flow baseline PktMon evidence has missing or nonzero {name}")
    scope = evidence.get("scope")
    if not isinstance(scope, dict) or scope.get("component_ids") != [component_id]:
        raise ValueError("flow baseline PktMon component scope does not match the window")
    edge_ids = scope.get("edge_ids")
    if (
        not isinstance(edge_ids, list)
        or not edge_ids
        or any(isinstance(edge, bool) or not isinstance(edge, int) or edge < 1 for edge in edge_ids)
        or len(set(edge_ids)) != len(edge_ids)
    ):
        raise ValueError("flow baseline PktMon edge scope is missing or invalid")
    edge_ids = sorted(edge_ids)
    flow_rows = evidence.get("flow_reconciliation")
    flow_dimensions = set()
    if isinstance(flow_rows, list):
        for row in flow_rows:
            if (
                not isinstance(row, dict)
                or row.get("component_id") != component_id
                or row.get("matches") is not True
                or row.get("direction") not in ("RX", "TX")
                or isinstance(row.get("edge_id"), bool)
                or not isinstance(row.get("edge_id"), int)
                or row.get("edge_id") not in edge_ids
                or not _reconciled_pair(row)
            ):
                raise ValueError("flow baseline PktMon counter reconciliation is incomplete")
            flow_dimensions.add((row.get("edge_id"), row["direction"]))
    if (
        flow_dimensions != {(edge, direction) for edge in edge_ids for direction in ("RX", "TX")}
        or not isinstance(flow_rows, list)
        or len(flow_dimensions) != len(flow_rows)
    ):
        raise ValueError("flow baseline Flow Counter dimensions do not match the edge scope")
    drop_rows = evidence.get("drop_reconciliation")
    drop_directions = set()
    if isinstance(drop_rows, list):
        for row in drop_rows:
            if (
                not isinstance(row, dict)
                or row.get("component_id") != component_id
                or row.get("matches") is not True
                or row.get("direction") not in ("RX", "TX")
                or not _reconciled_pair(row)
            ):
                raise ValueError("flow baseline PktMon counter reconciliation is incomplete")
            drop_directions.add(row["direction"])
    if drop_directions != {"RX", "TX"}:
        raise ValueError("flow baseline PktMon counter reconciliation is incomplete")
    mismatch_count = evidence.get("configured_esp32_source_ip_mismatch_count")
    if isinstance(mismatch_count, bool) or mismatch_count != 0:
        raise ValueError("flow baseline window has an ESP32 identity/IP mismatch")

    measurement = window.get("flow_traffic_measurement")
    if (
        not isinstance(measurement, dict)
        or measurement.get("status") != "reconciled"
        or measurement.get("baseline_eligible") is not True
        or measurement.get("capture_completeness") != FLOW_CAPTURE_COMPLETENESS
        or measurement.get("measurement_source") != FLOW_MEASUREMENT_SOURCE
        or measurement.get("component_id") != component_id
        or measurement.get("edge_ids") != edge_ids
        or measurement.get("incomplete_reasons") != []
    ):
        raise ValueError("flow baseline measurement is missing, incomplete, or mismatched")

    elapsed = _valid_flow_number(measurement.get("elapsed_seconds"), "elapsed_seconds")
    if elapsed <= 0:
        raise ValueError("flow baseline elapsed_seconds must be positive")
    packets = _valid_flow_integer(measurement.get("packets"), "packets")
    byte_count = _valid_flow_integer(measurement.get("bytes"), "bytes")
    packet_rate = _valid_flow_number(measurement.get("packets_per_second"), "packets_per_second")
    byte_rate = _valid_flow_number(measurement.get("bytes_per_second"), "bytes_per_second")
    if not math.isclose(packet_rate, packets / elapsed, rel_tol=1e-9, abs_tol=1e-9):
        raise ValueError("flow baseline packet rate does not match its counts")
    if not math.isclose(byte_rate, byte_count / elapsed, rel_tol=1e-9, abs_tol=1e-9):
        raise ValueError("flow baseline byte rate does not match its counts")
    excluded = _valid_flow_integer(
        measurement.get("excluded_expected_esp32_receiver_packet_count"),
        "excluded_expected_esp32_receiver_packet_count",
    )
    if _valid_flow_integer(mismatch_count, "configured ESP32 IP mismatch count") != 0:
        raise ValueError("flow baseline window has an ESP32 identity/IP mismatch")

    return {
        "timestamp_utc": timestamp,
        "baseline_label": FLOW_BASELINE_LABEL,
        "adapter": ADAPTER_NAME,
        "measurement_source": FLOW_MEASUREMENT_SOURCE,
        "measurement_status": measurement["status"],
        "component_ids": json.dumps([component_id], separators=(",", ":")),
        "edge_ids": json.dumps(edge_ids, separators=(",", ":")),
        "capture_completeness": FLOW_CAPTURE_COMPLETENESS,
        "events_lost": evidence["events_lost"],
        "buffers_lost": evidence["buffers_lost"],
        "elapsed_seconds": elapsed,
        "packets": packets,
        "bytes": byte_count,
        "packets_per_second": packet_rate,
        "bytes_per_second": byte_rate,
        "excluded_expected_esp32_receiver_packet_count": excluded,
        "configured_esp32_source_ip_mismatch_count": 0,
    }


def _valid_flow_integer(value, name):
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"flow baseline {name} must be a non-negative integer")
    return value


def _valid_flow_number(value, name):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"flow baseline {name} must be a finite non-negative number")
    if not math.isfinite(value) or value < 0:
        raise ValueError(f"flow baseline {name} must be a finite non-negative number")
    return float(value)


def _reconciled_pair(row):
    counter = row.get("counter_packets_bytes")
    events = row.get("event_packets_bytes")
    return (
        isinstance(counter, (tuple, list))
        and isinstance(events, (tuple, list))
        and len(counter) == 2
        and len(events) == 2
        and all(
            isinstance(value, int) and not isinstance(value, bool) and value >= 0
            for value in (*counter, *events)
        )
        and tuple(counter) == tuple(events)
    )


def _csv_row(timestamp, measurement):
    row = {field: measurement.get(field) for field in CSV_FIELDS}
    row.update(
        {
            "timestamp_utc": timestamp,
            "baseline_label": BASELINE_LABEL,
            "adapter": ADAPTER_NAME,
            "counter_reset": measurement["counter_reset"],
        }
    )
    return row


def _utc_timestamp():
    return datetime.now(timezone.utc).isoformat()


def _validate_duration(value, name):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a positive number of seconds")
    if not math.isfinite(value) or value <= 0:
        raise ValueError(f"{name} must be a positive number of seconds")


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=(
            "Collect a quiet-traffic baseline from the configured adapter only. "
            "No ESP32 telemetry or Wi-Fi statistics are included."
        )
    )
    parser.add_argument(
        "--duration",
        type=float,
        default=300,
        help="collection duration in seconds (default: 300)",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=5,
        help="seconds between counter readings (default: 5)",
    )
    args = parser.parse_args(argv)

    try:
        count = collect_quiet_baseline(args.duration, args.interval)
    except (LinkStatsError, WindowError, OSError, ValueError) as error:
        print(f"Quiet-traffic baseline collection failed: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Quiet-traffic baseline collection interrupted; no CSV was written.", file=sys.stderr)
        return 130

    print(
        f"Saved {count} quiet-traffic measurement windows from {ADAPTER_NAME} "
        f"to {DEFAULT_OUTPUT}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
