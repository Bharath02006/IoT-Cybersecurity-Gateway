"""Tests for quiet-baseline collection using artificial counter readings."""

import csv
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from gateway.link_stats import CounterReading, LinkStatsError
from gateway.quiet_baseline import (
    BASELINE_LABEL,
    CSV_FIELDS,
    FLOW_BASELINE_FIELDS,
    FLOW_BASELINE_LABEL,
    collect_quiet_baseline,
    collect_flow_aware_baseline,
    collect_scapy_flow_baseline,
)


def reading(received_packets, transmitted_packets, received_bytes, transmitted_bytes, seconds):
    return CounterReading(
        received_packets=received_packets,
        transmitted_packets=transmitted_packets,
        received_bytes=received_bytes,
        transmitted_bytes=transmitted_bytes,
        monotonic_seconds=seconds,
    )


class QuietBaselineCollectionTests(unittest.TestCase):
    def test_writes_measured_windows_with_label_and_required_metrics(self):
        samples = iter(
            [
                reading(100, 40, 1000, 500, 0.0),
                reading(160, 50, 3000, 700, 2.0),
                reading(180, 55, 3500, 900, 4.0),
            ]
        )
        elapsed = [0.0]
        timestamps = iter(("2026-01-01T00:00:02+00:00", "2026-01-01T00:00:04+00:00"))

        def fake_sleep(seconds):
            elapsed[0] += seconds

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "baseline.csv"
            count = collect_quiet_baseline(
                4,
                2,
                output,
                read_counter=lambda: next(samples),
                monotonic=lambda: elapsed[0],
                sleep=fake_sleep,
                timestamp_factory=lambda: next(timestamps),
            )

            with output.open(newline="", encoding="utf-8") as csv_file:
                rows = list(csv.DictReader(csv_file))

        self.assertEqual(count, 2)
        self.assertEqual(len(rows), 2)
        self.assertEqual(tuple(rows[0]), CSV_FIELDS)
        self.assertEqual(rows[0]["timestamp_utc"], "2026-01-01T00:00:02+00:00")
        self.assertEqual(rows[0]["baseline_label"], BASELINE_LABEL)
        self.assertEqual(rows[0]["adapter"], "Test Ethernet Adapter")
        self.assertEqual(rows[0]["elapsed_seconds"], "2.0")
        self.assertEqual(rows[0]["received_packets"], "60")
        self.assertEqual(rows[0]["transmitted_packets"], "10")
        self.assertEqual(rows[0]["received_bytes"], "2000")
        self.assertEqual(rows[0]["transmitted_bytes"], "200")
        self.assertEqual(rows[0]["packets_per_second"], "35.0")
        self.assertEqual(rows[0]["bytes_per_second"], "1100.0")
        self.assertEqual(rows[0]["average_bytes_per_packet"], str(2200 / 70))

    def test_counter_reset_is_recorded_with_empty_measurements(self):
        samples = iter(
            [
                reading(100, 40, 1000, 500, 0.0),
                reading(1, 41, 100, 600, 1.0),
                reading(11, 45, 300, 1000, 2.0),
            ]
        )
        elapsed = [0.0]

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "baseline.csv"
            collect_quiet_baseline(
                2,
                1,
                output,
                read_counter=lambda: next(samples),
                monotonic=lambda: elapsed[0],
                sleep=lambda seconds: elapsed.__setitem__(0, elapsed[0] + seconds),
                timestamp_factory=lambda: "2026-01-01T00:00:00+00:00",
            )
            with output.open(newline="", encoding="utf-8") as csv_file:
                rows = list(csv.DictReader(csv_file))

        self.assertEqual(rows[0]["counter_reset"], "True")
        self.assertEqual(rows[0]["received_packets"], "")
        self.assertEqual(rows[0]["packets_per_second"], "")
        self.assertEqual(rows[1]["counter_reset"], "False")
        self.assertEqual(rows[1]["received_packets"], "10")

    def test_counter_error_does_not_create_a_baseline_file(self):
        samples = iter([reading(1, 1, 1, 1, 0.0)])

        def fail_on_second_read():
            try:
                return next(samples)
            except StopIteration as error:
                raise LinkStatsError("Test Ethernet Adapter counters are unavailable") from error

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "baseline.csv"
            with self.assertRaises(LinkStatsError):
                collect_quiet_baseline(
                    1,
                    1,
                    output,
                    read_counter=fail_on_second_read,
                    monotonic=lambda: 0.0,
                    sleep=lambda _seconds: None,
                )
            self.assertFalse(output.exists())

    def test_rejects_invalid_duration_and_interval(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "baseline.csv"
            for duration, interval in ((0, 1), (1, 0), (float("inf"), 1)):
                with self.subTest(duration=duration, interval=interval):
                    with self.assertRaises(ValueError):
                        collect_quiet_baseline(duration, interval, output)

    def test_does_not_overwrite_an_existing_file(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "baseline.csv"
            output.write_text("existing", encoding="utf-8")
            with self.assertRaises(FileExistsError):
                collect_quiet_baseline(1, 1, output)
            self.assertEqual(output.read_text(encoding="utf-8"), "existing")


def flow_window():
    return {
        "timestamp_utc": "2026-11-12T12:00:02+00:00",
        "component_id": 216,
        "pktmon_event_evidence": {
            "status": "reconciled",
            "reconciled": True,
            "scope": {"component_ids": [216], "edge_ids": [1]},
            "events_lost": 0,
            "buffers_lost": 0,
            "flow_reconciliation": [
                {"component_id": 216, "edge_id": 1, "direction": "RX",
                 "counter_packets_bytes": (2, 120), "event_packets_bytes": (2, 120),
                 "matches": True},
                {"component_id": 216, "edge_id": 1, "direction": "TX",
                 "counter_packets_bytes": (2, 120), "event_packets_bytes": (2, 120),
                 "matches": True},
            ],
            "drop_reconciliation": [
                {"component_id": 216, "direction": "RX",
                 "counter_packets_bytes": (0, 0), "event_packets_bytes": (0, 0),
                 "matches": True},
                {"component_id": 216, "direction": "TX",
                 "counter_packets_bytes": (0, 0), "event_packets_bytes": (0, 0),
                 "matches": True},
            ],
            "configured_esp32_source_ip_mismatch_count": 0,
        },
        "flow_traffic_measurement": {
            "measurement_source": "pktmon_packet_records",
            "status": "reconciled",
            "capture_completeness": "reconciled_component_scope",
            "baseline_eligible": True,
            "incomplete_reasons": [],
            "component_id": 216,
            "edge_ids": [1],
            "elapsed_seconds": 2.0,
            "packets": 4,
            "bytes": 240,
            "packets_per_second": 2.0,
            "bytes_per_second": 120.0,
            "excluded_expected_esp32_receiver_packet_count": 1,
        },
    }


class FlowBaselineCollectionTests(unittest.TestCase):
    def test_persists_only_reconciled_flow_measurements_and_scope(self):
        windows = []

        def provider(seconds):
            window = flow_window()
            window["flow_traffic_measurement"]["elapsed_seconds"] = seconds
            window["flow_traffic_measurement"]["packets_per_second"] = 4 / seconds
            window["flow_traffic_measurement"]["bytes_per_second"] = 240 / seconds
            windows.append(window)
            return window

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "flow.csv"
            with patch("gateway.quiet_baseline.read_ethernet2_counters",
                       side_effect=AssertionError("adapter counters must not be read")):
                count = collect_flow_aware_baseline(
                    5, 2, output, window_provider=provider,
                )
            with output.open(newline="", encoding="utf-8") as csv_file:
                rows = list(csv.DictReader(csv_file))

        self.assertEqual(count, 3)
        self.assertEqual(len(windows), 3)
        self.assertEqual(tuple(rows[0]), FLOW_BASELINE_FIELDS)
        self.assertEqual(rows[0]["baseline_label"], FLOW_BASELINE_LABEL)
        self.assertEqual(rows[0]["component_ids"], "[216]")
        self.assertEqual(rows[0]["edge_ids"], "[1]")
        self.assertEqual(rows[0]["packets"], "4")
        self.assertEqual(rows[0]["bytes"], "240")
        self.assertEqual(rows[0]["excluded_expected_esp32_receiver_packet_count"], "1")

    def test_reconciled_zero_transport_measurement_is_persisted(self):
        window = flow_window()
        measurement = window["flow_traffic_measurement"]
        measurement.update({
            "packets": 0,
            "bytes": 0,
            "packets_per_second": 0.0,
            "bytes_per_second": 0.0,
            "excluded_expected_esp32_receiver_packet_count": 0,
        })
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "flow.csv"
            collect_flow_aware_baseline(
                1, 1, output, window_provider=lambda _seconds: window,
            )
            with output.open(newline="", encoding="utf-8") as csv_file:
                row = next(csv.DictReader(csv_file))
        self.assertEqual(row["packets"], "0")
        self.assertEqual(row["bytes"], "0")

    def test_invalid_window_aborts_without_creating_baseline(self):
        invalid_windows = []
        invalid = flow_window()
        invalid["pktmon_event_evidence"]["reconciled"] = False
        invalid_windows.append(invalid)
        invalid = flow_window()
        invalid["pktmon_event_evidence"]["events_lost"] = 1
        invalid_windows.append(invalid)
        invalid = flow_window()
        invalid["pktmon_event_evidence"]["scope"]["edge_ids"] = [2]
        invalid_windows.append(invalid)
        invalid = flow_window()
        invalid["pktmon_event_evidence"]["configured_esp32_source_ip_mismatch_count"] = 1
        invalid_windows.append(invalid)
        invalid = flow_window()
        invalid["flow_traffic_measurement"]["status"] = "incomplete"
        invalid_windows.append(invalid)

        for window in invalid_windows:
            with self.subTest(window=window):
                with tempfile.TemporaryDirectory() as directory:
                    output = Path(directory) / "flow.csv"
                    with self.assertRaises(ValueError):
                        collect_flow_aware_baseline(
                            1, 1, output, window_provider=lambda _seconds: window,
                        )
                    self.assertFalse(output.exists())

    def test_bad_second_window_leaves_no_partial_file(self):
        calls = [0]

        def provider(_seconds):
            calls[0] += 1
            window = flow_window()
            if calls[0] == 2:
                window["flow_traffic_measurement"]["bytes_per_second"] = 999
            return window

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "flow.csv"
            with self.assertRaises(ValueError):
                collect_flow_aware_baseline(2, 1, output, window_provider=provider)
            self.assertFalse(output.exists())


def scapy_flow_window():
    interface = {
        "name": "Test Ethernet Adapter",
        "description": "Synthetic Ethernet Adapter",
        "index": 42,
        "ip": "192.0.2.1",
        "mac": "02:00:00:00:00:01",
    }
    return {
        "timestamp_utc": "2026-11-13T12:00:05Z",
        "interface": interface,
        "capture_window": {
            "event_sequence_complete": True,
            "missing_event_count": 0,
            "capture_status": {"status": "available"},
        },
        "flow_traffic_measurement": {
            "measurement_source": "scapy_npcap_packet_records",
            "status": "measured",
            "capture_completeness": "local_event_sequence_observed",
            "baseline_eligible": True,
            "incomplete_reasons": [],
            "elapsed_seconds": 5.0,
            "packets": 10,
            "bytes": 600,
            "packets_per_second": 2.0,
            "bytes_per_second": 120.0,
            "excluded_expected_esp32_receiver_packet_count": 2,
            "configured_esp32_source_ip_mismatch_count": 0,
            "event_count": 12,
            "event_ids": list(range(1, 13)),
            "interface": interface,
        },
    }


class ScapyFlowBaselineCollectionTests(unittest.TestCase):
    def test_writes_separate_scapy_schema_from_valid_five_second_windows(self):
        windows = []

        def provider(seconds):
            self.assertEqual(seconds, 5)
            window = scapy_flow_window()
            windows.append(window)
            return window

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "scapy.csv"
            count = collect_scapy_flow_baseline(
                10, 5, output, window_provider=provider,
                timestamp_factory=lambda: "2026-11-13T12:00:05Z",
            )
            with output.open(newline="", encoding="utf-8") as file:
                rows = list(csv.DictReader(file))

        self.assertEqual(count, 2)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["measurement_source"], "scapy_npcap_packet_records")
        self.assertEqual(rows[0]["capture_completeness"], "local_event_sequence_observed")
        self.assertEqual(rows[0]["packets_per_second"], "2.0")
        self.assertEqual(rows[0]["excluded_expected_esp32_receiver_packet_count"], "2")

    def test_any_invalid_scapy_window_aborts_without_creating_file(self):
        calls = [0]

        def provider(_seconds):
            calls[0] += 1
            window = scapy_flow_window()
            if calls[0] == 2:
                window["capture_window"]["missing_event_count"] = 1
                window["capture_window"]["event_sequence_complete"] = False
            return window

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "scapy.csv"
            with self.assertRaisesRegex(ValueError, "incomplete"):
                collect_scapy_flow_baseline(10, 5, output, window_provider=provider)
            self.assertFalse(output.exists())

    def test_scapy_baseline_requires_five_second_intervals(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, "exactly 5"):
                collect_scapy_flow_baseline(
                    10, 2, Path(directory) / "scapy.csv", window_provider=lambda _s: None,
                )


if __name__ == "__main__":
    unittest.main()
