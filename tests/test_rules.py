"""Tests for baseline-derived traffic rules using artificial CSV measurements."""

import csv
import json
from pathlib import Path
import tempfile
import unittest

from gateway.rules import (
    BaselineThresholds,
    BaselineError,
    FLOW_BASELINE_FIELDS,
    FLOW_BASELINE_LABEL,
    FLOW_CAPTURE_COMPLETENESS,
    FLOW_MEASUREMENT_SOURCE,
    FlowBaselineThresholds,
    RuleInputError,
    evaluate_traffic_rules,
    evaluate_flow_traffic_rules,
    load_baseline_thresholds,
    load_flow_baseline_thresholds,
    SCAPY_FLOW_BASELINE_FIELDS,
    SCAPY_FLOW_BASELINE_LABEL,
    SCAPY_FLOW_CAPTURE_STATUS,
    SCAPY_FLOW_MEASUREMENT_SOURCE,
    ScapyFlowBaselineThresholds,
    load_scapy_flow_baseline_thresholds,
    evaluate_scapy_flow_traffic_rules,
)


BASELINE_FIELDS = (
    "baseline_label",
    "adapter",
    "packets_per_second",
    "bytes_per_second",
    "counter_reset",
)


def write_baseline(directory, rows):
    path = Path(directory) / "artificial_baseline.csv"
    with path.open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=BASELINE_FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    return path


def baseline_rows(count=24):
    return [
        {
            "baseline_label": "quiet_traffic_baseline",
            "adapter": "Test Ethernet Adapter",
            "packets_per_second": str(index + 1),
            "bytes_per_second": str((index + 1) * 60),
            "counter_reset": "False",
        }
        for index in range(count)
    ]


def flow_baseline_rows(count=24):
    rows = []
    for index in range(count):
        packet_rate = index + 1
        byte_rate = packet_rate * 60
        rows.append({
            "timestamp_utc": f"2026-01-01T00:00:{index:02d}+00:00",
            "baseline_label": FLOW_BASELINE_LABEL,
            "adapter": "Test Ethernet Adapter",
            "measurement_source": FLOW_MEASUREMENT_SOURCE,
            "measurement_status": "reconciled",
            "component_ids": json.dumps([216]),
            "edge_ids": json.dumps([1]),
            "capture_completeness": FLOW_CAPTURE_COMPLETENESS,
            "events_lost": "0",
            "buffers_lost": "0",
            "elapsed_seconds": "2",
            "packets": str(packet_rate * 2),
            "bytes": str(byte_rate * 2),
            "packets_per_second": str(packet_rate),
            "bytes_per_second": str(byte_rate),
            "excluded_expected_esp32_receiver_packet_count": "0",
            "configured_esp32_source_ip_mismatch_count": "0",
        })
    return rows


def write_flow_baseline(directory, rows):
    path = Path(directory) / "artificial_flow_baseline.csv"
    with path.open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=FLOW_BASELINE_FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    return path


class ThresholdLoadingTests(unittest.TestCase):
    def test_derives_configurable_percentile_thresholds(self):
        with tempfile.TemporaryDirectory() as directory:
            path = write_baseline(directory, baseline_rows())
            thresholds = load_baseline_thresholds(
                path,
                percentile=0.5,
                multiplier=2.0,
                minimum_samples=20,
            )

        self.assertEqual(thresholds.sample_count, 24)
        self.assertEqual(thresholds.packet_rate_threshold, 25.0)
        self.assertEqual(thresholds.byte_rate_threshold, 1500.0)
        self.assertEqual(thresholds.percentile, 0.5)
        self.assertEqual(thresholds.multiplier, 2.0)

    def test_excludes_counter_reset_rows(self):
        rows = baseline_rows()
        rows[-1]["counter_reset"] = "True"
        with tempfile.TemporaryDirectory() as directory:
            path = write_baseline(directory, rows)
            thresholds = load_baseline_thresholds(path, minimum_samples=20)
        self.assertEqual(thresholds.sample_count, 23)

    def test_rejects_missing_file(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(BaselineError):
                load_baseline_thresholds(Path(directory) / "missing.csv")

    def test_rejects_insufficient_valid_rows(self):
        with tempfile.TemporaryDirectory() as directory:
            path = write_baseline(directory, baseline_rows(19))
            with self.assertRaises(BaselineError):
                load_baseline_thresholds(path, minimum_samples=20)

    def test_rejects_invalid_values_and_metadata(self):
        cases = []
        bad_value = baseline_rows()
        bad_value[0]["packets_per_second"] = "not-a-number"
        cases.append(bad_value)

        wrong_adapter = baseline_rows()
        wrong_adapter[0]["adapter"] = "Wi-Fi"
        cases.append(wrong_adapter)

        wrong_label = baseline_rows()
        wrong_label[0]["baseline_label"] = "attack_data"
        cases.append(wrong_label)

        for rows in cases:
            with self.subTest(rows=rows[0]):
                with tempfile.TemporaryDirectory() as directory:
                    path = write_baseline(directory, rows)
                    with self.assertRaises(BaselineError):
                        load_baseline_thresholds(path, minimum_samples=20)

    def test_rejects_invalid_threshold_configuration(self):
        with tempfile.TemporaryDirectory() as directory:
            path = write_baseline(directory, baseline_rows())
            for options in (
                {"percentile": 1.1},
                {"percentile": 0.0},
                {"multiplier": 1.0},
                {"multiplier": float("inf")},
                {"minimum_samples": 0},
            ):
                with self.subTest(options=options):
                    with self.assertRaises(ValueError):
                        load_baseline_thresholds(path, **options)


class FlowThresholdLoadingTests(unittest.TestCase):
    def test_calculates_flow_thresholds_with_distinct_threshold_type(self):
        with tempfile.TemporaryDirectory() as directory:
            path = write_flow_baseline(directory, flow_baseline_rows())
            thresholds = load_flow_baseline_thresholds(
                path, percentile=0.5, multiplier=2, minimum_samples=20,
            )
        self.assertIsInstance(thresholds, FlowBaselineThresholds)
        self.assertEqual(thresholds.packet_rate_threshold, 25.0)
        self.assertEqual(thresholds.byte_rate_threshold, 1500.0)
        self.assertEqual(thresholds.sample_count, 24)
        self.assertEqual(thresholds.component_ids, (216,))
        self.assertEqual(thresholds.edge_ids, (1,))

    def test_rejects_adapter_counter_csv(self):
        with tempfile.TemporaryDirectory() as directory:
            path = write_baseline(directory, baseline_rows())
            with self.assertRaises(BaselineError):
                load_flow_baseline_thresholds(path, minimum_samples=1)

    def test_rejects_invalid_evidence_and_measurement_metadata(self):
        cases = (
            ("measurement_source", "adapter_counters"),
            ("measurement_status", "incomplete"),
            ("capture_completeness", "unknown"),
            ("events_lost", "1"),
            ("buffers_lost", ""),
            ("configured_esp32_source_ip_mismatch_count", "1"),
            ("packets_per_second", "nan"),
            ("bytes", "-1"),
            ("bytes_per_second", "999"),
        )
        for field, value in cases:
            with self.subTest(field=field):
                rows = flow_baseline_rows()
                rows[0][field] = value
                with tempfile.TemporaryDirectory() as directory:
                    path = write_flow_baseline(directory, rows)
                    with self.assertRaises(BaselineError):
                        load_flow_baseline_thresholds(path, minimum_samples=1)

    def test_rejects_inconsistent_component_or_edge_scope(self):
        for field, value in (("component_ids", "[217]"), ("edge_ids", "[2]")):
            with self.subTest(field=field):
                rows = flow_baseline_rows()
                rows[1][field] = value
                with tempfile.TemporaryDirectory() as directory:
                    path = write_flow_baseline(directory, rows)
                    with self.assertRaisesRegex(BaselineError, "mismatched component/edge scope"):
                        load_flow_baseline_thresholds(path, minimum_samples=1)

    def test_rejects_insufficient_flow_samples(self):
        with tempfile.TemporaryDirectory() as directory:
            path = write_flow_baseline(directory, flow_baseline_rows(19))
            with self.assertRaises(BaselineError):
                load_flow_baseline_thresholds(path, minimum_samples=20)

    def test_rejects_invalid_threshold_objects(self):
        invalid = BaselineThresholds(float("nan"), 100.0, 20, 0.95, 2.0)
        with self.assertRaises(RuleInputError):
            evaluate_traffic_rules(
                    {"packets_per_second": 1, "bytes_per_second": 1},
                    invalid,
            )


class TrafficRuleTests(unittest.TestCase):
    def setUp(self):
        with tempfile.TemporaryDirectory() as directory:
            path = write_baseline(directory, baseline_rows())
            self.thresholds = load_baseline_thresholds(
                path,
                percentile=0.5,
                multiplier=2,
                minimum_samples=20,
            )

    def test_indicators_compare_packet_and_byte_rates_to_thresholds(self):
        results = evaluate_traffic_rules(
            {"packets_per_second": 30, "bytes_per_second": 1800},
            self.thresholds,
        )
        self.assertEqual([item["rule_name"] for item in results], ["traffic_flood", "traffic_volume_spike"])
        self.assertTrue(results[0]["suspicious"])
        self.assertEqual(results[0]["measured_value"], 30.0)
        self.assertEqual(results[0]["threshold"], 25.0)
        self.assertIn("may indicate", results[0]["explanation"])
        self.assertIn("review", results[0]["recommended_action"].lower())
        self.assertTrue(results[1]["suspicious"])
        self.assertEqual(results[1]["measured_value"], 1800.0)
        self.assertEqual(results[1]["threshold"], 1500.0)
        self.assertIn("may indicate", results[1]["explanation"])

    def test_baseline_like_rates_are_not_flagged(self):
        results = evaluate_traffic_rules(
            {"packets_per_second": 12, "bytes_per_second": 720},
            self.thresholds,
        )
        self.assertEqual([item["suspicious"] for item in results], [False, False])

    def test_counter_reset_is_not_misreported_as_suspicious(self):
        results = evaluate_traffic_rules(
            {
                "counter_reset": True,
                "packets_per_second": None,
                "bytes_per_second": None,
            },
            self.thresholds,
        )
        self.assertEqual([item["suspicious"] for item in results], [False, False])

    def test_missing_or_invalid_measurement_is_rejected(self):
        for measurement in (
            {},
            {"packets_per_second": 1},
            {"packets_per_second": -1, "bytes_per_second": 10},
            {"packets_per_second": float("nan"), "bytes_per_second": 10},
            {"packets_per_second": True, "bytes_per_second": 10},
        ):
            with self.subTest(measurement=measurement):
                with self.assertRaises(RuleInputError):
                    evaluate_traffic_rules(measurement, self.thresholds)


class FlowTrafficRuleTests(unittest.TestCase):
    def setUp(self):
        self.thresholds = FlowBaselineThresholds(10, 1000, 24, 0.95, 2.0, (216,), (1,))

    def measurement(self, packets=0, bytes_count=0, **overrides):
        value = {
            "measurement_source": FLOW_MEASUREMENT_SOURCE,
            "status": "reconciled",
            "capture_completeness": FLOW_CAPTURE_COMPLETENESS,
            "baseline_eligible": True,
            "component_id": 216,
            "edge_ids": [1],
            "elapsed_seconds": 1.0,
            "packets": int(packets),
            "bytes": int(bytes_count),
            "configured_esp32_source_ip_mismatch_count": 0,
            "packets_per_second": packets,
            "bytes_per_second": bytes_count,
        }
        value.update(overrides)
        return value

    def evidence(self, **overrides):
        value = {
            "status": "reconciled",
            "reconciled": True,
            "events_lost": 0,
            "buffers_lost": 0,
            "configured_esp32_source_ip_mismatch_count": 0,
            "scope": {"component_ids": [216], "edge_ids": [1]},
        }
        value.update(overrides)
        return value

    def test_reconciled_zero_rate_is_valid_for_excluded_normal_esp32_telemetry(self):
        rules = evaluate_flow_traffic_rules(
            self.measurement(), self.thresholds, self.evidence()
        )
        self.assertEqual([rule["measured_value"] for rule in rules], [0.0, 0.0])
        self.assertEqual([rule["suspicious"] for rule in rules], [False, False])

    def test_abnormal_other_device_rates_trigger_both_flow_rules(self):
        rules = evaluate_flow_traffic_rules(
            self.measurement(packets=20, bytes_count=2000),
            self.thresholds,
            self.evidence(),
        )
        self.assertEqual([rule["suspicious"] for rule in rules], [True, True])

    def test_invalid_measurement_or_incomplete_evidence_is_rejected(self):
        for measurement, evidence in (
            (self.measurement(status="incomplete"), self.evidence()),
            (self.measurement(), self.evidence(events_lost=None)),
            (self.measurement(), self.evidence(buffers_lost=1)),
            (self.measurement(), self.evidence(reconciled=False)),
        ):
            with self.subTest(measurement=measurement, evidence=evidence):
                with self.assertRaises(RuleInputError):
                    evaluate_flow_traffic_rules(measurement, self.thresholds, evidence)

    def test_component_or_edge_scope_mismatch_is_rejected(self):
        with self.assertRaisesRegex(RuleInputError, "scope mismatch"):
            evaluate_flow_traffic_rules(
                self.measurement(),
                self.thresholds,
                self.evidence(scope={"component_ids": [216], "edge_ids": [2]}),
            )

    def test_inconsistent_rates_and_counts_are_rejected(self):
        with self.assertRaisesRegex(RuleInputError, "rates do not match"):
            evaluate_flow_traffic_rules(
                self.measurement(packets=20, bytes_count=2000, packets_per_second=19),
                self.thresholds,
                self.evidence(),
            )


class ScapyFlowRuleTests(unittest.TestCase):
    identity = {
        "name": "Test Ethernet Adapter",
        "description": "Synthetic Ethernet Adapter",
        "index": 42,
        "ip": "192.0.2.1",
        "mac": "02:00:00:00:00:01",
    }

    def write_scapy_baseline(self, path, count=24):
        with path.open("w", newline="", encoding="utf-8") as file:
            writer = csv.DictWriter(file, fieldnames=SCAPY_FLOW_BASELINE_FIELDS)
            writer.writeheader()
            for index in range(count):
                rate = index + 1
                writer.writerow({
                    "timestamp_utc": f"2026-11-13T12:00:{index:02d}Z",
                    "baseline_label": SCAPY_FLOW_BASELINE_LABEL,
                    "adapter": "Test Ethernet Adapter",
                    "measurement_source": SCAPY_FLOW_MEASUREMENT_SOURCE,
                    "measurement_status": "measured",
                    "capture_completeness": SCAPY_FLOW_CAPTURE_STATUS,
                    "interface_identity": json.dumps(self.identity, sort_keys=True, separators=(",", ":")),
                    "elapsed_seconds": "5.0",
                    "packets": str(rate * 5),
                    "bytes": str(rate * 300),
                    "packets_per_second": str(rate),
                    "bytes_per_second": str(rate * 60),
                    "excluded_expected_esp32_receiver_packet_count": "0",
                    "configured_esp32_source_ip_mismatch_count": "0",
                    "event_count": str(rate * 5),
                })

    def measurement(self, **updates):
        value = {
            "measurement_source": SCAPY_FLOW_MEASUREMENT_SOURCE,
            "status": "measured",
            "baseline_eligible": True,
            "capture_completeness": SCAPY_FLOW_CAPTURE_STATUS,
            "interface": dict(self.identity),
            "elapsed_seconds": 5.0,
            "packets": 20,
            "bytes": 1200,
            "packets_per_second": 4.0,
            "bytes_per_second": 240.0,
            "configured_esp32_source_ip_mismatch_count": 0,
            "event_ids": [1, 2],
            "event_count": 2,
            "incomplete_reasons": [],
            "excluded_expected_esp32_receiver_packet_count": 0,
        }
        value.update(updates)
        return value

    def test_loader_uses_separate_scapy_schema_and_computes_thresholds(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "scapy.csv"
            self.write_scapy_baseline(path)
            thresholds = load_scapy_flow_baseline_thresholds(path)

        self.assertIsInstance(thresholds, ScapyFlowBaselineThresholds)
        self.assertEqual(thresholds.sample_count, 24)
        self.assertEqual(thresholds.interface_identity, (
            "Test Ethernet Adapter", "Synthetic Ethernet Adapter", 42,
            "192.0.2.1", "02:00:00:00:00:01",
        ))
        self.assertGreater(thresholds.packet_rate_threshold, 0)

    def test_pktmon_baseline_file_is_rejected_by_scapy_loader(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "pktmon.csv"
            with path.open("w", newline="", encoding="utf-8") as file:
                writer = csv.DictWriter(file, fieldnames=FLOW_BASELINE_FIELDS)
                writer.writeheader()
            with self.assertRaisesRegex(BaselineError, "missing required columns"):
                load_scapy_flow_baseline_thresholds(path)

    def test_evaluator_accepts_matching_scapy_window_and_rejects_gaps_or_mismatch(self):
        thresholds = ScapyFlowBaselineThresholds(10, 600, 24, 0.95, 2.0, (
            "Test Ethernet Adapter", "Synthetic Ethernet Adapter", 42,
            "192.0.2.1", "02:00:00:00:00:01",
        ))
        results = evaluate_scapy_flow_traffic_rules(self.measurement(), thresholds)
        self.assertEqual([row["rule_name"] for row in results], ["traffic_flood", "traffic_volume_spike"])
        for invalid in (
            self.measurement(status="incomplete"),
            self.measurement(interface={**self.identity, "index": 8}),
            self.measurement(configured_esp32_source_ip_mismatch_count=1),
        ):
            with self.subTest(invalid=invalid):
                with self.assertRaises(RuleInputError):
                    evaluate_scapy_flow_traffic_rules(invalid, thresholds)


if __name__ == "__main__":
    unittest.main()
