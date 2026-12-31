"""Tests for port observation parsing using artificial PktMon text only."""

from pathlib import Path
import shutil
import subprocess
import unittest
from unittest.mock import patch

from gateway.connection_attempts import detect_connection_attempts
from gateway.port_observe import (
    ADAPTER_NAME,
    _COUNTER_END_READING,
    _COUNTER_START_READING,
    _decode_file,
    _ensure_pktmon_idle,
    PortObservationError,
    PktMonPermissionError,
    PktMonUnavailableError,
    _CONNECTION_ATTEMPT_TIMESTAMP_SOURCES,
    _parse_pktmon_output_with_timestamp_sources,
    parse_pktmon_event_evidence,
    _classify_observations,
    build_measurement_window,
    build_scapy_measurement_window,
    observe_ethernet2,
    parse_pktmon_output,
    validate_capture_options,
)
from gateway.link_stats import CounterReading
from gateway.rules import (
    BaselineError,
    BaselineThresholds,
    FlowBaselineThresholds,
    ScapyFlowBaselineThresholds,
    evaluate_flow_traffic_rules,
    evaluate_scapy_flow_traffic_rules,
)
from gateway.traffic_policy import (
    EXPECTED,
    IDENTITY_UNVERIFIED,
    KNOWN_BACKGROUND,
    UNKNOWN,
    TrafficPolicy,
)


_default_counter_index = 0
_counter_reader_patcher = None
_baseline_loader_patcher = None


def _mock_default_counter_reading():
    global _default_counter_index
    _default_counter_index += 1
    index = _default_counter_index
    return CounterReading(
        received_packets=1000 + index * 100,
        transmitted_packets=2000 + index * 100,
        received_bytes=100000 + index * 10000,
        transmitted_bytes=200000 + index * 10000,
        monotonic_seconds=index * 10.0,
    )


def setUpModule():
    global _counter_reader_patcher, _baseline_loader_patcher
    _counter_reader_patcher = patch(
        "gateway.port_observe.read_ethernet2_counters",
        side_effect=_mock_default_counter_reading,
    )
    _baseline_loader_patcher = patch(
        "gateway.port_observe.load_baseline_thresholds",
        return_value=BaselineThresholds(1e9, 1e12, 55, 0.95, 2.0),
    )
    _counter_reader_patcher.start()
    _baseline_loader_patcher.start()


def tearDownModule():
    _counter_reader_patcher.stop()
    _baseline_loader_patcher.stop()


def observed_packet(**overrides):
    packet = {
        "timestamp": "23:54:28.346352600",
        "transport": "TCP",
        "source_ip": "192.0.2.10",
        "source_port": 52297,
        "destination_ip": "192.0.2.1",
        "destination_port": 5000,
        "source_mac": "02:45:53:50:31:01",
        "destination_mac": "02:00:00:00:00:01",
        "tcp_flags": ["SYN"],
        "direction": "Rx",
        "pkt_group_id": 65,
        "pkt_number": 1,
        "appearance": 0,
        "component_id": 1,
        "edge": 1,
        "original_size": 60,
        "logged_size": 60,
    }
    packet.update(overrides)
    return packet


def observation_window(
    packets,
    timestamp,
    timestamp_sources,
    counter_readings=None,
):
    window = build_measurement_window(
        packets,
        timestamp_utc=timestamp,
        elapsed_seconds=1,
        component_id=1,
    )
    window["flow_traffic_measurement"] = {
        "measurement_source": "pktmon_packet_records",
        "status": "reconciled",
        "capture_completeness": "reconciled_component_scope",
        "baseline_eligible": True,
        "is_lower_bound": True,
        "component_id": 1,
        "edge_ids": [1],
        "elapsed_seconds": 1.0,
        "packets": 0,
        "bytes": 0,
        "packets_per_second": 0.0,
        "bytes_per_second": 0.0,
        "configured_esp32_source_ip_mismatch_count": 0,
    }
    window["pktmon_event_evidence"] = {
        "status": "reconciled",
        "reconciled": True,
        "events_lost": 0,
        "buffers_lost": 0,
        "configured_esp32_source_ip_mismatch_count": 0,
        "scope": {"component_ids": [1], "edge_ids": [1]},
    }
    window[_CONNECTION_ATTEMPT_TIMESTAMP_SOURCES] = timestamp_sources
    if counter_readings is not None:
        window[_COUNTER_START_READING] = counter_readings[0]
        window[_COUNTER_END_READING] = counter_readings[1]
    return window


def counter_pair(
    *,
    packet_delta,
    byte_delta,
    elapsed_seconds=10,
    reset=False,
):
    start = CounterReading(
        received_packets=1000,
        transmitted_packets=2000,
        received_bytes=100000,
        transmitted_bytes=200000,
        monotonic_seconds=10,
    )
    end = CounterReading(
        received_packets=1000 - 1 if reset else 1000 + packet_delta,
        transmitted_packets=2000,
        received_bytes=100000 + byte_delta,
        transmitted_bytes=200000,
        monotonic_seconds=10 + elapsed_seconds,
    )
    return start, end


class PktMonStatusDetectionTests(unittest.TestCase):
    IDLE_STATUS = """Collected Data:
    Counters
Capture Type:
    All packets
Monitored Components:
    None
Packet Filters:
    None
"""

    ACTIVE_STATUS = """Collected Data:
Packet counters, packet capture

Capture Type:
All packets

Monitored Components:
Id Driver           Name
9876 synthetic_ethernet.sys Synthetic Ethernet Adapter

Packet Filters:
None

Logger Parameters:
Logger name: PktMon
Logging mode: Memory Buffer
Memory used: 512 MB
Events lost: 0
"""

    def test_windows_active_session_format_is_detected_without_stopping(self):
        calls = []

        def runner(command, **_kwargs):
            calls.append(command)
            return subprocess.CompletedProcess(
                command, 0, stdout=self.ACTIVE_STATUS.encode(), stderr=b""
            )

        with self.assertRaisesRegex(PortObservationError, "active session; it was left untouched"):
            _ensure_pktmon_idle("pktmon.exe", runner)

        self.assertEqual(calls, [["pktmon.exe", "status"]])

    def test_existing_idle_status_formats_remain_accepted(self):
        for output in (
            "PktMon is not running",
            "PktMon status: Stopped",
            self.IDLE_STATUS,
        ):
            with self.subTest(output=output):
                calls = []

                def runner(command, **_kwargs):
                    calls.append(command)
                    return subprocess.CompletedProcess(
                        command, 0, stdout=output.encode(), stderr=b""
                    )

                _ensure_pktmon_idle("pktmon.exe", runner)
                self.assertEqual(calls, [["pktmon.exe", "status"]])


class PacketPolicyIntegrationTests(unittest.TestCase):
    def observe_mocked_windows(self, windows, baseline_loader, flow_baseline_loader=None):
        def runner(command, **_kwargs):
            return subprocess.CompletedProcess(
                command,
                0,
                stdout=b"PktMon is not running",
                stderr=b"",
            )

        with patch(
            "gateway.port_observe._capture_window",
            side_effect=windows,
        ):
            return observe_ethernet2(
                1,
                float(len(windows)),
                1,
                pktmon_path="pktmon.exe",
                runner=runner,
                baseline_loader=baseline_loader,
                flow_baseline_loader=flow_baseline_loader or (
                    lambda: FlowBaselineThresholds(10, 1000, 24, 0.95, 2.0, (1,), (1,))
                ),
                counter_reader=lambda: self.fail(
                    "patched capture windows must provide mocked counter readings"
                ),
            )


    def test_run_risk_assessment_uses_measured_normal_ethernet2_rates(self):
        thresholds = BaselineThresholds(10, 1000, 55, 0.95, 2.0)
        capture_window = observation_window(
            [],
            "2026-11-12T12:00:00+00:00",
            [],
            counter_pair(packet_delta=100, byte_delta=10000),
        )

        windows = self.observe_mocked_windows(
            [capture_window],
            lambda: thresholds,
        )

        self.assertEqual(
            windows[0]["traffic_measurement"]["measurement_source"],
            "windows_ethernet_counters",
        )
        self.assertEqual(windows[0]["traffic_measurement"]["packets_per_second"], 10)
        self.assertEqual(windows[0]["traffic_measurement"]["bytes_per_second"], 1000)
        self.assertEqual(windows[0]["traffic_rule_analysis"]["status"], "evaluated")
        self.assertEqual(windows[0]["risk_assessment"]["overall_score"], 0)
        self.assertEqual(windows[0]["risk_assessment"]["risk_level"], "NORMAL")

    def test_adapter_rates_remain_diagnostic_while_abnormal_flow_rates_alert(self):
        thresholds = BaselineThresholds(10, 1000, 55, 0.95, 2.0)
        capture_window = observation_window(
            [],
            "2026-11-12T12:00:00+00:00",
            [],
            counter_pair(packet_delta=200, byte_delta=20000),
        )
        capture_window["flow_traffic_measurement"].update(
            {"packets": 20, "bytes": 2000,
             "packets_per_second": 20.0, "bytes_per_second": 2000.0}
        )

        windows = self.observe_mocked_windows(
            [capture_window],
            lambda: thresholds,
        )

        assessment = windows[0]["risk_assessment"]
        self.assertEqual(assessment["overall_score"], 20)
        self.assertEqual(assessment["risk_level"], "SUSPICIOUS")
        self.assertEqual(windows[0]["traffic_rule_analysis"]["status"], "evaluated")
        self.assertEqual(windows[0]["flow_traffic_rule_analysis"]["status"], "evaluated")
        self.assertEqual(assessment["signals"][0]["scope"], "monitored_component")

    def test_run_risk_assessment_combines_rate_anomaly_and_real_scan_findings(self):
        thresholds = BaselineThresholds(10, 1000, 55, 0.95, 2.0)
        policy = TrafficPolicy()
        packets = []
        for index in range(11):
            packet = observed_packet(
                timestamp=f"12:00:00.{index:09d}",
                destination_port=10001 + index,
                pkt_group_id=index + 1,
                pkt_number=index + 1,
            )
            packet["classification"] = policy.classify_packet(packet)
            packets.append(packet)
        capture_window = observation_window(
            packets,
            "2026-11-12T12:00:00+00:00",
            ["pktmon"] * len(packets),
            counter_pair(packet_delta=200, byte_delta=20000),
        )

        windows = self.observe_mocked_windows(
            [capture_window],
            lambda: thresholds,
        )

        output = windows[0]
        assessment = output["risk_assessment"]
        capture_id = output["observations"][0]["capture_id"]
        self.assertEqual(assessment["overall_score"], 15)
        self.assertEqual(assessment["risk_level"], "LOW")
        self.assertEqual(assessment["assessment_scope"], "observation_run")
        self.assertEqual(assessment["capture_ids"], [capture_id])
        self.assertEqual(
            {
                reference["capture_id"]
                for reference in assessment["evidence_references"]
            },
            {capture_id},
        )
        scan_signal = next(
            signal for signal in assessment["signals"]
            if signal["signal"] == "possible_port_scan"
        )
        scan_identity = scan_signal["findings"][0]["finding"]
        self.assertEqual(scan_identity["source_identity_status"], "verified")
        self.assertEqual(scan_identity["source_device_id"], "ESP32-1")

    def test_run_report_uses_window_matched_rates_and_one_shared_assessment(self):
        thresholds = BaselineThresholds(10, 1000, 55, 0.95, 2.0)
        first = observation_window(
            [],
            "2026-11-12T12:00:00+00:00",
            [],
            counter_pair(packet_delta=100, byte_delta=10000),
        )
        second = observation_window(
            [],
            "2026-11-12T12:00:01+00:00",
            [],
            counter_pair(packet_delta=200, byte_delta=20000),
        )

        windows = self.observe_mocked_windows(
            [first, second],
            lambda: thresholds,
        )

        self.assertEqual(len(windows), 2)
        reports = [window["risk_assessment"] for window in windows]
        self.assertEqual(reports[0], reports[1])
        self.assertEqual(reports[0]["window_count"], 2)
        self.assertEqual(reports[0]["overall_score"], 0)
        self.assertEqual(
            [window["traffic_measurement"]["packets_per_second"] for window in windows],
            [10, 20],
        )
        self.assertFalse(reports[0]["signals"])
        self.assertEqual(
            [window["flow_traffic_rule_analysis"]["status"] for window in windows],
            ["evaluated", "evaluated"],
        )

    def test_adapter_counter_reset_does_not_change_flow_risk_status(self):
        thresholds = BaselineThresholds(10, 1000, 55, 0.95, 2.0)
        capture_window = observation_window(
            [],
            "2026-11-12T12:00:00+00:00",
            [],
            counter_pair(
                packet_delta=100,
                byte_delta=10000,
                reset=True,
            ),
        )

        windows = self.observe_mocked_windows(
            [capture_window],
            lambda: thresholds,
        )

        output = windows[0]
        self.assertTrue(output["traffic_measurement"]["counter_reset"])
        self.assertEqual(output["traffic_rule_analysis"]["status"], "unevaluated")
        self.assertEqual(output["risk_assessment"]["overall_score"], 0)
        self.assertEqual(output["risk_assessment"]["risk_level"], "NORMAL")
        self.assertFalse(output["risk_assessment"]["unevaluated_signals"])

    def test_missing_baseline_is_reported_as_unevaluated(self):
        capture_window = observation_window(
            [],
            "2026-11-12T12:00:00+00:00",
            [],
            counter_pair(packet_delta=100, byte_delta=10000),
        )

        def unavailable_baseline():
            raise BaselineError("quiet baseline file is missing")

        windows = self.observe_mocked_windows(
            [capture_window],
            unavailable_baseline,
        )

        output = windows[0]
        self.assertEqual(
            output["traffic_rule_analysis"]["baseline_status"],
            "unavailable",
        )
        self.assertEqual(output["risk_assessment"]["overall_score"], 0)
        self.assertEqual(output["risk_assessment"]["risk_level"], "NORMAL")

    def test_missing_counter_readings_are_explicitly_unevaluated(self):
        capture_window = observation_window(
            [],
            "2026-11-12T12:00:00+00:00",
            [],
        )

        windows = self.observe_mocked_windows(
            [capture_window],
            lambda: BaselineThresholds(10, 1000, 55, 0.95, 2.0),
        )

        output = windows[0]
        self.assertEqual(output["traffic_measurement"]["status"], "unavailable")
        self.assertEqual(output["traffic_rule_analysis"]["status"], "unevaluated")
        self.assertEqual(output["risk_assessment"]["risk_level"], "NORMAL")

    def test_incomplete_flow_evidence_cannot_become_normal(self):
        capture_window = observation_window(
            [], "2026-11-12T12:00:00+00:00", [],
            counter_pair(packet_delta=100, byte_delta=10000),
        )
        capture_window["pktmon_event_evidence"]["events_lost"] = None
        windows = self.observe_mocked_windows([capture_window], lambda: BaselineThresholds(10, 1000, 55, 0.95, 2.0))
        output = windows[0]
        self.assertEqual(output["flow_traffic_rule_analysis"]["status"], "unevaluated")
        self.assertIsNone(output["risk_assessment"]["overall_score"])
        self.assertIsNone(output["risk_assessment"]["risk_level"])

    def test_missing_flow_baseline_is_unevaluated_despite_adapter_measurement(self):
        capture_window = observation_window(
            [], "2026-11-12T12:00:00+00:00", [],
            counter_pair(packet_delta=200, byte_delta=20000),
        )
        def unavailable_flow_baseline():
            raise BaselineError("flow baseline is missing")
        output = self.observe_mocked_windows(
            [capture_window], lambda: BaselineThresholds(10, 1000, 55, 0.95, 2.0),
            flow_baseline_loader=unavailable_flow_baseline,
        )[0]
        self.assertEqual(output["traffic_rule_analysis"]["status"], "evaluated")
        self.assertEqual(output["flow_traffic_rule_analysis"]["status"], "unevaluated")
        self.assertIsNone(output["risk_assessment"]["overall_score"])

    def test_flow_baseline_scope_mismatch_is_unevaluated(self):
        capture_window = observation_window(
            [], "2026-11-12T12:00:00+00:00", [],
            counter_pair(packet_delta=200, byte_delta=20000),
        )
        output = self.observe_mocked_windows(
            [capture_window], lambda: BaselineThresholds(10, 1000, 55, 0.95, 2.0),
            flow_baseline_loader=lambda: FlowBaselineThresholds(10, 1000, 24, 0.95, 2.0, (1,), (2,)),
        )[0]
        self.assertEqual(output["flow_traffic_rule_analysis"]["status"], "unevaluated")
        self.assertIsNone(output["risk_assessment"]["overall_score"])

    def test_attaches_each_policy_outcome_without_changing_packet_records(self):
        packets = [
            observed_packet(),
            observed_packet(
                transport="UDP",
                source_ip="192.0.2.1",
                source_port=5353,
                destination_ip="224.0.0.251",
                destination_port=5353,
                source_mac="02:00:00:00:00:01",
                destination_mac="01:00:5e:00:00:fb",
                tcp_flags=None,
                direction="Tx",
            ),
            observed_packet(source_ip="203.0.113.8", source_mac=None),
            observed_packet(destination_port=80),
        ]
        original_packets = [dict(packet) for packet in packets]

        from gateway.device_inventory import DeviceInventory, ESP32_IP

        inventory = DeviceInventory()
        inventory.observe_esp32_telemetry_window(ESP32_IP, [1], "window-a")
        inventory.observe_esp32_telemetry_window(ESP32_IP, [2], "window-b")
        classified = _classify_observations(packets, TrafficPolicy(inventory=inventory))

        self.assertEqual(
            [packet["classification"]["classification"] for packet in classified],
            [EXPECTED, KNOWN_BACKGROUND, IDENTITY_UNVERIFIED, UNKNOWN],
        )
        self.assertEqual(packets, original_packets)
        for original, result in zip(original_packets, classified):
            self.assertIsNot(result, original)
            for field, value in original.items():
                self.assertEqual(result[field], value)
            self.assertIn("classification", result)

    def test_observation_run_reuses_one_policy_instance_across_windows(self):
        def runner(command, **_kwargs):
            return subprocess.CompletedProcess(
                command,
                0,
                stdout=b"PktMon is not running",
                stderr=b"",
            )

        with (
            patch("gateway.port_observe.TrafficPolicy") as policy_factory,
            patch(
                "gateway.port_observe._capture_window",
                return_value={"status": "ok", "observations": []},
            ) as capture_window,
        ):
            observe_ethernet2(
                1,
                2,
                1,
                pktmon_path="pktmon.exe",
                runner=runner,
            )

        policy_factory.assert_called_once_with()
        self.assertEqual(capture_window.call_count, 2)
        for call in capture_window.call_args_list:
            self.assertIs(call.kwargs["policy"], policy_factory.return_value)

    def test_monitoring_metadata_and_detector_records_use_run_window_ids(self):
        packets = [observed_packet()]
        original_packets = [dict(packet) for packet in packets]
        capture_window = observation_window(
            packets,
            "2026-11-12T12:00:00+00:00",
            ["pktmon"],
            counter_pair(packet_delta=10, byte_delta=1000),
        )

        def capture(run_id):
            def runner(command, **_kwargs):
                return subprocess.CompletedProcess(
                    command,
                    0,
                    stdout=b"PktMon is not running",
                    stderr=b"",
                )

            with patch(
                "gateway.port_observe._capture_window",
                return_value=capture_window,
            ):
                return observe_ethernet2(
                    1,
                    1,
                    1,
                    pktmon_path="pktmon.exe",
                    runner=runner,
                    run_id=run_id,
                    window_index_start=7,
                    include_detector_records=True,
                )[0]

        first = capture("monitor-session-a")
        second = capture("monitor-session-b")
        first_capture_id = "monitor-session-a-window-7"
        second_capture_id = "monitor-session-b-window-7"
        self.assertNotEqual(first_capture_id, second_capture_id)
        for result, capture_id in (
            (first, first_capture_id),
            (second, second_capture_id),
        ):
            self.assertEqual(result["capture_id"], capture_id)
            self.assertEqual(result["window_index"], 7)
            self.assertEqual(result["observations"][0]["capture_id"], capture_id)
            detector_record = result["_detector_input_records"][0]
            self.assertEqual(detector_record["capture_id"], capture_id)
            self.assertEqual(detector_record["timestamp_source"], "pktmon")
        self.assertEqual(packets, original_packets)

    def test_detector_records_without_timestamp_provenance_are_marked_fallback(self):
        capture_window = observation_window(
            [observed_packet()],
            "2026-11-12T12:00:00+00:00",
            [],
            counter_pair(packet_delta=10, byte_delta=1000),
        )

        def runner(command, **_kwargs):
            return subprocess.CompletedProcess(
                command,
                0,
                stdout=b"PktMon is not running",
                stderr=b"",
            )

        with patch(
            "gateway.port_observe._capture_window",
            return_value=capture_window,
        ):
            result = observe_ethernet2(
                1,
                1,
                1,
                pktmon_path="pktmon.exe",
                runner=runner,
                include_detector_records=True,
            )[0]

        self.assertEqual(
            result["_detector_input_records"][0]["timestamp_source"],
            "fallback",
        )
        self.assertEqual(result["port_scan_analysis"]["skipped_record_count"], 1)

    def test_classification_error_is_reported_instead_of_defaulting(self):
        class FailingPolicy:
            def classify_packet(self, _packet):
                raise ValueError("policy data error")

        with self.assertRaisesRegex(
            PortObservationError,
            "traffic policy failed for parsed packet 1: policy data error",
        ):
            _classify_observations([observed_packet()], FailingPolicy())

    def test_invalid_policy_result_is_rejected(self):
        class InvalidPolicy:
            def classify_packet(self, _packet):
                return {"classification": "EXPECTED"}

        with self.assertRaisesRegex(
            PortObservationError,
            "traffic policy returned an invalid result",
        ):
            _classify_observations([observed_packet()], InvalidPolicy())

    def test_observer_scans_packets_across_windows_and_preserves_classifications(self):
        policy = TrafficPolicy()
        timestamps = (
            "23:59:59.900000000",
            "23:59:59.910000000",
            "23:59:59.920000000",
            "23:59:59.930000000",
            "23:59:59.940000000",
            "23:59:59.950000000",
            "00:00:00.010000000",
            "00:00:00.020000000",
            "00:00:00.030000000",
            "00:00:00.040000000",
            "00:00:00.050000000",
        )
        packets = []
        for index, timestamp in enumerate(timestamps):
            packet = observed_packet(
                timestamp=timestamp,
                destination_port=10001 + index,
            )
            packet["classification"] = policy.classify_packet(packet)
            packets.append(packet)
        original_packets = [dict(packet) for packet in packets]
        capture_windows = [
            observation_window(
                packets[:6],
                "2026-11-12T00:00:00+00:00",
                ["pktmon"] * 6,
            ),
            observation_window(
                packets[6:],
                "2026-11-12T00:00:01+00:00",
                ["pktmon"] * 5,
            ),
        ]

        def runner(command, **_kwargs):
            return subprocess.CompletedProcess(
                command,
                0,
                stdout=b"PktMon is not running",
                stderr=b"",
            )

        with patch(
            "gateway.port_observe._capture_window",
            side_effect=capture_windows,
        ):
            windows = observe_ethernet2(
                1,
                2,
                1,
                pktmon_path="pktmon.exe",
                runner=runner,
            )

        self.assertEqual(len(windows), 2)
        for window in windows:
            scan_report = window["port_scan_analysis"]
            self.assertEqual(scan_report["skipped_record_count"], 0)
            self.assertEqual(len(scan_report["findings"]), 1)
            finding = scan_report["findings"][0]
            self.assertEqual(finding["classification"], "POSSIBLE_PORT_SCAN")
            self.assertEqual(finding["source_ip"], "192.0.2.10")
            self.assertEqual(finding["destination_ip"], "192.0.2.1")
            self.assertEqual(finding["observed_ports"], list(range(10001, 10012)))
            self.assertEqual(finding["source_identity_status"], "verified")
            self.assertEqual(finding["source_device_id"], "ESP32-1")
        self.assertEqual(packets, original_packets)
        self.assertEqual(
            windows[0]["timestamp_utc"],
            "2026-11-12T00:00:00+00:00",
        )
        self.assertEqual(
            windows[0]["observations"][0]["classification"]["classification"],
            UNKNOWN,
        )

    def test_connection_attempts_span_capture_windows_without_mutating_packets(self):
        policy = TrafficPolicy()
        first_timestamps = (
            "23:59:59.000000000",
            "23:59:59.100000000",
            "23:59:59.200000000",
            "23:59:59.300000000",
            "23:59:59.400000000",
            "23:59:59.500000000",
        )
        first_packets = [
            observed_packet(
                timestamp=value,
                pkt_group_id=index + 1,
                pkt_number=index + 1,
                source_port=52297 + index,
                appearance=0,
            )
            for index, value in enumerate(first_timestamps)
        ]
        duplicate = dict(first_packets[0])
        duplicate.update(appearance=1, component_id=2, edge=3)
        first_packets.insert(1, duplicate)

        second_timestamps = (
            "00:00:00.000000000",
            "00:00:00.100000000",
            "00:00:00.200000000",
            "00:00:00.300000000",
            "00:00:00.400000000",
        )
        second_packets = [
            observed_packet(
                timestamp=value,
                pkt_group_id=index + 1,
                pkt_number=index + 1,
                source_port=52297 + len(first_timestamps) + index,
                appearance=0,
            )
            for index, value in enumerate(second_timestamps)
        ]
        packets = first_packets + second_packets
        for packet in packets:
            packet["classification"] = policy.classify_packet(packet)
        original_packets = [dict(packet) for packet in packets]

        capture_windows = [
            observation_window(
                first_packets,
                "2026-11-12T00:00:00+00:00",
                ["pktmon"] * len(first_packets),
            ),
            observation_window(
                second_packets,
                "2026-11-12T00:00:01+00:00",
                ["pktmon"] * len(second_packets),
            ),
        ]

        def runner(command, **_kwargs):
            return subprocess.CompletedProcess(
                command,
                0,
                stdout=b"PktMon is not running",
                stderr=b"",
            )

        with patch(
            "gateway.port_observe._capture_window",
            side_effect=capture_windows,
        ):
            windows = observe_ethernet2(
                1,
                2,
                1,
                pktmon_path="pktmon.exe",
                runner=runner,
            )

        self.assertEqual(len(windows), 2)
        for window in windows:
            report = window["connection_attempt_analysis"]
            self.assertEqual(report["deduplicated_record_count"], 1)
            self.assertEqual(report["skipped_record_count"], 0)
            self.assertEqual(len(report["findings"]), 1)
            finding = report["findings"][0]
            self.assertEqual(finding["attempt_count"], 11)
            self.assertEqual(
                finding["classification"],
                "POSSIBLE_REPEATED_CONNECTION_ATTEMPTS",
            )
            self.assertEqual(
                finding["source_identity_status"],
                "verified",
            )
            self.assertEqual(finding["source_device_id"], "ESP32-1")
            self.assertEqual(window["port_scan_analysis"]["findings"], [])
            self.assertNotIn(
                _CONNECTION_ATTEMPT_TIMESTAMP_SOURCES,
                window,
            )
        self.assertEqual(packets, original_packets)
        self.assertNotIn("capture_id", packets[0])
        self.assertNotIn("timestamp_source", packets[0])

    def test_completed_empty_capture_is_reported_as_complete_to_attempt_detector(self):
        empty_capture = observation_window(
            [],
            "2026-11-12T00:00:00+00:00",
            [],
            counter_readings=counter_pair(packet_delta=0, byte_delta=0),
        )
        with patch(
            "gateway.port_observe.detect_connection_attempts",
            wraps=detect_connection_attempts,
        ) as detector:
            results = self.observe_mocked_windows(
                [empty_capture],
                baseline_loader=lambda: BaselineThresholds(
                    100.0,
                    1000.0,
                    55,
                    0.95,
                    2.0,
                ),
            )

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["status"], "empty")
        detector.assert_called_once()
        self.assertIs(
            detector.call_args.kwargs["observation_complete"],
            True,
        )

    def test_capture_ids_are_unique_across_runs_and_consistent_per_window(self):
        packets = [
            observed_packet(pkt_group_id=1, pkt_number=1),
            observed_packet(
                pkt_group_id=2,
                pkt_number=2,
                destination_port=5001,
            ),
        ]
        original_packets = [dict(packet) for packet in packets]
        capture_window = observation_window(
            packets,
            "2026-11-12T00:00:00+00:00",
            ["pktmon", "pktmon"],
        )

        def runner(command, **_kwargs):
            return subprocess.CompletedProcess(
                command,
                0,
                stdout=b"PktMon is not running",
                stderr=b"",
            )

        with patch(
            "gateway.port_observe._capture_window",
            return_value=capture_window,
        ):
            first_run = observe_ethernet2(
                1,
                2,
                1,
                pktmon_path="pktmon.exe",
                runner=runner,
            )
            second_run = observe_ethernet2(
                1,
                2,
                1,
                pktmon_path="pktmon.exe",
                runner=runner,
            )

        first_ids = [
            {packet["capture_id"] for packet in window["observations"]}
            for window in first_run
        ]
        second_ids = [
            {packet["capture_id"] for packet in window["observations"]}
            for window in second_run
        ]
        self.assertTrue(all(len(capture_ids) == 1 for capture_ids in first_ids))
        self.assertTrue(all(len(capture_ids) == 1 for capture_ids in second_ids))
        self.assertNotEqual(first_ids[0], first_ids[1])
        self.assertNotEqual(second_ids[0], second_ids[1])
        self.assertTrue(set.union(*first_ids).isdisjoint(set.union(*second_ids)))
        self.assertEqual(packets, original_packets)

    def test_observations_and_both_detector_reports_share_capture_ids(self):
        policy = TrafficPolicy()
        packets = []
        timestamp_sources = []
        for index in range(11):
            packets.append(
                observed_packet(
                    timestamp=f"12:00:00.{2 * index:09d}",
                    destination_port=10001 + index,
                    pkt_group_id=index + 1,
                    pkt_number=index + 1,
                )
            )
            timestamp_sources.append("pktmon")
            packets.append(
                observed_packet(
                    timestamp=f"12:00:00.{2 * index + 1:09d}",
                    destination_port=5000,
                    source_port=52000 + index,
                    pkt_group_id=index + 101,
                    pkt_number=index + 101,
                )
            )
            timestamp_sources.append("pktmon")
        duplicate = dict(packets[1])
        duplicate.update(
            timestamp="12:00:00.000000100",
            appearance=1,
            component_id=2,
            edge=3,
        )
        packets.append(duplicate)
        timestamp_sources.append("pktmon")
        for packet in packets:
            packet["classification"] = policy.classify_packet(packet)
        original_packets = [dict(packet) for packet in packets]
        capture_window = observation_window(
            packets,
            "2026-11-12T12:00:00+00:00",
            timestamp_sources,
        )

        def runner(command, **_kwargs):
            return subprocess.CompletedProcess(
                command,
                0,
                stdout=b"PktMon is not running",
                stderr=b"",
            )

        with patch(
            "gateway.port_observe._capture_window",
            return_value=capture_window,
        ):
            windows = observe_ethernet2(
                1,
                1,
                1,
                pktmon_path="pktmon.exe",
                runner=runner,
            )

        output_packets = windows[0]["observations"]
        self.assertTrue(output_packets)
        capture_ids = {packet["capture_id"] for packet in output_packets}
        self.assertEqual(len(capture_ids), 1)
        capture_id = next(iter(capture_ids))

        scan_report = windows[0]["port_scan_analysis"]
        self.assertEqual(scan_report["deduplicated_record_count"], 1)
        self.assertEqual(len(scan_report["findings"]), 1)
        self.assertEqual(
            scan_report["findings"][0]["capture_ids"],
            [capture_id],
        )
        self.assertEqual(
            {
                reference["capture_id"]
                for reference in scan_report["findings"][0][
                    "supporting_packet_references"
                ]
            },
            {capture_id},
        )

        connection_report = windows[0]["connection_attempt_analysis"]
        self.assertEqual(connection_report["deduplicated_record_count"], 1)
        self.assertEqual(len(connection_report["findings"]), 1)
        self.assertEqual(
            connection_report["findings"][0]["capture_ids"],
            [capture_id],
        )
        self.assertEqual(
            {
                reference["capture_id"]
                for reference in connection_report["findings"][0][
                    "supporting_evidence"
                ]
            },
            {capture_id},
        )
        self.assertEqual(packets, original_packets)

    def test_fallback_timestamp_candidate_is_reported_as_skipped(self):
        policy = TrafficPolicy()
        packets = []
        timestamp_sources = []
        for index in range(11):
            packets.append(
                observed_packet(
                    timestamp=f"12:00:00.{2 * index:09d}",
                    destination_port=5000,
                    source_port=52000 + index,
                    pkt_group_id=2 * index + 1,
                    pkt_number=2 * index + 1,
                )
            )
            timestamp_sources.append("pktmon")
            packets.append(
                observed_packet(
                    timestamp=f"12:00:00.{2 * index + 1:09d}",
                    destination_port=10001 + index,
                    pkt_group_id=2 * index + 2,
                    pkt_number=2 * index + 2,
                )
            )
            timestamp_sources.append("pktmon")
        fallback_packet = observed_packet(
            timestamp="2026-11-12T12:00:01+00:00",
            destination_port=10012,
            pkt_group_id=23,
            pkt_number=23,
        )
        packets.append(fallback_packet)
        timestamp_sources.append("fallback")
        for packet in packets:
            packet["classification"] = policy.classify_packet(packet)
        original_packets = [dict(packet) for packet in packets]
        capture_window = observation_window(
            packets,
            "2026-11-12T12:00:01+00:00",
            timestamp_sources,
        )

        def runner(command, **_kwargs):
            return subprocess.CompletedProcess(
                command,
                0,
                stdout=b"PktMon is not running",
                stderr=b"",
            )

        with patch(
            "gateway.port_observe._capture_window",
            return_value=capture_window,
        ):
            windows = observe_ethernet2(
                1,
                1,
                1,
                pktmon_path="pktmon.exe",
                runner=runner,
            )

        report = windows[0]["connection_attempt_analysis"]
        self.assertEqual(report["skipped_record_count"], 1)
        self.assertEqual(report["skipped_reasons"], {"fallback_timestamp": 1})
        self.assertEqual(report["findings"][0]["attempt_count"], 11)
        scan_report = windows[0]["port_scan_analysis"]
        self.assertEqual(scan_report["skipped_record_count"], 1)
        self.assertEqual(scan_report["skipped_reasons"], {"fallback_timestamp": 1})
        self.assertEqual(
            scan_report["findings"][0]["observed_ports"],
            [5000, *range(10001, 10012)],
        )
        self.assertEqual(packets, original_packets)


class FlowTrafficMeasurementTests(unittest.TestCase):
    def setUp(self):
        from gateway.device_inventory import DeviceInventory, ESP32_IP

        self.inventory = DeviceInventory()
        self.inventory.observe_esp32_telemetry_window(ESP32_IP, [1], "seed-1")
        self.inventory.observe_esp32_telemetry_window(ESP32_IP, [2], "seed-2")
        self.policy = TrafficPolicy(inventory=self.inventory)

    def measurement(self, packets):
        for packet in packets:
            packet["classification"] = self.policy.classify_packet(packet)
        return build_measurement_window(
            packets,
            timestamp_utc="2026-11-12T12:00:00+00:00",
            elapsed_seconds=2,
            component_id=1,
            policy=self.policy,
        )["flow_traffic_measurement"]

    def test_excludes_only_verified_configured_esp32_receiver_flow(self):
        packet = observed_packet()
        packet["classification"] = self.policy.classify_packet(packet)

        measurement = self.measurement([packet])

        self.assertEqual(measurement["excluded_expected_esp32_receiver_packet_count"], 1)
        self.assertEqual(measurement["packets"], 0)
        self.assertEqual(measurement["bytes"], 0)
        self.assertTrue(measurement["is_lower_bound"])
        self.assertEqual(measurement["capture_completeness"], "unknown")

    def test_previous_esp32_ip_is_not_excluded_as_configured_receiver_flow(self):
        packet = observed_packet(source_ip="192.0.2.72")
        packet["classification"] = self.policy.classify_packet(packet)

        measurement = self.measurement([packet])

        self.assertEqual(measurement["excluded_expected_esp32_receiver_packet_count"], 0)
        self.assertEqual(measurement["packets"], 1)

    def test_does_not_exclude_other_esp32_flow_to_laptop(self):
        packet = observed_packet(destination_port=5001)
        packet["classification"] = self.policy.classify_packet(packet)

        measurement = self.measurement([packet])

        self.assertEqual(measurement["excluded_expected_esp32_receiver_packet_count"], 0)
        self.assertEqual(measurement["packets"], 1)
        self.assertEqual(measurement["bytes"], 60)

    def test_includes_unmatched_other_device_traffic_using_original_size(self):
        packet = observed_packet(
            source_ip="198.51.100.20",
            source_mac="02:00:00:00:00:20",
            destination_ip="198.51.100.30",
            destination_mac="02:00:00:00:00:30",
            destination_port=8080,
            original_size=1514,
            logged_size=128,
        )
        packet["classification"] = self.policy.classify_packet(packet)

        measurement = self.measurement([packet])

        self.assertEqual(measurement["packets"], 1)
        self.assertEqual(measurement["bytes"], 1514)
        self.assertEqual(measurement["packets_per_second"], 0.5)
        self.assertEqual(measurement["bytes_per_second"], 757)
        self.assertEqual(measurement["excluded_expected_esp32_receiver_packet_count"], 0)

    @staticmethod
    def evidence_for(packets, component_id=1, edge_ids=(1,), mismatch_count=0):
        edges = sorted(edge_ids)
        def totals(edge, direction):
            unique = {}
            for packet in packets:
                if (packet.get("component_id") == component_id
                        and packet.get("edge") == edge
                        and packet.get("direction") == direction
                        and packet.get("event_kind") in ("packet", "drop_packet")):
                    identity = (packet.get("pkt_group_id"), packet.get("pkt_number"))
                    unique[identity] = packet.get("original_size")
            return len(unique), sum(unique.values())
        return {
            "status": "reconciled",
            "reconciled": True,
            "scope": {"component_ids": [component_id], "edge_ids": edges},
            "events_lost": 0,
            "buffers_lost": 0,
            "packet_events": packets,
            "flow_reconciliation": [
                {"component_id": component_id, "edge_id": edge, "direction": direction,
                 "counter_packets_bytes": totals(edge, "Rx" if direction == "RX" else "Tx"),
                 "event_packets_bytes": totals(edge, "Rx" if direction == "RX" else "Tx"),
                 "matches": True}
                for edge in edges for direction in ("RX", "TX")
            ],
            "drop_reconciliation": [
                {"component_id": component_id, "direction": direction,
                 "counter_packets_bytes": (0, 0), "event_packets_bytes": (0, 0),
                 "matches": True}
                for direction in ("RX", "TX")
            ],
            "configured_esp32_source_ip_mismatch_count": mismatch_count,
        }

    @staticmethod
    def generic_event(packet, *, group_id=None, size=None, edge=None):
        return {
            "event_id": 160,
            "event_kind": "packet",
            "network_protocol": packet["transport"],
            "pkt_group_id": packet["pkt_group_id"] if group_id is None else group_id,
            "pkt_number": packet["pkt_number"],
            "component_id": packet["component_id"],
            "edge": packet["edge"] if edge is None else edge,
            "direction": packet["direction"],
            "original_size": packet["original_size"] if size is None else size,
        }

    def gated_measurement(self, packets, evidence):
        return build_measurement_window(
            packets,
            timestamp_utc="2026-11-12T12:00:00+00:00",
            elapsed_seconds=2,
            component_id=1,
            pktmon_event_evidence=evidence,
            policy=self.policy,
        )["flow_traffic_measurement"]

    def test_reconciled_evidence_gates_tcp_udp_identity_and_size(self):
        packet = observed_packet()
        packet["classification"] = TrafficPolicy().classify_packet(packet)
        evidence = self.evidence_for([self.generic_event(packet)])
        valid = self.gated_measurement([packet], evidence)
        self.assertEqual(valid["status"], "reconciled")
        self.assertTrue(valid["baseline_eligible"])

        mismatched_identity = self.evidence_for([
            self.generic_event(packet, group_id=999)
        ])
        identity_result = self.gated_measurement([packet], mismatched_identity)
        self.assertFalse(identity_result["baseline_eligible"])
        self.assertIn("TCP/UDP observation identities do not match generic packet evidence",
                      identity_result["incomplete_reasons"])

        mismatched_size = self.evidence_for([
            self.generic_event(packet, size=61)
        ])
        size_result = self.gated_measurement([packet], mismatched_size)
        self.assertFalse(size_result["baseline_eligible"])

    def test_zero_tcp_udp_measurement_is_valid_only_with_reconciled_evidence(self):
        evidence = self.evidence_for([])
        measurement = self.gated_measurement([], evidence)
        self.assertEqual(measurement["packets"], 0)
        self.assertEqual(measurement["bytes"], 0)
        self.assertTrue(measurement["baseline_eligible"])

        missing = self.gated_measurement([], {})
        self.assertFalse(missing["baseline_eligible"])
        self.assertEqual(missing["status"], "incomplete")

    def test_verified_esp32_exclusion_and_configured_ip_mismatch_gate(self):
        expected = observed_packet()
        expected["classification"] = self.policy.classify_packet(expected)
        verified = self.gated_measurement(
            [expected], self.evidence_for([self.generic_event(expected)])
        )
        self.assertTrue(verified["baseline_eligible"])
        self.assertEqual(verified["excluded_expected_esp32_receiver_packet_count"], 1)
        self.assertEqual(verified["packets"], 0)

        mismatched = observed_packet(source_ip="192.0.2.111")
        mismatched["classification"] = self.policy.classify_packet(mismatched)
        evidence = self.evidence_for(
            [self.generic_event(mismatched)], mismatch_count=1
        )
        measured = self.gated_measurement([mismatched], evidence)
        self.assertFalse(measured["baseline_eligible"])
        self.assertEqual(measured["excluded_expected_esp32_receiver_packet_count"], 0)
        self.assertEqual(measured["packets"], 1)
        self.assertIn("configured ESP32 identity/IP mismatch was observed",
                      measured["incomplete_reasons"])

    def test_normal_esp32_telemetry_is_excluded_but_other_device_rate_triggers(self):
        thresholds = FlowBaselineThresholds(0.25, 500, 24, 0.95, 2.0, (1,), (1,))
        expected = observed_packet()
        expected["classification"] = self.policy.classify_packet(expected)
        expected_evidence = self.evidence_for([self.generic_event(expected)])
        expected_measurement = self.gated_measurement([expected], expected_evidence)
        expected_rules = evaluate_flow_traffic_rules(
            expected_measurement, thresholds, expected_evidence
        )
        self.assertEqual([rule["suspicious"] for rule in expected_rules], [False, False])

        other = observed_packet(
            source_ip="198.51.100.20",
            source_mac="02:00:00:00:00:20",
            destination_ip="198.51.100.30",
            destination_mac="02:00:00:00:00:30",
            destination_port=8080,
            original_size=1514,
        )
        other["classification"] = self.policy.classify_packet(other)
        other_evidence = self.evidence_for([self.generic_event(other)])
        other_measurement = self.gated_measurement([other], other_evidence)
        other_rules = evaluate_flow_traffic_rules(other_measurement, thresholds, other_evidence)
        self.assertEqual([rule["suspicious"] for rule in other_rules], [True, True])

    def test_scope_mismatch_cannot_make_flow_measurement_baseline_eligible(self):
        evidence = self.evidence_for([], component_id=2)
        measurement = self.gated_measurement([], evidence)
        self.assertFalse(measurement["baseline_eligible"])
        self.assertIn("PktMon evidence component or edge scope does not match the window",
                      measurement["incomplete_reasons"])

    def test_deduplicates_same_packet_across_pktmon_appearances(self):
        first = observed_packet(
            source_ip="198.51.100.20", source_mac="02:00:00:00:00:20",
            destination_ip="198.51.100.30", destination_mac="02:00:00:00:00:30",
        )
        second = observed_packet(
            appearance=1, component_id=2, edge=3,
            source_ip="198.51.100.20", source_mac="02:00:00:00:00:20",
            destination_ip="198.51.100.30", destination_mac="02:00:00:00:00:30",
        )
        measurement = self.measurement([first, second])

        self.assertEqual(measurement["packets"], 1)
        self.assertEqual(measurement["bytes"], 60)
        self.assertEqual(measurement["duplicate_appearance_count"], 1)

    def test_missing_identity_or_original_size_is_incomplete_and_not_counted(self):
        missing_identity = observed_packet(pkt_group_id=None, pkt_number=None)
        missing_size = observed_packet(pkt_group_id=66, original_size=None)

        measurement = self.measurement([missing_identity, missing_size])

        self.assertEqual(measurement["packets"], 0)
        self.assertEqual(measurement["bytes"], 0)
        self.assertEqual(measurement["missing_packet_identity_count"], 1)
        self.assertEqual(measurement["missing_original_size_count"], 1)
        self.assertEqual(measurement["status"], "incomplete")
        self.assertTrue(measurement["incomplete_reasons"])


class PktMonTextParsingTests(unittest.TestCase):
    def test_timestamp_provenance_distinguishes_native_and_fallback_values(self):
        output = "\n".join(
            (
                "12:00:00.000000001 PktGroupId 1, proto TCP (6)",
                "    192.0.2.1:50000 > 198.51.100.2:443: Flags [S]",
                "PktGroupId 2, proto TCP (6)",
                "    192.0.2.1:50000 > 198.51.100.2:443: Flags [S]",
            )
        )

        records, timestamp_sources = _parse_pktmon_output_with_timestamp_sources(
            output,
            fallback_timestamp="2026-11-12T12:00:01+00:00",
        )

        self.assertEqual(timestamp_sources, ["pktmon", "fallback"])
        self.assertEqual(records[0]["timestamp"], "12:00:00.000000001")
        self.assertEqual(
            records[1]["timestamp"],
            "2026-11-12T12:00:01+00:00",
        )
        self.assertTrue(all("timestamp_source" not in record for record in records))

    def test_extracts_tcp_and_udp_destination_ports_and_endpoints(self):
        output = "\n".join(
            (
                "2026-11-11 12:00:00.123456 40 TCP 192.0.2.10:51000 > 198.51.100.20:443",
                "2026-11-11 12:00:01.123456 40 UDP 192.0.2.10:53000 > 198.51.100.53:53",
            )
        )
        records = parse_pktmon_output(output, fallback_timestamp="window-time")
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0]["timestamp"], "2026-11-11 12:00:00.123456")
        self.assertEqual(records[0]["transport"], "TCP")
        self.assertEqual(records[0]["source_ip"], "192.0.2.10")
        self.assertEqual(records[0]["source_port"], 51000)
        self.assertEqual(records[0]["destination_ip"], "198.51.100.20")
        self.assertEqual(records[0]["destination_port"], 443)
        self.assertEqual(records[1]["destination_port"], 53)

    def test_extracts_bracketed_ipv6_endpoints(self):
        output = (
            "UDP [2001:db8::10]:53000 > [2001:db8::53]:5353\n"
        )
        records = parse_pktmon_output(output, fallback_timestamp="window-time")
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["source_ip"], "2001:db8::10")
        self.assertEqual(records[0]["destination_ip"], "2001:db8::53")
        self.assertEqual(records[0]["destination_port"], 5353)

    def test_extracts_split_pktmon_tcp_and_udp_endpoints(self):
        output = "\n".join(
            (
                "23:47:15.619314400 PktGroupId 1, Ethernet MAC > MAC, "
                "ethertype IPv4, proto TCP (6), length 44",
                "    192.0.2.10.52189 > 192.0.2.1.5000: "
                "Flags [S], seq 1760496357, length 0",
                "23:47:15.700000000 PktGroupId 2, Ethernet MAC > MAC, "
                "ethertype IPv4, proto UDP (17), length 50",
                "    192.0.2.10.53000 > 198.51.100.53.53: "
                "domain query, length 8",
            )
        )

        records = parse_pktmon_output(output, fallback_timestamp="window-time")

        self.assertEqual(len(records), 2)
        self.assertEqual(
            (
                records[0]["transport"],
                records[0]["source_ip"],
                records[0]["source_port"],
                records[0]["destination_ip"],
                records[0]["destination_port"],
            ),
            ("TCP", "192.0.2.10", 52189, "192.0.2.1", 5000),
        )
        self.assertEqual(
            (
                records[1]["transport"],
                records[1]["source_ip"],
                records[1]["source_port"],
                records[1]["destination_ip"],
                records[1]["destination_port"],
            ),
            ("UDP", "192.0.2.10", 53000, "198.51.100.53", 53),
        )

    def test_retains_pktmon_timestamp_ethernet_metadata_and_tcp_flags(self):
        output = "\n".join(
            (
                "23:54:28.346352600 PktGroupId 65, PktNumber 1, Appearance 0, "
                "Direction Rx , Type Ethernet , Component 1, Edge 1, Filter 0, "
                "OriginalSize 60, LoggedSize 60",
                "\t02:45:53:50:31:01 > 02-00-00-00-00-01, ethertype IPv4 "
                "(0x0800), length 60: (proto TCP (6), length 44)",
                "    192.0.2.10.52297 > 192.0.2.1.5000: "
                "Flags [S.], seq 1, ack 2, length 0",
            )
        )

        records = parse_pktmon_output(output, fallback_timestamp="window-time")

        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["timestamp"], "23:54:28.346352600")
        self.assertEqual(records[0]["source_mac"], "02:45:53:50:31:01")
        self.assertEqual(records[0]["destination_mac"], "02:00:00:00:00:01")
        self.assertEqual(records[0]["tcp_flags"], ["SYN", "ACK"])
        self.assertEqual(records[0]["original_size"], 60)
        self.assertEqual(records[0]["logged_size"], 60)
        self.assertEqual(records[0]["direction"], "Rx")
        self.assertEqual(records[0]["pkt_group_id"], 65)
        self.assertEqual(records[0]["pkt_number"], 1)
        self.assertEqual(records[0]["appearance"], 0)
        self.assertEqual(records[0]["component_id"], 1)
        self.assertEqual(records[0]["edge"], 1)

    def test_retains_ipv6_udp_metadata_without_tcp_flags(self):
        output = "\n".join(
            (
                "00:00:00.012345678 PktGroupId 22, PktNumber 3, Appearance 1, "
                "Direction Tx, Type Ethernet, Component 7, Edge 2, "
                "OriginalSize 99, LoggedSize 99",
                "\t02-00-00-00-00-01 > 33-33-00-00-00-FB, ethertype IPv6 "
                "(0x86dd), length 99: (next-header UDP (17), payload length: 45)",
                "    fe80::1.55963 > ff02::fb.5353: domain query, length 37",
            )
        )

        records = parse_pktmon_output(output, fallback_timestamp="window-time")

        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["timestamp"], "00:00:00.012345678")
        self.assertEqual(records[0]["transport"], "UDP")
        self.assertEqual(records[0]["source_ip"], "fe80::1")
        self.assertEqual(records[0]["destination_ip"], "ff02::fb")
        self.assertEqual(records[0]["source_port"], 55963)
        self.assertEqual(records[0]["destination_port"], 5353)
        self.assertEqual(records[0]["source_mac"], "02:00:00:00:00:01")
        self.assertEqual(records[0]["destination_mac"], "33:33:00:00:00:fb")
        self.assertIsNone(records[0]["tcp_flags"])
        self.assertEqual(records[0]["direction"], "Tx")
        self.assertEqual(records[0]["component_id"], 7)
        self.assertEqual(records[0]["edge"], 2)

    def test_preserves_full_timestamp_and_falls_back_for_invalid_timestamp(self):
        full_timestamp = parse_pktmon_output(
            "2026-11-11T12:00:00.123456+05:30 TCP "
            "192.0.2.1:50000 > 198.51.100.2:443",
            fallback_timestamp="window-time",
        )
        invalid_timestamp = parse_pktmon_output(
            "25:61:61.123 PktGroupId 9, proto TCP (6)\n"
            "    192.0.2.1:50000 > 198.51.100.2:443",
            fallback_timestamp="window-time",
        )
        self.assertEqual(
            full_timestamp[0]["timestamp"],
            "2026-11-11T12:00:00.123456+05:30",
        )
        self.assertEqual(invalid_timestamp[0]["timestamp"], "window-time")

    def test_malformed_optional_metadata_does_not_discard_valid_packet(self):
        output = "\n".join(
            (
                "not-a-time PktGroupId 8, PktNumber unknown, Direction Side, "
                "Component unknown, OriginalSize unknown, LoggedSize -1, "
                "proto TCP (6)",
                "    192.0.2.1:50000 > 198.51.100.2:443: Flags [R]",
            )
        )

        records = parse_pktmon_output(output, fallback_timestamp="window-time")

        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["timestamp"], "window-time")
        self.assertEqual(records[0]["tcp_flags"], ["RST"])
        for field in (
            "pkt_number",
            "direction",
            "component_id",
            "original_size",
            "logged_size",
        ):
            self.assertIsNone(records[0][field])

    def test_preserves_repeated_pktmon_snapshots_and_identifiers(self):
        output = "\n".join(
            (
                "12:00:00.000000001 PktGroupId 77, PktNumber 1, Appearance 0, "
                "Direction Rx, Component 1, Edge 1, OriginalSize 60, LoggedSize 60, "
                "proto TCP (6)",
                "    192.0.2.1:50000 > 198.51.100.2:443: Flags [S]",
                "12:00:00.000000002 PktGroupId 77, PktNumber 1, Appearance 1, "
                "Direction Rx, Component 2, Edge 3, OriginalSize 60, LoggedSize 60, "
                "proto TCP (6)",
                "    192.0.2.1:50000 > 198.51.100.2:443: Flags [S]",
            )
        )

        records = parse_pktmon_output(output, fallback_timestamp="window-time")

        self.assertEqual(len(records), 2)
        self.assertEqual([record["pkt_group_id"] for record in records], [77, 77])
        self.assertEqual([record["appearance"] for record in records], [0, 1])
        self.assertEqual([record["component_id"] for record in records], [1, 2])
        self.assertEqual([record["edge"] for record in records], [1, 3])

    def test_extracts_inline_unbracketed_ipv6_udp_endpoints_after_mac_arrow(self):
        output = (
            "\t02-00-00-00-00-01 > 33-33-00-00-00-FB, ethertype IPv6 "
            "(0x86dd), length 99: (flowlabel 0xd38f3, hlim 1, "
            "next-header UDP (17) payload length: 45) "
            "fe80::e5c6:bb11:ed9:d057.55963 > ff02::fb.5353: "
            "310 PTR (QM)? _arduino._tcp.local. (37)"
        )

        records = parse_pktmon_output(output, fallback_timestamp="window-time")

        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["transport"], "UDP")
        self.assertEqual(records[0]["source_ip"], "fe80::e5c6:bb11:ed9:d057")
        self.assertEqual(records[0]["source_port"], 55963)
        self.assertEqual(records[0]["destination_ip"], "ff02::fb")
        self.assertEqual(records[0]["destination_port"], 5353)

    def test_rejects_invalid_or_ambiguous_unbracketed_ipv6_endpoints(self):
        outputs = (
            "UDP fe80:::e5c6:bb11:ed9:d057.55963 > ff02::fb.5353",
            "UDP fe80::1:55963 > ff02::fb:5353",
        )
        for output in outputs:
            with self.subTest(output=output):
                with self.assertRaises(PortObservationError):
                    parse_pktmon_output(output, fallback_timestamp="window-time")

    def test_ignores_non_transport_and_summary_lines(self):
        output = (
            "PktMon capture summary\n"
            "ARP who-has 192.0.2.1 tell 192.0.2.2\n"
            "ICMP 192.0.2.10 > 198.51.100.20\n"
        )
        self.assertEqual(
            parse_pktmon_output(output, fallback_timestamp="window-time"),
            [],
        )


class PktMonGenericEventEvidenceTests(unittest.TestCase):
    HEADER = (
        "[00]6700.3350::2026-11-12 21:27:32.227937500 "
        "[MSNT_SystemTrace] Event: Header, EventsLost: 0, BuffersLost: 0"
    )

    @staticmethod
    def packet(group, *, direction="Rx", edge=1, appearance=0, size=60,
               event_id=160, mac="02-45-53-50-31-01", payload=""):
        return (
            f"[05]0000.0000::2026-11-12 21:27:41.584461200 "
            f"[Microsoft-Windows-PktMon] Event: {event_id}, Level: 4 Information, "
            f"Keyword: 0x10 Payload, PktGroupId {group}, PktNumber 1, "
            f"Appearance {appearance}, Direction {direction}, Type Ethernet, "
            f"Component 216, Edge {edge}, Filter 0, OriginalSize {size}, LoggedSize 60\n"
            f"\t{mac} > 02-00-00-00-00-01, {payload}"
        )

    @staticmethod
    def summaries(flow_rx=(0, 0), flow_tx=(0, 0), drop_rx=(0, 0), drop_tx=(0, 0),
                  flow_edge=1, include_edge=True):
        edge = f"Edge Upper, Edge Id {flow_edge}, " if include_edge else ""
        return "\n".join((
            "[03]6700.3350::2026-11-12 21:29:42.998662200 "
            "[Microsoft-Windows-PktMon] Event: 80, Keyword: 0x2 Rundown, "
            f"Drop Counters: Component 216, Direction In = Rx, Packets In {drop_rx[0]}, "
            f"Bytes In {drop_rx[1]}, Direction Out = Tx, Packets Out {drop_tx[0]}, "
            f"Bytes Out {drop_tx[1]}",
            "[03]6700.3350::2026-11-12 21:29:42.998664900 "
            "[Microsoft-Windows-PktMon] Event: 90, Keyword: 0x2 Rundown, "
            f"Flow Counters: Component 216, {edge}Direction In = Rx, "
            f"Packets In {flow_rx[0]}, Bytes In {flow_rx[1]}, Direction Out = Tx, "
            f"Packets Out {flow_tx[0]}, Bytes Out {flow_tx[1]}",
        ))

    def evidence(self, packets=(), summaries=None, header=None, component=216):
        text = "\n".join((header or self.HEADER, *packets, summaries or self.summaries()))
        return parse_pktmon_event_evidence(text, component_id=component)

    def test_generic_parser_accepts_tcp_udp_arp_ipv6_and_portless_packets(self):
        packets = (
            self.packet(1, payload=(
                "ethertype IPv4 (0x0800), length 60: (proto TCP (6), length 44)\n"
                "    192.0.2.10.50001 > 192.0.2.1.5000: Flags [S]"
            )),
            self.packet(2, direction="Tx", payload=(
                "ethertype IPv6 (0x86dd), length 99: (next-header UDP (17))\n"
                "    fe80::1.55963 > ff02::fb.5353: domain query"
            )),
            self.packet(3, payload=(
                "ethertype ARP (0x0806), length 60: Ethernet (len 6), IPv4 (len 4), "
                "Request who-has 192.0.2.1 tell 192.0.2.111, length 46"
            )),
            self.packet(4, payload=(
                "ethertype IPv4 (0x0800), length 74: (proto ICMP (1), length 60)\n"
                "    192.0.2.1 > 192.0.2.2: ICMP echo request"
            )),
        )
        evidence = self.evidence(packets)

        self.assertEqual(len(evidence["packet_events"]), 4)
        tcp, ipv6_udp, arp, portless = evidence["packet_events"]
        self.assertEqual((tcp["event_id"], tcp["event_kind"], tcp["network_protocol"]),
                         (160, "packet", "TCP"))
        self.assertEqual((tcp["source_port"], tcp["destination_port"]), (50001, 5000))
        self.assertEqual(
            (tcp["direction"], tcp["component_id"], tcp["edge"],
             tcp["pkt_group_id"], tcp["pkt_number"], tcp["appearance"],
             tcp["original_size"], tcp["logged_size"]),
            ("Rx", 216, 1, 1, 1, 0, 60, 60),
        )
        self.assertEqual((ipv6_udp["ether_type"], ipv6_udp["network_protocol"]),
                         ("IPV6", "UDP"))
        self.assertEqual((arp["ether_type"], arp["source_port"], arp["source_ip"]),
                         ("ARP", None, "192.0.2.111"))
        self.assertEqual((portless["network_protocol"], portless["source_port"]),
                         ("ICMP", None))

    def test_event80_and_event90_summaries_are_separate_and_reconcile(self):
        packets = (self.packet(11, size=60, payload="ethertype IPv4 (0x0800), proto TCP (6)"),)
        evidence = self.evidence(
            packets,
            summaries=self.summaries(flow_rx=(1, 60), drop_rx=(0, 0)),
        )
        self.assertEqual(evidence["flow_counters"][0]["event_id"], 90)
        self.assertEqual(evidence["flow_counters"][0]["edge_id"], 1)
        self.assertEqual(evidence["drop_counters"][0]["event_id"], 80)
        self.assertEqual(evidence["status"], "reconciled")
        self.assertEqual(evidence["scope"]["component_ids"], [216])
        self.assertEqual(evidence["scope"]["edge_ids"], [1])
        self.assertIn("not physical-wire completeness", evidence["scope"]["description"])

    def test_drop_packet_events_reconcile_only_against_drop_counters(self):
        dropped = self.packet(
            12,
            event_id=160,
            payload="ethertype IPv4 (0x0800), DropReason 4, DropLocation 1",
        )
        evidence = self.evidence(
            (dropped,),
            summaries=self.summaries(drop_rx=(1, 60)),
        )
        self.assertEqual(evidence["packet_events"][0]["event_kind"], "drop_packet")
        self.assertEqual(evidence["drop_reconciliation"][0]["event_packets_bytes"], (1, 60))
        self.assertTrue(evidence["reconciled"])

        mismatch = self.evidence(
            (dropped,),
            summaries=self.summaries(drop_rx=(2, 120)),
        )
        self.assertFalse(mismatch["reconciled"])
        self.assertIn(
            "Drop Counter and dropped packet totals do not match by component/direction",
            mismatch["incomplete_reasons"],
        )

    def test_repeated_appearances_deduplicate_per_edge_but_keep_distinct_edges(self):
        packets = (
            self.packet(21, edge=1, appearance=0, size=60, payload="ethertype ARP (0x0806)"),
            self.packet(21, edge=1, appearance=1, size=60, payload="ethertype ARP (0x0806)"),
            self.packet(21, edge=2, appearance=2, size=60, payload="ethertype ARP (0x0806)"),
        )
        summaries = self.summaries(flow_rx=(1, 60), flow_edge=1) + "\n" + (
            "[03]6700.3350::2026-11-12 21:29:42.998664901 "
            "[Microsoft-Windows-PktMon] Event: 90, Keyword: 0x2 Rundown, "
            "Flow Counters: Component 216, Edge Lower, Edge Id 2, "
            "Direction In = Rx, Packets In 1, Bytes In 60, "
            "Direction Out = Tx, Packets Out 0, Bytes Out 0"
        )
        evidence = self.evidence(packets, summaries=summaries)
        self.assertEqual(evidence["logical_unique_packet_count"], 1)
        self.assertEqual(evidence["scope"]["edge_ids"], [1, 2])
        self.assertTrue(evidence["reconciled"])
        self.assertEqual([item["event_packets_bytes"] for item in evidence["flow_reconciliation"]],
                         [(1, 60), (0, 0), (1, 60), (0, 0)])

    def test_missing_edge_summary_dimension_and_unknown_packet_kind_are_incomplete(self):
        packet = self.packet(31, event_id=999, payload="ethertype IPv4 (0x0800)")
        evidence = self.evidence(
            (packet,),
            summaries=self.summaries(include_edge=False),
        )
        self.assertFalse(evidence["reconciled"])
        self.assertIn("unknown event kind", " ".join(evidence["incomplete_reasons"]))
        self.assertIn("malformed or incomplete PktMon flow_counters summary",
                      evidence["incomplete_reasons"])

    def test_missing_size_and_missing_or_nonzero_loss_values_are_incomplete(self):
        missing_size = self.packet(41, payload="ethertype ARP (0x0806)").replace(
            "OriginalSize 60, ", ""
        )
        for header in (
            "[00] Event: Header, BuffersLost: 0",
            "[00] Event: Header, EventsLost: bad, BuffersLost: 0",
            "[00] Event: Header, EventsLost: 1, BuffersLost: 0",
            "[00] Event: Header, EventsLost: 0, BuffersLost: 1",
        ):
            with self.subTest(header=header):
                evidence = self.evidence((missing_size,), header=header)
                self.assertFalse(evidence["reconciled"])
        missing = self.evidence((missing_size,))
        self.assertIn("packet event lacks a valid OriginalSize", missing["incomplete_reasons"])

    def test_counter_mismatches_are_incomplete(self):
        packet = self.packet(51, size=60, payload="ethertype ARP (0x0806)")
        evidence = self.evidence(
            (packet,), summaries=self.summaries(flow_rx=(2, 120)),
        )
        self.assertFalse(evidence["reconciled"])
        self.assertIn("Flow Counter and packet event totals do not match by component/edge/direction",
                      evidence["incomplete_reasons"])

    def test_reference_capture_reconciles_component216_edge1(self):
        capture = Path(r"C:\Windows\System32\PktMon_verbose.txt")
        if not capture.is_file():
            self.skipTest("reference PktMon capture is unavailable on this host")
        evidence = parse_pktmon_event_evidence(_decode_file(capture), 216)
        self.assertEqual(len([event for event in evidence["packet_events"]
                              if event["component_id"] == 216]), 204)
        totals = {(row["direction"], row["counter_packets_bytes"])
                  for row in evidence["flow_reconciliation"] if row["component_id"] == 216}
        self.assertEqual(totals, {
            ("RX", (132, 19492)), ("TX", (72, 16594)),
        })
        self.assertTrue(evidence["reconciled"], evidence["incomplete_reasons"])
        self.assertEqual(evidence["events_lost"], 0)
        self.assertEqual(evidence["buffers_lost"], 0)
        self.assertEqual(evidence["scope"]["edge_ids"], [1])
        self.assertGreaterEqual(evidence["configured_esp32_source_ip_mismatch_count"], 1)
        self.assertTrue(evidence["configured_esp32_source_ip_mismatch_ips"])
        self.assertNotIn("0.0.0.0", evidence["configured_esp32_source_ip_mismatch_ips"])

    def test_empty_observation_is_valid(self):
        self.assertEqual(parse_pktmon_output("", fallback_timestamp="window-time"), [])

    def test_malformed_tcp_udp_endpoint_line_is_reported(self):
        with self.assertRaises(PortObservationError):
            parse_pktmon_output(
                "TCP 192.0.2.1:50000 > not-a-destination",
                fallback_timestamp="window-time",
            )

    def test_rejects_split_pktmon_record_with_malformed_continuation(self):
        output = (
            "PktGroupId 1, Ethernet MAC > MAC, ethertype IPv4, proto TCP (6)\n"
            "    not-an-endpoint > also-not-an-endpoint"
        )
        with self.assertRaisesRegex(
            PortObservationError,
            "malformed TCP/UDP endpoint data on PktMon line 1",
        ):
            parse_pktmon_output(output, fallback_timestamp="window-time")

    def test_rejects_out_of_range_ports(self):
        with self.assertRaises(PortObservationError):
            parse_pktmon_output(
                "TCP 192.0.2.1:50000 > 198.51.100.2:70000",
                fallback_timestamp="window-time",
            )


class ScapyMeasurementTests(unittest.TestCase):
    def setUp(self):
        from gateway.device_inventory import DeviceInventory, ESP32_IP

        self.inventory = DeviceInventory()
        self.inventory.observe_esp32_telemetry_window(ESP32_IP, [900], "seed-1")
        self.inventory.observe_esp32_telemetry_window(ESP32_IP, [901], "seed-2")
        self.policy = TrafficPolicy(inventory=self.inventory)

    def measure(self, capture, *, timestamp_utc, **kwargs):
        return build_scapy_measurement_window(
            capture,
            timestamp_utc=timestamp_utc,
            policy=self.policy,
            **kwargs,
        )

    def capture_window(self, events, **overrides):
        value = {
            "events": events,
            "elapsed_seconds": 5.0,
            "measurement_status": "captured",
            "measurement_reason": None,
            "event_sequence_complete": True,
            "missing_event_count": 0,
            "capture_status": {"status": "available", "reason": None},
            "interface": {
                "name": "Test Ethernet Adapter",
                "description": "Synthetic Ethernet Adapter",
                "index": 42,
                "ip": "192.0.2.1",
                "mac": "02:00:00:00:00:01",
            },
        }
        value.update(overrides)
        return value

    def event(self, event_id, **overrides):
        value = {
            "event_id": event_id,
            "timestamp": "2026-11-13T10:00:00Z",
            "timestamp_epoch": 1794564000.0,
            "protocol": "TCP",
            "source_ip": "192.0.2.10",
            "source_mac": "02:45:53:50:31:01",
            "source_port": 55000,
            "destination_ip": "192.0.2.1",
            "destination_mac": "02:00:00:00:00:01",
            "destination_port": 5000,
            "direction": "inbound",
            "packet_size": 60,
            "tcp_flags": ["ACK"],
        }
        value.update(overrides)
        return value

    def test_verified_esp32_receiver_packets_are_excluded_by_identity_and_rule(self):
        packet = self.event(1, source_port=80, tcp_flags=["PSH", "ACK"])
        result = self.measure(
            self.capture_window([packet]), timestamp_utc="window-time",
        )

        self.assertEqual(result["observations"][0]["classification"]["classification"], EXPECTED)
        self.assertEqual(result["flow_traffic_measurement"]["packets"], 0)
        self.assertEqual(
            result["flow_traffic_measurement"]["excluded_expected_esp32_receiver_packet_count"],
            1,
        )

    def test_current_esp32_ip_is_accepted_and_previous_ip_remains_mismatched(self):
        current = self.measure(
            self.capture_window([self.event(1)]), timestamp_utc="window-time",
        )["flow_traffic_measurement"]
        previous = self.measure(
            self.capture_window([
                self.event(1, source_ip="192.0.2.143"),
            ]),
            timestamp_utc="window-time",
        )["flow_traffic_measurement"]

        self.assertEqual(current["status"], "measured")
        self.assertEqual(current["configured_esp32_source_ip_mismatch_count"], 0)
        self.assertEqual(current["excluded_expected_esp32_receiver_packet_count"], 1)
        evaluated = evaluate_scapy_flow_traffic_rules(
            current,
            ScapyFlowBaselineThresholds(
                10.0,
                1000.0,
                20,
                0.95,
                2.0,
                (
                    "Test Ethernet Adapter", "Synthetic Ethernet Adapter", 42,
                    "192.0.2.1",
                    "02:00:00:00:00:01",
                ),
            ),
        )
        self.assertEqual([row["measured_value"] for row in evaluated], [0.0, 0.0])
        self.assertEqual(previous["status"], "incomplete")
        self.assertEqual(previous["configured_esp32_source_ip_mismatch_count"], 1)
        self.assertIn(
            "configured ESP32 identity/IP mismatch was observed",
            previous["incomplete_reasons"],
        )

    def test_missing_mac_keeps_endpoint_identity_unverified_and_counts_no_exclusion(self):
        packet = self.event(1, source_mac=None)
        result = self.measure(
            self.capture_window([packet]), timestamp_utc="window-time",
        )

        observation = result["observations"][0]
        self.assertEqual(
            observation["classification"]["classification"],
            IDENTITY_UNVERIFIED,
        )
        self.assertEqual(
            result["flow_traffic_measurement"][
                "excluded_expected_esp32_receiver_packet_count"
            ],
            0,
        )
        self.assertEqual(result["flow_traffic_measurement"]["packets"], 1)

    def test_other_device_and_unexpected_esp32_flows_remain_counted(self):
        other = self.event(
            1,
            source_ip="192.0.2.99",
            source_mac="00:11:22:33:44:55",
            source_port=41000,
            destination_ip="192.0.2.1",
            destination_port=80,
        )
        unexpected_esp = self.event(2, destination_port=443)
        result = build_scapy_measurement_window(
            self.capture_window([other, unexpected_esp]), timestamp_utc="window-time",
        )

        self.assertEqual(result["flow_traffic_measurement"]["packets"], 2)
        self.assertEqual(result["flow_traffic_measurement"]["bytes"], 120)
        self.assertEqual(result["flow_traffic_measurement"]["excluded_expected_esp32_receiver_packet_count"], 0)

    def test_missing_event_ids_capture_error_or_interface_mismatch_unevaluates(self):
        test_cases = (
            self.capture_window([self.event(1)], event_sequence_complete=False,
                                measurement_status="unevaluated", missing_event_count=1),
            self.capture_window([self.event(1)], measurement_status="unevaluated",
                                measurement_reason="capture service failed"),
            self.capture_window([self.event(1)], interface={
                "name": "Wi-Fi", "index": 4, "ip": "192.0.2.1",
                "mac": "02:00:00:00:00:01",
            }),
            self.capture_window([self.event(None)]),
        )
        for capture_window in test_cases:
            with self.subTest(capture_window=capture_window):
                result = self.measure(
                    capture_window, timestamp_utc="window-time",
                )
                self.assertEqual(result["flow_traffic_measurement"]["status"], "incomplete")
                self.assertIsNone(result["flow_traffic_measurement"]["packets_per_second"])

    def test_reconciled_local_event_sequence_allows_zero_tcp_udp_rate(self):
        result = self.measure(
            self.capture_window([]), timestamp_utc="window-time",
        )
        measurement = result["flow_traffic_measurement"]

        self.assertEqual(measurement["status"], "measured")
        self.assertEqual(measurement["packets"], 0)
        self.assertEqual(measurement["bytes"], 0)
        self.assertEqual(measurement["packets_per_second"], 0.0)

    def test_missing_scapy_packet_size_makes_rate_unevaluated(self):
        result = self.measure(
            self.capture_window([self.event(1, packet_size=None)]),
            timestamp_utc="window-time",
        )

        measurement = result["flow_traffic_measurement"]
        self.assertEqual(measurement["status"], "incomplete")
        self.assertIsNone(measurement["bytes_per_second"])
        self.assertIn("packet sizes", measurement["incomplete_reasons"][0])

    def test_configured_esp32_ip_mismatch_is_visible_and_unevaluated(self):
        packet = self.event(1, source_ip="192.0.2.72")
        result = self.measure(
            self.capture_window([packet]), timestamp_utc="window-time",
        )
        measurement = result["flow_traffic_measurement"]

        self.assertEqual(measurement["configured_esp32_source_ip_mismatch_count"], 1)
        self.assertEqual(measurement["status"], "incomplete")
        self.assertEqual(measurement["packets"], 1)

    def test_dynamic_ip_learns_from_raw_complete_windows_before_flow_completeness(self):
        from gateway.device_inventory import DeviceInventory

        inventory = DeviceInventory()
        policy = TrafficPolicy(inventory=inventory)
        first = build_scapy_measurement_window(
            self.capture_window([self.event(10, source_ip="192.0.2.228")]),
            timestamp_utc="first",
            policy=policy,
            capture_id="session-window-1",
        )
        self.assertEqual(first["flow_traffic_measurement"]["status"], "incomplete")
        self.assertIsNone(inventory.confirmed_esp32_ip)

        second = build_scapy_measurement_window(
            self.capture_window([self.event(11, source_ip="192.0.2.228")]),
            timestamp_utc="second",
            policy=policy,
            capture_id="session-window-2",
        )
        self.assertEqual(inventory.confirmed_esp32_ip, "192.0.2.228")
        self.assertEqual(second["flow_traffic_measurement"]["status"], "measured")
        self.assertEqual(
            second["flow_traffic_measurement"]["excluded_expected_esp32_receiver_packet_count"],
            1,
        )

    def test_candidate_not_learned_from_incomplete_or_wrong_telemetry_flow(self):
        from gateway.device_inventory import DeviceInventory

        inventory = DeviceInventory()
        policy = TrafficPolicy(inventory=inventory)
        for index, overrides, destination_port in (
            (1, {"event_sequence_complete": False, "measurement_status": "unevaluated"}, 5000),
            (2, {}, 5001),
        ):
            build_scapy_measurement_window(
                self.capture_window([
                    self.event(index, source_ip="192.0.2.228", destination_port=destination_port)
                ], **overrides),
                timestamp_utc=str(index),
                policy=policy,
                capture_id=f"invalid-window-{index}",
            )
        self.assertIsNone(inventory.confirmed_esp32_ip)


class WindowMeasurementTests(unittest.TestCase):
    def test_counts_unique_destination_ports_and_keeps_observations(self):
        records = parse_pktmon_output(
            "\n".join(
                (
                    "TCP 192.0.2.1:50000 > 198.51.100.10:443",
                    "TCP 192.0.2.1:50001 > 198.51.100.11:443",
                    "UDP 192.0.2.1:53000 > 198.51.100.53:53",
                )
            ),
            fallback_timestamp="2026-11-11T12:00:00+00:00",
        )
        result = build_measurement_window(
            records,
            timestamp_utc="2026-11-11T12:00:05+00:00",
            elapsed_seconds=5,
            component_id=42,
        )
        self.assertEqual(result["adapter"], ADAPTER_NAME)
        self.assertEqual(result["component_id"], 42)
        self.assertEqual(result["observation_count"], 3)
        self.assertEqual(result["unique_destination_ports"], [53, 443])
        self.assertEqual(result["unique_destination_port_count"], 2)
        self.assertEqual(len(result["observations"]), 3)

    def test_empty_window_has_zero_ports_and_explicit_empty_status(self):
        result = build_measurement_window(
            [],
            timestamp_utc="2026-11-11T12:00:05+00:00",
            elapsed_seconds=5,
            component_id=42,
        )
        self.assertEqual(result["observation_count"], 0)
        self.assertEqual(result["unique_destination_port_count"], 0)
        self.assertEqual(result["unique_destination_ports"], [])
        self.assertEqual(result["status"], "empty")

    def test_rejects_invalid_window_metadata(self):
        for elapsed, component in ((0, 42), (float("nan"), 42), (5, 0), (5, True)):
            with self.subTest(elapsed=elapsed, component=component):
                with self.assertRaises(ValueError):
                    build_measurement_window(
                        [],
                        timestamp_utc="2026-11-11T12:00:05+00:00",
                        elapsed_seconds=elapsed,
                        component_id=component,
                    )


class CaptureOptionTests(unittest.TestCase):
    def test_validates_duration_interval_and_component_id(self):
        self.assertEqual(validate_capture_options(42, 60, 10), (42, 60.0, 10.0))
        for options in (
            (0, 60, 10),
            (42, 0, 10),
            (42, 60, float("inf")),
            (True, 60, 10),
            (0, 60, 10),
        ):
            with self.subTest(options=options):
                with self.assertRaises(ValueError):
                    validate_capture_options(*options)

    def test_permission_denial_is_reported_without_starting_capture(self):
        def denied_runner(_command, **_kwargs):
            raise PermissionError("access denied")

        with self.assertRaises(PktMonPermissionError):
            observe_ethernet2(
                42,
                1,
                1,
                pktmon_path="pktmon.exe",
                runner=denied_runner,
            )

    def test_missing_pktmon_is_reported(self):
        def missing_runner(_command, **_kwargs):
            raise FileNotFoundError("pktmon.exe")

        with self.assertRaises(PktMonUnavailableError):
            observe_ethernet2(
                42,
                1,
                1,
                pktmon_path="pktmon.exe",
                runner=missing_runner,
            )

    def test_missing_etl_reports_stop_output_and_preserves_temp_directory(self):
        calls = []

        def runner(command, **kwargs):
            calls.append((command, kwargs))
            if command[1] == "status":
                return subprocess.CompletedProcess(
                    command,
                    0,
                    stdout=b"PktMon is not running",
                    stderr=b"",
                )
            if command[1] == "stop":
                return subprocess.CompletedProcess(
                    command,
                    0,
                    stdout=b"PktMon could not flush the capture",
                    stderr=b"stop diagnostic",
                )
            if command[1] == "start":
                return subprocess.CompletedProcess(
                    command,
                    0,
                    stdout=b"start diagnostic",
                    stderr=b"",
                )
            return subprocess.CompletedProcess(command, 0, stdout=b"", stderr=b"")

        preserved_directory = None
        try:
            with self.assertRaises(PortObservationError) as raised:
                observe_ethernet2(
                    42,
                    1,
                    1,
                    pktmon_path="pktmon.exe",
                    runner=runner,
                    sleep=lambda _seconds: None,
                )

            start_call = next(call for call in calls if call[0][1] == "start")
            stop_call = next(call for call in calls if call[0][1] == "stop")
            start_command, start_kwargs = start_call
            stop_command, stop_kwargs = stop_call
            preserved_directory = Path(start_kwargs["cwd"])
            capture_path = preserved_directory / "capture.etl"
            message = str(raised.exception)
            self.assertEqual(start_command[start_command.index("--file-name") + 1], "capture.etl")
            self.assertEqual(stop_kwargs["cwd"], str(preserved_directory))
            self.assertIn("start diagnostic", message)
            self.assertIn("PktMon could not flush the capture", message)
            self.assertIn("stop diagnostic", message)
            self.assertIn(str(preserved_directory), message)
            self.assertTrue(preserved_directory.is_dir())
            self.assertFalse(capture_path.exists())
            self.assertEqual(
                [command[1] for command, _kwargs in calls],
                ["status", "status", "start", "stop"],
            )
        finally:
            if preserved_directory is not None:
                shutil.rmtree(preserved_directory, ignore_errors=True)

    def test_start_failure_preserves_output_and_does_not_issue_stop(self):
        calls = []

        def runner(command, **kwargs):
            calls.append((command, kwargs))
            if command[1] == "status":
                return subprocess.CompletedProcess(
                    command,
                    0,
                    stdout=PktMonStatusDetectionTests.IDLE_STATUS.encode(),
                    stderr=b"",
                )
            if command[1] == "start":
                return subprocess.CompletedProcess(
                    command,
                    1,
                    stdout=b"Packet Monitor is already started.",
                    stderr=b"start diagnostic",
                )
            self.fail(f"unexpected PktMon command after failed start: {command}")

        preserved_directory = None
        try:
            with self.assertRaises(PortObservationError) as raised:
                observe_ethernet2(
                    320,
                    1,
                    1,
                    pktmon_path="pktmon.exe",
                    runner=runner,
                )

            start_call = next(call for call in calls if call[0][1] == "start")
            preserved_directory = Path(start_call[1]["cwd"])
            message = str(raised.exception)
            self.assertIn(
                "Start command output: Packet Monitor is already started.",
                message,
            )
            self.assertIn("start diagnostic", message)
            self.assertIn(
                "Stop command output: not run because PktMon capture did not start",
                message,
            )
            self.assertEqual(
                [command[1] for command, _kwargs in calls],
                ["status", "status", "start"],
            )
        finally:
            if preserved_directory is not None:
                shutil.rmtree(preserved_directory, ignore_errors=True)

    def test_conversion_failure_preserves_capture_and_command_outputs(self):
        calls = []

        def runner(command, **kwargs):
            calls.append((command, kwargs))
            if command[1] == "status":
                return subprocess.CompletedProcess(
                    command,
                    0,
                    stdout=b"PktMon is not running",
                    stderr=b"",
                )
            if command[1] == "start":
                return subprocess.CompletedProcess(
                    command,
                    0,
                    stdout=b"start diagnostic",
                    stderr=b"",
                )
            if command[1] == "stop":
                capture_path = Path(kwargs["cwd"]) / "PktMon.etl"
                capture_path.write_bytes(b"test ETL")
                return subprocess.CompletedProcess(
                    command,
                    0,
                    stdout=(
                        f"stop diagnostic\nFlushing logs...\nLog file: "
                        f"{capture_path} (No events lost).\n"
                    ).encode(),
                    stderr=b"",
                )
            return subprocess.CompletedProcess(
                command,
                1,
                stdout=b"",
                stderr=b"conversion diagnostic",
            )

        preserved_directory = None
        try:
            with self.assertRaises(PortObservationError) as raised:
                observe_ethernet2(
                    42,
                    1,
                    1,
                    pktmon_path="pktmon.exe",
                    runner=runner,
                    sleep=lambda _seconds: None,
                )

            start_call = next(call for call in calls if call[0][1] == "start")
            start_kwargs = start_call[1]
            preserved_directory = Path(start_kwargs["cwd"])
            capture_path = preserved_directory / "PktMon.etl"
            conversion_command = next(
                command for command, _kwargs in calls if command[1] == "etl2txt"
            )
            message = str(raised.exception)
            self.assertTrue(capture_path.is_file())
            self.assertEqual(conversion_command[2], str(capture_path))
            self.assertIn("start diagnostic", message)
            self.assertIn("stop diagnostic", message)
            self.assertIn("conversion diagnostic", message)
            self.assertIn(str(preserved_directory), message)
            self.assertTrue(preserved_directory.is_dir())
        finally:
            if preserved_directory is not None:
                shutil.rmtree(preserved_directory, ignore_errors=True)

    def test_uses_reported_pktmon_etl_for_six_observation_windows(self):
        calls = []
        clock = [0.0]
        sleep_calls = []

        def monotonic():
            return clock[0]

        def sleep(seconds):
            sleep_calls.append(seconds)
            clock[0] += seconds

        def runner(command, **kwargs):
            calls.append((command, kwargs))
            if command[1] == "status":
                return subprocess.CompletedProcess(
                    command,
                    0,
                    stdout=b"PktMon is not running",
                    stderr=b"",
                )
            if command[1] == "start":
                return subprocess.CompletedProcess(
                    command,
                    0,
                    stdout=b"start output",
                    stderr=b"",
                )
            if command[1] == "stop":
                clock[0] += 0.5
                etl_path = Path(kwargs["cwd"]) / "PktMon.etl"
                etl_path.write_bytes(b"mock ETL")
                output = (
                    f"stop diagnostic\nLog file: {etl_path} "
                    "(No events lost).\n"
                )
                return subprocess.CompletedProcess(
                    command,
                    0,
                    stdout=output.encode(),
                    stderr=b"",
                )
            if command[1] == "etl2txt":
                etl_path = Path(command[2])
                self.assertTrue(etl_path.is_file())
                text_path = Path(command[command.index("--out") + 1])
                text_path.write_text("", encoding="utf-8")
                return subprocess.CompletedProcess(command, 0, stdout=b"", stderr=b"")
            self.fail(f"unexpected PktMon command: {command}")

        windows = observe_ethernet2(
            1,
            60,
            10,
            pktmon_path="pktmon.exe",
            runner=runner,
            sleep=sleep,
            monotonic=monotonic,
            timestamp_factory=lambda: "2026-11-11T12:00:00+00:00",
        )

        start_calls = [(command, kwargs) for command, kwargs in calls if command[1] == "start"]
        stop_calls = [(command, kwargs) for command, kwargs in calls if command[1] == "stop"]
        conversion_commands = [
            command for command, _kwargs in calls if command[1] == "etl2txt"
        ]
        self.assertEqual(len(windows), 6)
        self.assertEqual(sleep_calls, [10.0] * 6)
        self.assertEqual([window["elapsed_seconds"] for window in windows], [10.5] * 6)
        self.assertEqual([window["component_id"] for window in windows], [1] * 6)
        self.assertEqual(len(start_calls), 6)
        self.assertEqual(len(stop_calls), 6)
        self.assertEqual(len(conversion_commands), 6)
        for (start_command, start_kwargs), (stop_command, stop_kwargs), conversion in zip(
            start_calls,
            stop_calls,
            conversion_commands,
        ):
            self.assertEqual(start_command[start_command.index("--comp") + 1], "1")
            self.assertEqual(start_command[start_command.index("--flags") + 1], "0x032")
            self.assertEqual(
                start_command[start_command.index("--file-name") + 1],
                "capture.etl",
            )
            self.assertIn("--verbose", conversion)
            self.assertIn("--metadata", conversion)
            self.assertEqual(start_kwargs["cwd"], stop_kwargs["cwd"])
            self.assertEqual(Path(conversion[2]).name, "PktMon.etl")
            self.assertEqual(Path(conversion[2]).parent, Path(start_kwargs["cwd"]))


if __name__ == "__main__":
    unittest.main()
