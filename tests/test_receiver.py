"""Backend API and continuous-monitoring tests; captures are always mocked."""

from collections import deque
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from html.parser import HTMLParser
from pathlib import Path
from queue import Empty, Queue
import base64
import re
import unittest
from threading import Event
from unittest.mock import call, patch

from gateway.connection_attempts import detect_connection_attempts
from gateway import receiver
from gateway.live_packet_capture import LivePacketCapture
from gateway.rules import ScapyFlowBaselineThresholds
from gateway.port_observe import PortObservationError
from gateway.link_stats import CounterReading
from gateway.serial_manager import SerialManagerError


class ImmediateThread:
    def __init__(self, *, target, args, daemon, name):
        self.target = target
        self.args = args
        self.daemon = daemon
        self.name = name

    def start(self):
        self.target(*self.args)


class DeferredThread(ImmediateThread):
    def start(self):
        pass

    def run(self):
        self.target(*self.args)


class FakeProcessCounter:
    def __init__(self):
        self.value = 0


class InlineProcess:
    def __init__(self, *, target, args, **_kwargs):
        self.target = target
        self.args = args
        self.exitcode = None
        self.alive = False

    def start(self):
        self.alive = True
        self.target(*self.args)
        self.alive = False
        self.exitcode = 0

    def is_alive(self):
        return self.alive

    def join(self, timeout=None):
        return None

    def terminate(self):
        self.alive = False
        self.exitcode = -15

    def kill(self):
        self.terminate()


class InlineProcessContext:
    def __init__(self):
        self.counter = None

    def Queue(self):
        return Queue()

    def RawValue(self, _kind, initial):
        self.counter = FakeProcessCounter()
        self.counter.value = initial
        return self.counter

    def Event(self):
        return Event()

    def Process(self, **kwargs):
        self.process = InlineProcess(**kwargs)
        return self.process


class HangingProcess(InlineProcess):
    def start(self):
        self.alive = True
        self.args[-1].set()

    def terminate(self):
        self.alive = False
        self.exitcode = -15


class HangingProcessContext(InlineProcessContext):
    def Process(self, **kwargs):
        self.process = HangingProcess(**kwargs)
        return self.process


class DashboardMarkupParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = []
        self.navigation = []
        self.in_navigation = 0
        self.sections = []

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if "id" in attributes:
            self.ids.append(attributes["id"])
        if tag == "section":
            self.sections.append(attributes.get("id"))
        if tag == "nav":
            self.in_navigation += 1
        if self.in_navigation and tag == "a" and attributes.get("href", "").startswith("#"):
            self.navigation.append(attributes["href"][1:])

    def handle_endtag(self, tag):
        if tag == "nav" and self.in_navigation:
            self.in_navigation -= 1


def _verified_identity(device_id, mac):
    return {
        "device_id": device_id,
        "status": "verified",
        "mac_address": mac,
    }


def packet(index, *, port=80, timestamp=None, capture_index=0, source=None):
    timestamp = timestamp or f"12:00:{capture_index:02d}.{index + 1:06d}"
    return {
        "timestamp": timestamp,
        "timestamp_source": "pktmon",
        "transport": "TCP",
        "source_ip": "192.0.2.10",
        "source_port": 51000 + index,
        "destination_ip": "192.0.2.1",
        "destination_port": port,
        "source_mac": "02:45:53:50:31:01",
        "destination_mac": "02:00:00:00:00:01",
        "tcp_flags": ["SYN"],
        "pkt_group_id": index + 1,
        "pkt_number": index + 1,
        "appearance": 0,
        "classification": {
            "classification": "EXPECTED",
            "source_identity": _verified_identity(
                "esp32-1",
                "02:45:53:50:31:01",
            ),
            "destination_identity": _verified_identity(
                "gateway-ethernet",
                "02:00:00:00:00:01",
            ),
            "explanation": "Verified source and destination inventory match.",
        },
        **(source or {}),
    }


def traffic_rules(*, anomaly=False, unavailable=False):
    rows = []
    for name, metric, threshold in (
        ("traffic_flood", "packets_per_second", 100.0),
        ("traffic_volume_spike", "bytes_per_second", 10000.0),
    ):
        rows.append(
            {
                "rule_name": name,
                "measured_value": None if unavailable else (
                    threshold * 2 if anomaly else threshold / 2
                ),
                "threshold": threshold,
                "metric": metric,
                "suspicious": anomaly and not unavailable,
                "explanation": (
                    "Counter measurement unavailable."
                    if unavailable
                    else "Measured from Test Ethernet Adapter counters."
                ),
            }
        )
    return rows


def observation_window(
    run_id,
    index,
    records,
    *,
    baseline_available=True,
    counter_reset=False,
    traffic_anomaly=False,
):
    capture_id = f"{run_id}-window-{index}"
    observations = []
    detector_records = deepcopy(records)
    for detector_record in detector_records:
        detector_record["capture_id"] = capture_id
    for record in detector_records:
        observation = deepcopy(record)
        observation.pop("timestamp_source", None)
        observations.append(observation)
    measurement = {
        "status": "counter_reset" if counter_reset else "measured",
        "measurement_source": "windows_ethernet_counters",
        "counter_reset": counter_reset,
        "elapsed_seconds": 3.0,
        "packets_per_second": 10.0,
        "bytes_per_second": 1000.0,
        "received_packets_per_second": 7.0,
        "transmitted_packets_per_second": 3.0,
        "received_bytes_per_second": 700.0,
        "transmitted_bytes_per_second": 300.0,
        "received_packets": 21,
        "transmitted_packets": 9,
        "received_bytes": 2100,
        "transmitted_bytes": 900,
        "reason": "Test Ethernet Adapter counters reset." if counter_reset else None,
    }
    return {
        "capture_id": capture_id,
        "window_index": index,
        "timestamp_utc": f"2026-11-12T12:00:{index:02d}Z",
        "traffic_measurement": measurement,
        "traffic_rule_analysis": {
            "baseline_status": "available" if baseline_available else "unavailable",
            "baseline_error": None if baseline_available else "baseline is missing",
            "results": traffic_rules(
                anomaly=traffic_anomaly,
                unavailable=counter_reset or not baseline_available,
            ),
        },
        "flow_traffic_measurement": {
            "measurement_source": "scapy_npcap_packet_records",
            "status": "measured",
            "capture_completeness": "local_event_sequence_observed",
            "baseline_eligible": True,
            "interface": {
                "name": "Test Ethernet Adapter", "description": "Synthetic Ethernet Adapter",
                "index": 42, "ip": "192.0.2.1", "mac": "02:00:00:00:00:01",
            },
            "packets": 1000 if traffic_anomaly else 50,
            "bytes": 100000 if traffic_anomaly else 5000,
            "elapsed_seconds": 5.0,
            "packets_per_second": 200.0 if traffic_anomaly else 10.0,
            "bytes_per_second": 20000.0 if traffic_anomaly else 1000.0,
            "event_count": 1000 if traffic_anomaly else 50,
            "event_ids": list(range(1, (1000 if traffic_anomaly else 50) + 1)),
            "excluded_expected_esp32_receiver_packet_count": 0,
            "configured_esp32_source_ip_mismatch_count": 0,
            "incomplete_reasons": [],
        },
        "capture_window": {
            "event_sequence_complete": True,
            "missing_event_count": 0,
            "capture_status": {"status": "available"},
        },
        "flow_traffic_rule_analysis": {
            "baseline_status": "available" if baseline_available else "unavailable",
            "baseline_error": None if baseline_available else "flow baseline is missing",
            "status": "unevaluated" if counter_reset or not baseline_available else "evaluated",
            "evidence_status": "event_sequence_observed" if baseline_available and not counter_reset else "incomplete_or_unknown",
            "measurement_status": "measured" if baseline_available and not counter_reset else "incomplete",
            "evidence_scope": {
                "name": "Test Ethernet Adapter", "description": "Synthetic Ethernet Adapter",
                "index": 42, "ip": "192.0.2.1", "mac": "02:00:00:00:00:01",
            },
            "results": traffic_rules(
                anomaly=traffic_anomaly,
                unavailable=counter_reset or not baseline_available,
            ),
        },
        "observations": observations,
        "_detector_input_records": detector_records,
    }


def start_payload(**overrides):
    payload = {
        "window_seconds": 5,
        "ethernet2_confirmed": True,
    }
    payload.update(overrides)
    return payload


class ReceiverApiTests(unittest.TestCase):
    def test_safe_esp32_target_uses_configured_network_and_laptop_address(self):
        from ipaddress import ip_network

        with (
            patch.object(receiver, "NETWORK", ip_network("10.20.30.0/24")),
            patch.object(receiver, "LAPTOP_IP", "10.20.30.1"),
        ):
            self.assertTrue(receiver._is_safe_esp32_target_ip("10.20.30.42"))
            self.assertFalse(receiver._is_safe_esp32_target_ip("10.20.30.1"))
            self.assertFalse(receiver._is_safe_esp32_target_ip("10.20.30.255"))
            self.assertFalse(receiver._is_safe_esp32_target_ip("10.20.31.42"))

    def setUp(self):
        from gateway.device_inventory import DeviceInventory, ESP32_IP

        receiver._DEVICE_INVENTORY = DeviceInventory()
        receiver._DEVICE_INVENTORY.observe_esp32_telemetry_window(
            ESP32_IP, [101], "test-seed-1",
        )
        receiver._DEVICE_INVENTORY.observe_esp32_telemetry_window(
            ESP32_IP, [102], "test-seed-2",
        )
        receiver._LIVE_PACKET_CAPTURE = LivePacketCapture()
        self.live_start_patch = patch.object(
            receiver._LIVE_PACKET_CAPTURE, "start", return_value={"status": "starting"}
        )
        self.live_stop_patch = patch.object(receiver._LIVE_PACKET_CAPTURE, "stop")
        self.live_start_patch.start()
        self.live_stop_patch.start()
        self.addCleanup(self.live_start_patch.stop)
        self.addCleanup(self.live_stop_patch.stop)
        self.flow_baseline_patch = patch(
            "gateway.receiver.load_scapy_flow_baseline_thresholds",
            return_value=ScapyFlowBaselineThresholds(
                100.0, 10000.0, 24, 0.95, 2.0,
                ("Test Ethernet Adapter", "Synthetic Ethernet Adapter", 42,
                 "192.0.2.1", "02:00:00:00:00:01"),
            ),
        )
        self.flow_baseline_patch.start()
        self.addCleanup(self.flow_baseline_patch.stop)
        with receiver._STATE_LOCK:
            receiver._STATE["telemetry"] = None
            receiver._STATE["monitoring"] = {
                "status": "not_started",
                "session_id": None,
                "component_id": None,
                "window_seconds": None,
                "started_at": None,
                "stopped_at": None,
                "updated_at": None,
                "last_successful_update": None,
                "error": None,
                "current_window": None,
                "window_count": 0,
                "windows": [],
                "port_scan_analysis": None,
                "connection_attempt_analysis": None,
                "risk_assessment": None,
                "current_risk_assessment": None,
                "evidence_record_count": 0,
                "discarded_evidence_record_count": 0,
            }
            receiver._MONITOR_STOP_EVENT = None
            receiver._MONITOR_THREAD = None
            receiver._MONITOR_ACTIVE = False
            receiver._BACKEND_SERVICES_STARTED = False
        with receiver._SCAPY_BASELINE_LOCK:
            receiver._SCAPY_BASELINE_STATUS.update({
                "status": "idle",
                "started_at": None,
                "completed_at": None,
                "valid_samples": 0,
                "error_reason": None,
            })
            receiver._SCAPY_BASELINE_THREAD = None
        with receiver._TRAFFIC_DEMO_LOCK:
            receiver._TRAFFIC_DEMO_STATE.update({
                "status": "idle",
                "button": None,
                "started_at": None,
                "completed_at": None,
                "packets_sent": 0,
                "transmission_status": "not_started",
                "unknown_in_flight_packet": False,
                "reason": None,
                "indicator_write_status": "not_sent",
                "indicator_error": None,
                "detection_status": "awaiting_monitoring",
                "detection_results": [],
                "indicator_command_id": None,
                "hardware_acknowledged": False,
                "indicator_acknowledgments": [],
                "ignored_button_count": 0,
            })
        with receiver._INDICATOR_LOCK:
            if receiver._BUZZER_TIMER is not None:
                receiver._BUZZER_TIMER.cancel()
            receiver._BUZZER_TIMER = None
            receiver._BUZZER_PULSE_ID = 0
            receiver._LAST_INDICATOR_STATE = None
            receiver._LATEST_INDICATOR_STATE = None
            receiver._ACTIVE_RED_RULES.clear()
            receiver._RED_DEMO_LATCHES.clear()
        with receiver._SECURITY_ALERT_LOCK:
            receiver._SECURITY_ALERT_HISTORY.clear()
            receiver._ACTIVE_SECURITY_ALERT_RULES.clear()
        self.client = receiver.app.test_client()
        basic_credentials = base64.b64encode(
            f"gateway:{receiver.GATEWAY_AUTH_TOKEN}".encode("utf-8")
        ).decode("ascii")
        self.client.environ_base["HTTP_AUTHORIZATION"] = (
            f"Basic {basic_credentials}"
        )

    def test_dashboard_and_control_routes_require_operator_authentication(self):
        unauthenticated = receiver.app.test_client()
        for method, path, kwargs in (
            (unauthenticated.get, "/", {}),
            (unauthenticated.get, "/api/dashboard", {}),
            (
                unauthenticated.post,
                "/api/monitoring/start",
                {"json": {"window_seconds": 5}},
            ),
        ):
            with self.subTest(path=path):
                response = method(path, **kwargs)
                self.assertEqual(response.status_code, 401)
                self.assertIn("Basic", response.headers["WWW-Authenticate"])

        self.assertEqual(
            self.client.get("/api/dashboard").status_code,
            200,
        )

    def test_telemetry_requires_its_own_bearer_token(self):
        unauthenticated = receiver.app.test_client()
        self.assertEqual(
            unauthenticated.post("/data", json={"device": "ESP32-1"}).status_code,
            401,
        )

        admin_header = self.client.environ_base["HTTP_AUTHORIZATION"]
        admin_response = receiver.app.test_client().post(
            "/data",
            json={"device": "ESP32-1"},
            headers={"Authorization": admin_header},
        )
        self.assertEqual(admin_response.status_code, 401)

    def test_scapy_baseline_endpoints_reject_non_loopback_requests(self):
        for method, path in (
            (self.client.post, "/api/baseline/scapy-flow/collect"),
            (self.client.get, "/api/baseline/scapy-flow/status"),
        ):
            with self.subTest(path=path):
                response = method(
                    path,
                    environ_base={"REMOTE_ADDR": "192.0.2.20"},
                )
                self.assertEqual(response.status_code, 403)
                self.assertEqual(
                    response.get_json()["error"],
                    "this endpoint is restricted to localhost",
                )

    def test_scapy_baseline_collection_uses_existing_service_and_completes(self):
        provider = object()
        with (
            patch("gateway.receiver.Thread", DeferredThread),
            patch.object(
                receiver._LIVE_PACKET_CAPTURE,
                "start",
                return_value={"status": "available"},
            ) as capture_start,
            patch(
                "gateway.receiver.scapy_baseline_window_provider",
                return_value=provider,
            ) as provider_factory,
            patch(
                "gateway.receiver.collect_scapy_flow_baseline",
                return_value=20,
            ) as collector,
        ):
            response = self.client.post("/api/baseline/scapy-flow/collect")
            self.assertEqual(response.status_code, 202)
            self.assertEqual(response.get_json()["duration_seconds"], 100)
            self.assertEqual(response.get_json()["window_seconds"], 5)
            self.assertEqual(response.get_json()["minimum_valid_samples"], 20)
            receiver._SCAPY_BASELINE_THREAD.run()

        capture_start.assert_called_once_with()
        provider_factory.assert_called_once()
        self.assertIs(provider_factory.call_args.args[0], receiver._LIVE_PACKET_CAPTURE)
        self.assertIs(
            provider_factory.call_args.kwargs["policy"].inventory,
            receiver._DEVICE_INVENTORY,
        )
        collector.assert_called_once_with(
            duration_seconds=100,
            interval_seconds=5,
            output_path=receiver.DEFAULT_SCAPY_FLOW_BASELINE_PATH,
            window_provider=provider,
        )
        status = self.client.get("/api/baseline/scapy-flow/status")
        self.assertEqual(status.status_code, 200)
        self.assertEqual(status.get_json()["status"], "successful")
        self.assertEqual(status.get_json()["valid_samples"], 20)

    def test_scapy_baseline_collection_rejects_duplicate_and_reports_failure(self):
        with (
            patch("gateway.receiver.Thread", DeferredThread),
            patch.object(
                receiver._LIVE_PACKET_CAPTURE,
                "start",
                return_value={"status": "available"},
            ),
            patch(
                "gateway.receiver.scapy_baseline_window_provider",
                return_value=lambda _seconds: None,
            ),
            patch(
                "gateway.receiver.collect_scapy_flow_baseline",
                side_effect=ValueError("window evidence was incomplete"),
            ),
        ):
            started = self.client.post("/api/baseline/scapy-flow/collect")
            duplicate = self.client.post("/api/baseline/scapy-flow/collect")
            self.assertEqual(started.status_code, 202)
            self.assertEqual(duplicate.status_code, 409)
            receiver._SCAPY_BASELINE_THREAD.run()

        status = self.client.get("/api/baseline/scapy-flow/status").get_json()
        self.assertEqual(status["status"], "failed")
        self.assertEqual(status["error_reason"], "window evidence was incomplete")

    def _run_schedule(self, packets_by_window, *, before_window=None):
        calls = []

        def fake_observe(
            component_id,
            duration_seconds,
            interval_seconds,
            *,
            sleep,
            run_id,
            window_index_start,
            include_detector_records,
        ):
            self.assertIsNone(component_id)
            self.assertEqual(duration_seconds, 5.0)
            self.assertEqual(interval_seconds, 5.0)
            self.assertTrue(callable(sleep))
            self.assertTrue(include_detector_records)
            index = window_index_start
            if before_window is not None:
                before_window(index)
            records = packets_by_window[index]
            result = observation_window(run_id, index, records)
            calls.append(result)
            if index == len(packets_by_window) - 1:
                receiver._MONITOR_STOP_EVENT.set()
            return [result]

        return calls, fake_observe

    def test_dashboard_and_telemetry_are_explicitly_unavailable_initially(self):
        payload = self.client.get("/api/dashboard").get_json()
        self.assertEqual(payload["gateway"]["status"], "online")
        self.assertEqual(payload["telemetry"]["status"], "unavailable")
        self.assertIsNone(payload["telemetry"]["data"])
        self.assertEqual(payload["monitoring"]["data_status"], "unavailable")
        self.assertIsNone(payload["monitoring"]["risk_assessment"])
        self.assertEqual(payload["monitoring"]["status"], "not_started")
        self.assertEqual(
            payload["esp32_2"]["connection_status"],
            "disconnected",
        )
        self.assertEqual(
            payload["network_inventory"]["source"],
            "verified_ethernet2_observations",
        )
        self.assertEqual(payload["network_inventory"]["device_count"], 0)
        self.assertEqual(payload["network_inventory"]["devices"], [])
        self.assertEqual(payload["security_alerts"], [])
        self.assertEqual(payload["monitoring"]["live_traffic_samples"], [])
        self.assertEqual(payload["monitoring"]["live_packet_events"], [])
        self.assertEqual(payload["monitoring"]["live_packet_event_count"], 0)
        self.assertEqual(
            payload["monitoring"]["live_packet_capture_status"]["status"],
            "stopped",
        )
        self.assertIsNone(payload["monitoring"]["pktmon_logical_packet_count"])

    def test_dashboard_api_exposes_live_packet_events_separately(self):
        packet = type("Packet", (), {
            "time": 1_800_000_000.25,
            "__bytes__": lambda _self: b"actual packet bytes",
            "getlayer": lambda _self, name: {
                "Ether": type("Ether", (), {
                    "src": "02:00:00:00:00:01",
                    "dst": "02:45:53:50:31:01",
                })(),
                "IP": type("IP", (), {
                    "src": "192.0.2.1",
                    "dst": "192.0.2.10",
                    "proto": 6,
                })(),
                "TCP": type("TCP", (), {"sport": 5000, "dport": 45000})(),
            }.get(name),
        })()
        receiver._LIVE_PACKET_CAPTURE.ingest_packet(packet)

        monitoring = self.client.get("/api/dashboard").get_json()["monitoring"]
        self.assertEqual(len(monitoring["live_packet_events"]), 1)
        self.assertEqual(
            monitoring["live_packet_events"][0]["capture_source"],
            "scapy_npcap_ethernet2",
        )
        self.assertEqual(
            monitoring["live_packet_events"][0]["source_ip"], "192.0.2.1"
        )
        self.assertEqual(monitoring["live_packet_event_count"], 1)
        self.assertNotIn("classification", monitoring["live_packet_events"][0])

    def test_dashboard_navigation_targets_are_distinct_and_all_exist(self):
        page = self.client.get("/").get_data(as_text=True)
        parser = DashboardMarkupParser()
        parser.feed(page)
        self.assertEqual(len(parser.ids), len(set(parser.ids)), "dashboard IDs must be unique")
        self.assertEqual(
            parser.sections,
            [
                "security-overview",
                "network-traffic",
                "latest-finding",
                "connected-devices",
                "attack-statistics",
                "system-components",
                "security-activity",
                "settings",
                "system-status",
            ],
        )
        self.assertEqual(
            parser.navigation,
            [
                "security-overview",
                "network-traffic",
                "security-activity",
                "attack-statistics",
                "settings",
            ],
        )
        self.assertTrue(set(parser.navigation).issubset(set(parser.ids)))
        self.assertIn('id="traffic-chart"', page)
        self.assertIn('id="security-alerts"', page)
        self.assertIn('id="traffic-demo-activity"', page)

    def test_theme_is_consolidated_and_sidebar_note_is_absent(self):
        root = Path(__file__).resolve().parents[1]
        stylesheet = root.joinpath("static", "dashboard.css").read_text(encoding="utf-8")
        self.assertEqual(len(re.findall(r"(?m)^:root\s*\{", stylesheet)), 1)
        for color in (
            "#071329", "#08172E", "#102344", "#132B4D", "#1E3A5F",
            "#38BDF8", "#55C9FF", "#F59E0B", "#22C55E", "#EF4444",
            "#F8FAFC", "#9BB4D2", "#7187A6",
        ):
            self.assertIn(color.lower(), stylesheet.lower())
        for relative in ("templates/index.html", "static/dashboard.css", "static/dashboard.js"):
            content = root.joinpath(relative).read_text(encoding="utf-8")
            self.assertNotIn("PASSIVE MONITORING", content)
            self.assertNotIn("No IP blocking is performed.", content)

    def test_pktmon_failure_does_not_stop_or_start_visualization_capture(self):
        with (
            patch("gateway.receiver.observe_scapy_window", side_effect=PortObservationError("PktMon denied")),
            patch("gateway.receiver.Thread", ImmediateThread),
        ):
            response = self.client.post(
                "/api/monitoring/start",
                json=start_payload(),
            )

        self.assertEqual(response.status_code, 202)
        state = self.client.get("/api/dashboard").get_json()["monitoring"]
        self.assertEqual(state["status"], "failed")
        self.assertEqual(state["reason"], "PktMon denied")
        receiver._LIVE_PACKET_CAPTURE.start.assert_not_called()
        receiver._LIVE_PACKET_CAPTURE.stop.assert_not_called()

    def test_live_adapter_samples_are_bounded_and_remain_diagnostic(self):
        with receiver._STATE_LOCK:
            receiver._STATE["monitoring"].update({
                "session_id": "live-session",
                "live_traffic_samples": [],
            })
        for index in range(receiver.MAX_LIVE_TRAFFIC_SAMPLES + 2):
            receiver._publish_live_traffic_sample(
                "live-session",
                {
                    "status": "measured",
                    "sampled_at": f"2026-01-01T00:00:{index:02d}Z",
                    "packets_per_second": float(index),
                    "scope": "adapter_wide_unattributed_diagnostic",
                },
                None,
            )
        monitoring = self.client.get("/api/dashboard").get_json()["monitoring"]
        self.assertEqual(
            len(monitoring["live_traffic_samples"]),
            receiver.MAX_LIVE_TRAFFIC_SAMPLES,
        )
        self.assertEqual(
            monitoring["live_traffic_samples"][-1]["scope"],
            "adapter_wide_unattributed_diagnostic",
        )

    def test_live_sampler_publishes_real_counter_deltas_not_zero_fallbacks(self):
        with receiver._STATE_LOCK:
            receiver._STATE["monitoring"].update({
                "session_id": "sample-session",
                "live_traffic_samples": [],
            })
        done = Event()
        readings = iter((
            CounterReading(10, 20, 100, 200, 1.0),
            CounterReading(13, 22, 110, 220, 3.0),
        ))

        def read_counters():
            reading = next(readings)
            if reading.monotonic_seconds == 3.0:
                done.set()
            return reading

        with (
            patch.object(receiver, "read_ethernet2_counters", side_effect=read_counters),
            patch.object(receiver, "LIVE_TRAFFIC_SAMPLE_INTERVAL_SECONDS", 0.001),
        ):
            receiver._collect_live_traffic_samples(
                "sample-session", 4, done, Event()
            )

        samples = receiver._STATE["monitoring"]["live_traffic_samples"]
        self.assertEqual(len(samples), 1)
        self.assertEqual(samples[0]["packet_delta"], 5)
        self.assertEqual(samples[0]["packets_per_second"], 2.5)
        self.assertEqual(samples[0]["bytes_per_second"], 15.0)
        self.assertEqual(
            samples[0]["scope"],
            "adapter_wide_unattributed_diagnostic",
        )

    def test_dashboard_preserves_legacy_pktmon_count_field_as_unavailable(self):
        with receiver._STATE_LOCK:
            receiver._STATE["monitoring"].update({
                "windows": [
                    {"pktmon_event_evidence": {"logical_unique_packet_count": 4}},
                    {"pktmon_event_evidence": {"logical_unique_packet_count": 3}},
                ],
                "window_count": 2,
            })
        monitoring = self.client.get("/api/dashboard").get_json()["monitoring"]
        self.assertIsNone(monitoring["pktmon_logical_packet_count"])

    def test_esp32_2_serial_api_requires_operator_connect_and_reports_status(self):
        with patch.object(
            receiver._ESP32_2_SERIAL_MANAGER,
            "connect",
        ) as connect:
            response = self.client.post(
                "/api/esp32-2/connect",
                json={"port": "COM7"},
            )
        self.assertEqual(response.status_code, 202)
        connect.assert_called_once_with("COM7")

        status = {
            "device": "ESP32-2",
            "protocol_version": 1,
            "connection_status": "connected",
            "port": "COM7",
            "last_heartbeat": "2026-11-12T12:00:00Z",
            "last_message_at": "2026-11-12T12:00:00Z",
            "last_error": None,
            "last_malformed_message": None,
            "last_command_ack": None,
            "malformed_message_count": 0,
            "button_events": [],
        }
        with patch.object(
            receiver._ESP32_2_SERIAL_MANAGER,
            "snapshot",
            return_value=status,
        ):
            payload = self.client.get("/api/dashboard").get_json()
        self.assertEqual(payload["esp32_2"], status)

        with patch.object(
            receiver._ESP32_2_SERIAL_MANAGER,
            "disconnect",
        ) as disconnect:
            response = self.client.post("/api/esp32-2/disconnect")
        self.assertEqual(response.status_code, 200)
        disconnect.assert_called_once_with()

    def test_esp32_2_serial_connect_rejects_missing_port_without_opening(self):
        with patch.object(
            receiver._ESP32_2_SERIAL_MANAGER,
            "_open_serial",
        ) as open_serial:
            response = self.client.post("/api/esp32-2/connect", json={})
        self.assertEqual(response.status_code, 400)
        open_serial.assert_not_called()

    def test_esp32_2_indicator_api_sends_valid_boolean_command(self):
        indicators = {
            "red": True,
            "yellow": False,
            "green": True,
            "buzzer": False,
        }
        with patch.object(
            receiver._ESP32_2_SERIAL_MANAGER,
            "send_indicators",
            return_value="command-123",
        ) as send_indicators:
            response = self.client.post(
                "/api/esp32-2/indicators",
                json=indicators,
            )

        self.assertEqual(response.status_code, 200)
        result = response.get_json()
        self.assertEqual(result["status"], "sent")
        self.assertEqual(result["command_id"], "command-123")
        self.assertTrue(result["serial_write_completed"])
        self.assertFalse(result["hardware_acknowledged"])
        self.assertIn("not acknowledged", result["message"])
        send_indicators.assert_called_once_with(**indicators)

    def test_manual_buzzer_on_schedules_automatic_off_with_same_led_state(self):
        timers = []

        class FakeTimer:
            def __init__(self, delay, function, args):
                self.delay = delay
                self.function = function
                self.args = args
                self.cancelled = False
                timers.append(self)

            def start(self):
                return None

            def cancel(self):
                self.cancelled = True

        payload = {"red": True, "yellow": False, "green": False, "buzzer": True}
        with patch.object(
            receiver._ESP32_2_SERIAL_MANAGER,
            "send_indicators",
            side_effect=["manual-on", "automatic-off"],
        ) as send, patch("gateway.receiver.Timer", FakeTimer):
            response = self.client.post("/api/esp32-2/indicators", json=payload)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(len(timers), 1)
            self.assertEqual(timers[0].delay, receiver.TRAFFIC_DEMO_BUZZER_PULSE_SECONDS)
            timers[0].function(*timers[0].args)

        self.assertEqual(send.call_args_list[0].kwargs, payload)
        self.assertEqual(send.call_args_list[1].kwargs, {
            "red": True, "yellow": False, "green": False, "buzzer": False,
        })

    def test_manual_buzzer_on_replaces_timer_and_stale_timer_cannot_change_leds(self):
        timers = []

        class FakeTimer:
            def __init__(self, delay, function, args):
                self.delay = delay
                self.function = function
                self.args = args
                self.cancelled = False
                timers.append(self)

            def start(self):
                return None

            def cancel(self):
                self.cancelled = True

        first = {"red": True, "yellow": False, "green": False, "buzzer": True}
        second = {"red": False, "yellow": False, "green": True, "buzzer": True}
        with patch.object(
            receiver._ESP32_2_SERIAL_MANAGER,
            "send_indicators",
            side_effect=["first-on", "second-on", "off"],
        ) as send, patch("gateway.receiver.Timer", FakeTimer):
            self.client.post("/api/esp32-2/indicators", json=first)
            old_timer = timers[-1]
            self.client.post("/api/esp32-2/indicators", json=second)
            new_timer = timers[-1]
            self.assertTrue(old_timer.cancelled)
            old_timer.function(*old_timer.args)
            self.assertEqual(send.call_count, 2)
            new_timer.function(*new_timer.args)

        self.assertEqual(send.call_count, 3)
        self.assertEqual(send.call_args.kwargs, {
            "red": False, "yellow": False, "green": True, "buzzer": False,
        })

    def test_manual_off_and_reconnect_do_not_cancel_pending_buzzer_off(self):
        timers = []

        class FakeTimer:
            def __init__(self, delay, function, args):
                self.delay = delay
                self.function = function
                self.args = args
                self.cancelled = False
                timers.append(self)

            def start(self):
                return None

            def cancel(self):
                self.cancelled = True

        on = {"red": True, "yellow": False, "green": False, "buzzer": True}
        off = {"red": False, "yellow": False, "green": True, "buzzer": False}
        with patch.object(
            receiver._ESP32_2_SERIAL_MANAGER,
            "send_indicators",
            side_effect=["on", "off", "deadline-off"],
        ) as send, patch.object(
            receiver._ESP32_2_SERIAL_MANAGER,
            "connect",
        ), patch("gateway.receiver.Timer", FakeTimer):
            self.client.post("/api/esp32-2/indicators", json=on)
            pending_timer = timers[-1]
            pulse_id = receiver._BUZZER_PULSE_ID
            response = self.client.post("/api/esp32-2/connect", json={"port": "COM4"})
            self.assertEqual(response.status_code, 202)
            self.assertFalse(pending_timer.cancelled)
            self.assertEqual(receiver._BUZZER_PULSE_ID, pulse_id)
            self.client.post("/api/esp32-2/indicators", json=off)
            self.assertFalse(pending_timer.cancelled)
            pending_timer.function(*pending_timer.args)

        self.assertEqual(send.call_args_list[-1].kwargs, off)

    def test_buzzer_off_retries_after_bridge_disconnect_until_reconnected(self):
        timers = []

        class FakeTimer:
            def __init__(self, delay, function, args):
                self.delay = delay
                self.function = function
                self.args = args
                self.cancelled = False
                timers.append(self)

            def start(self):
                return None

            def cancel(self):
                self.cancelled = True

        command = {"red": True, "yellow": False, "green": False, "buzzer": True}
        with patch.object(
            receiver._ESP32_2_SERIAL_MANAGER,
            "send_indicators",
            side_effect=["on", SerialManagerError("TCP bridge disconnected"), "off-after-reconnect"],
        ) as send, patch("gateway.receiver.Timer", FakeTimer):
            self.client.post("/api/esp32-2/indicators", json=command)
            first_timer = timers[-1]
            first_timer.function(*first_timer.args)
            retry_timer = timers[-1]
            self.assertIsNot(retry_timer, first_timer)
            self.assertEqual(retry_timer.delay, receiver.BUZZER_OFF_RETRY_SECONDS)
            retry_timer.function(*retry_timer.args)

        self.assertEqual(send.call_count, 3)
        self.assertEqual(send.call_args.kwargs, {
            "red": True, "yellow": False, "green": False, "buzzer": False,
        })

    def test_indicator_status_changes_only_for_matching_hardware_ack(self):
        with receiver._TRAFFIC_DEMO_LOCK:
            receiver._TRAFFIC_DEMO_STATE.update({
                "indicator_write_status": "write_completed_ack_pending",
                "indicator_error": None,
                "indicator_command_id": "expected-command",
                "hardware_acknowledged": False,
            })

        receiver._on_esp32_2_command_ack({"command_id": "older-command"})
        with receiver._TRAFFIC_DEMO_LOCK:
            self.assertFalse(receiver._TRAFFIC_DEMO_STATE["hardware_acknowledged"])
            self.assertEqual(
                receiver._TRAFFIC_DEMO_STATE["indicator_write_status"],
                "write_completed_ack_pending",
            )
            self.assertEqual(
                receiver._TRAFFIC_DEMO_STATE["indicator_acknowledgments"],
                [{"command_id": "older-command"}],
            )

        receiver._on_esp32_2_command_ack({"command_id": "expected-command"})
        with receiver._TRAFFIC_DEMO_LOCK:
            self.assertTrue(receiver._TRAFFIC_DEMO_STATE["hardware_acknowledged"])
            self.assertEqual(
                receiver._TRAFFIC_DEMO_STATE["indicator_write_status"],
                "hardware_acknowledged",
            )
            self.assertEqual(
                [ack["command_id"] for ack in receiver._TRAFFIC_DEMO_STATE["indicator_acknowledgments"]],
                ["older-command", "expected-command"],
            )

    def test_esp32_2_indicator_api_rejects_missing_and_invalid_fields(self):
        valid = {
            "red": True,
            "yellow": False,
            "green": False,
            "buzzer": True,
        }
        missing_field = {
            "red": True,
            "yellow": False,
            "green": False,
        }
        invalid_boolean = dict(valid, red=1)
        unknown_field = dict(valid, relay=True)

        for payload in (missing_field, invalid_boolean, unknown_field, []):
            with self.subTest(payload=payload):
                with patch.object(
                    receiver._ESP32_2_SERIAL_MANAGER,
                    "send_indicators",
                ) as send_indicators:
                    response = self.client.post(
                        "/api/esp32-2/indicators",
                        json=payload,
                    )

                self.assertEqual(response.status_code, 400)
                send_indicators.assert_not_called()

    def test_esp32_2_indicator_api_reports_serial_failures(self):
        indicators = {
            "red": False,
            "yellow": False,
            "green": False,
            "buzzer": False,
        }

        for error_message in ("connection is not active", "USB write failed"):
            with self.subTest(error_message=error_message):
                with patch.object(
                    receiver._ESP32_2_SERIAL_MANAGER,
                    "send_indicators",
                    side_effect=SerialManagerError(error_message),
                ):
                    response = self.client.post(
                        "/api/esp32-2/indicators",
                        json=indicators,
                    )

                self.assertEqual(response.status_code, 503)
                self.assertIn(error_message, response.get_json()["error"])

    def test_button_scenario_plans_are_threshold_aware_and_bounded(self):
        thresholds = ScapyFlowBaselineThresholds(
            3.68, 221.91, 24, 0.95, 2.0,
            ("Test Ethernet Adapter", "Synthetic Ethernet Adapter", 42,
             "192.0.2.1", "02:00:00:00:00:01"),
        )
        flood, error = receiver._traffic_demo_plan(1, thresholds)
        self.assertIsNone(error)
        max_elapsed = 5.25
        margin = 1.20
        self.assertGreaterEqual(
            flood["packets_per_five_seconds"] / max_elapsed,
            3.68 * margin,
        )
        self.assertEqual(flood["payload_bytes"], 0)
        self.assertLess(flood["expected_byte_rate"], 221.91)
        volume, error = receiver._traffic_demo_plan(2, thresholds)
        self.assertIsNone(error)
        self.assertLess(
            (volume["packets_per_five_seconds"] + 1) / 5.0,
            3.68,
        )
        self.assertGreaterEqual(
            volume["packets_per_five_seconds"] * (
                42 + volume["payload_bytes"]
            ) / max_elapsed,
            221.91 * margin,
        )
        for plan in (flood, volume):
            self.assertEqual(plan["duration_seconds"], 10.0)
            self.assertLessEqual(plan["duration_seconds"], 10.0)
            self.assertLessEqual(plan["packet_count"], 100)
            self.assertLessEqual(plan["payload_bytes"], 1200)
            self.assertEqual(plan["destination_ip"], "192.0.2.10")
            self.assertEqual(plan["destination_port"], 65000)
            self.assertEqual(plan["interface_name"], "Test Ethernet Adapter")
            self.assertEqual(plan["rate_calculation_window_seconds"], 5.25)
            self.assertEqual(plan["threshold_margin"], 1.20)

        too_high = ScapyFlowBaselineThresholds(
            20.0, 10000.0, 24, 0.95, 2.0, thresholds.interface_identity,
        )
        plan, reason = receiver._traffic_demo_plan(1, too_high)
        self.assertIsNone(plan)
        self.assertIn("100 packets", reason)
        too_much_volume = ScapyFlowBaselineThresholds(
            3.68, 100000.0, 24, 0.95, 2.0, thresholds.interface_identity,
        )
        plan, reason = receiver._traffic_demo_plan(2, too_much_volume)
        self.assertIsNone(plan)
        self.assertIn("payload", reason)

    def test_demo_plan_requires_fresh_confirmed_dynamic_ip(self):
        thresholds = ScapyFlowBaselineThresholds(
            3.68, 221.91, 24, 0.95, 2.0,
            ("Test Ethernet Adapter", "Synthetic Ethernet Adapter", 42,
             "192.0.2.1", "02:00:00:00:00:01"),
        )
        from gateway.device_inventory import DeviceInventory

        receiver._DEVICE_INVENTORY = DeviceInventory()
        plan, reason = receiver._traffic_demo_plan(1, thresholds)
        self.assertIsNone(plan)
        self.assertIn("not confirmed", reason)

        receiver._DEVICE_INVENTORY.observe_esp32_telemetry_window(
            "192.0.2.228", [1], "capture-window-1",
        )
        receiver._DEVICE_INVENTORY.observe_esp32_telemetry_window(
            "192.0.2.228", [2], "capture-window-2",
        )
        plan, reason = receiver._traffic_demo_plan(1, thresholds)
        self.assertIsNone(reason)
        self.assertEqual(plan["destination_ip"], "192.0.2.228")

        receiver._DEVICE_INVENTORY._esp32_confirmed_at -= (
            receiver.OBSERVATION_STALE_SECONDS + 1
        )
        plan, reason = receiver._traffic_demo_plan(1, thresholds)
        self.assertIsNone(plan)
        self.assertIn("not confirmed", reason)

    def test_button_scenario_child_uses_only_ethernet2_and_fixed_packet_fields(self):
        thresholds = ScapyFlowBaselineThresholds(
            3.68, 221.91, 24, 0.95, 2.0,
            ("Test Ethernet Adapter", "Synthetic Ethernet Adapter", 42,
             "192.0.2.1", "02:00:00:00:00:01"),
        )
        plan, error = receiver._traffic_demo_plan(2, thresholds)
        self.assertIsNone(error)
        counter = FakeProcessCounter()
        progress = Queue()
        ready = Event()

        class FakeL2Socket:
            def __init__(self):
                self.sent = []
                self.closed = False

            def send(self, packet):
                self.sent.append(packet)
                return len(bytes(packet))

            def close(self):
                self.closed = True

        packet_socket = FakeL2Socket()
        with patch("scapy.all.conf.L2socket", return_value=packet_socket) as open_socket:
            with patch("gateway.receiver.time.sleep"):
                receiver._scapy_demo_process(
                    plan,
                    r"\Device\NPF_{00000000-0000-4000-8000-000000000001}",
                    progress,
                    counter,
                    ready,
                )
        open_socket.assert_called_once_with(
            iface=r"\Device\NPF_{00000000-0000-4000-8000-000000000001}"
        )
        self.assertTrue(ready.is_set())
        self.assertTrue(packet_socket.closed)
        self.assertEqual(len(packet_socket.sent), plan["packet_count"])
        self.assertEqual(counter.value, plan["packet_count"])
        for packet in packet_socket.sent:
            self.assertEqual(packet["IP"].src, "192.0.2.1")
            self.assertEqual(packet["IP"].dst, "192.0.2.10")
            self.assertEqual(packet["UDP"].dport, 65000)
            self.assertEqual(len(packet["Raw"].load), plan["payload_bytes"])

    def test_sender_rejects_plans_over_hard_packet_cap(self):
        plan = {
            "interface_name": "Test Ethernet Adapter",
            "destination_ip": "192.0.2.10",
            "destination_port": 65000,
            "packet_count": 101,
            "payload_bytes": 1,
            "duration_seconds": 10,
            "interval_seconds": 0.1,
        }
        with patch("gateway.receiver._run_scapy_demo_process") as run_process:
            result = receiver._send_scapy_demo_packets(
                plan,
                type("Interface", (), {"name": "Test Ethernet Adapter"})(),
            )
        self.assertEqual(result["status"], "unavailable")
        run_process.assert_not_called()

    def test_sender_passes_verified_npcap_name_to_process(self):
        thresholds = ScapyFlowBaselineThresholds(
            3.68, 221.91, 24, 0.95, 2.0,
            ("Test Ethernet Adapter", "Synthetic Ethernet Adapter", 42,
             "192.0.2.1", "02:00:00:00:00:01"),
        )
        plan, error = receiver._traffic_demo_plan(1, thresholds)
        self.assertIsNone(error)
        interface = type("Interface", (), {
            "name": "Test Ethernet Adapter",
            "network_name": r"\Device\NPF_{00000000-0000-4000-8000-000000000001}",
        })()
        expected_result = {"status": "completed"}

        with patch(
            "gateway.receiver._run_scapy_demo_process",
            return_value=expected_result,
        ) as run_process:
            result = receiver._send_scapy_demo_packets(plan, interface)

        self.assertIs(result, expected_result)
        run_process.assert_called_once_with(
            plan,
            r"\Device\NPF_{00000000-0000-4000-8000-000000000001}",
        )

    def test_sender_enforces_duration_payload_destination_and_interface_scope(self):
        thresholds = ScapyFlowBaselineThresholds(
            3.68, 221.91, 24, 0.95, 2.0,
            ("Test Ethernet Adapter", "Synthetic Ethernet Adapter", 42,
             "192.0.2.1", "02:00:00:00:00:01"),
        )
        base, error = receiver._traffic_demo_plan(2, thresholds)
        self.assertIsNone(error)
        interface = type("Interface", (), {"name": "Test Ethernet Adapter"})()
        for key, value in (
            ("duration_seconds", 10.01),
            ("payload_bytes", 1201),
            ("destination_ip", "192.0.2.99"),
            ("destination_port", 65001),
            ("interface_name", "Wi-Fi"),
            ("interval_seconds", 1.0),
        ):
            with self.subTest(key=key):
                with patch("gateway.receiver._run_scapy_demo_process") as run_process:
                    plan = dict(base, **{key: value})
                    result = receiver._send_scapy_demo_packets(plan, interface)
                self.assertEqual(result["status"], "unavailable")
                run_process.assert_not_called()

    def test_sender_process_timeout_terminates_and_reports_confirmed_progress(self):
        thresholds = ScapyFlowBaselineThresholds(
            3.68, 221.91, 24, 0.95, 2.0,
            ("Test Ethernet Adapter", "Synthetic Ethernet Adapter", 42,
             "192.0.2.1", "02:00:00:00:00:01"),
        )
        plan, error = receiver._traffic_demo_plan(1, thresholds)
        self.assertIsNone(error)
        context = HangingProcessContext()
        clock = [0.0]

        def sleep(seconds):
            clock[0] += seconds
            if clock[0] >= 0.1:
                context.counter.value = 2

        result = receiver._run_scapy_demo_process(
            plan,
            "Test Ethernet Adapter",
            process_context=context,
            monotonic=lambda: clock[0],
            sleep=sleep,
        )
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["confirmed_packets"], 2)
        self.assertEqual(result["transmission_status"], "partial_or_unknown")
        self.assertTrue(result["unknown_in_flight_packet"])
        self.assertEqual(context.process.exitcode, -15)

        interface = type("Interface", (), {"name": "Test Ethernet Adapter"})()
        with patch(
            "gateway.receiver.load_scapy_flow_baseline_thresholds",
            return_value=thresholds,
        ), patch.object(
            receiver._LIVE_PACKET_CAPTURE,
            "snapshot",
            return_value={"status": {"status": "available"}},
        ), patch.object(
            receiver._LIVE_PACKET_CAPTURE,
            "_resolve_interface",
            return_value=interface,
        ), patch(
            "gateway.receiver._send_scapy_demo_packets",
            return_value=result,
        ):
            receiver._traffic_demo_worker(1)
        with receiver._TRAFFIC_DEMO_LOCK:
            self.assertEqual(receiver._TRAFFIC_DEMO_STATE["status"], "partial")
            self.assertEqual(receiver._TRAFFIC_DEMO_STATE["packets_sent"], 2)
            self.assertTrue(receiver._TRAFFIC_DEMO_STATE["unknown_in_flight_packet"])

    def test_sender_gets_bounded_grace_to_exit_after_all_send_calls_return(self):
        thresholds = ScapyFlowBaselineThresholds(
            3.68, 221.91, 24, 0.95, 2.0,
            ("Test Ethernet Adapter", "Synthetic Ethernet Adapter", 42,
             "192.0.2.1", "02:00:00:00:00:01"),
        )
        plan, error = receiver._traffic_demo_plan(1, thresholds)
        self.assertIsNone(error)
        clock = [0.0]

        class Process:
            def __init__(self, *, args, **_kwargs):
                self.counter = args[3]
                self.ready = args[4]
                self.alive = False
                self.exitcode = None
                self.terminated = False

            def start(self):
                self.alive = True
                self.ready.set()

            def is_alive(self):
                if self.counter.value == plan["packet_count"] and clock[0] >= 10.4:
                    self.alive = False
                    self.exitcode = 0
                return self.alive

            def join(self, timeout=None):
                return None

            def terminate(self):
                self.terminated = True
                self.alive = False
                self.exitcode = -15

            kill = terminate

        class Context(InlineProcessContext):
            def Process(self, **kwargs):
                self.process = Process(**kwargs)
                return self.process

        context = Context()

        def finish_schedule_near_deadline(seconds):
            clock[0] += seconds
            if clock[0] >= 9.8:
                context.counter.value = plan["packet_count"]

        result = receiver._run_scapy_demo_process(
            plan,
            "Test Ethernet Adapter",
            process_context=context,
            monotonic=lambda: clock[0],
            sleep=finish_schedule_near_deadline,
        )

        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["confirmed_packets"], plan["packet_count"])
        self.assertEqual(result["transmission_status"], "all_send_calls_returned")
        self.assertFalse(result["unknown_in_flight_packet"])
        self.assertFalse(context.process.terminated)
        self.assertGreaterEqual(clock[0], 10.4)
        self.assertLessEqual(
            clock[0],
            receiver.TRAFFIC_DEMO_DURATION_SECONDS
            + receiver.TRAFFIC_DEMO_COMPLETION_GRACE_SECONDS,
        )

    def test_sender_exceeding_total_deadline_is_terminated_as_partial(self):
        thresholds = ScapyFlowBaselineThresholds(
            3.68, 221.91, 24, 0.95, 2.0,
            ("Test Ethernet Adapter", "Synthetic Ethernet Adapter", 42,
             "192.0.2.1", "02:00:00:00:00:01"),
        )
        plan, error = receiver._traffic_demo_plan(1, thresholds)
        self.assertIsNone(error)
        clock = [0.0]

        class Context(HangingProcessContext):
            pass

        context = Context()

        def overrun_total_deadline(seconds):
            clock[0] += seconds
            if clock[0] >= 9.8:
                context.counter.value = plan["packet_count"]

        result = receiver._run_scapy_demo_process(
            plan,
            "Test Ethernet Adapter",
            process_context=context,
            monotonic=lambda: clock[0],
            sleep=overrun_total_deadline,
        )

        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["confirmed_packets"], plan["packet_count"])
        self.assertEqual(result["transmission_status"], "partial_or_unknown")
        self.assertTrue(result["unknown_in_flight_packet"])
        self.assertEqual(context.process.exitcode, -15)
        self.assertIn("completion grace", result["reason"])
        self.assertGreaterEqual(
            clock[0],
            receiver.TRAFFIC_DEMO_DURATION_SECONDS
            + receiver.TRAFFIC_DEMO_COMPLETION_GRACE_SECONDS,
        )

    def test_sender_deadline_starts_after_process_and_socket_setup(self):
        thresholds = ScapyFlowBaselineThresholds(
            3.68, 221.91, 24, 0.95, 2.0,
            ("Test Ethernet Adapter", "Synthetic Ethernet Adapter", 42,
             "192.0.2.1", "02:00:00:00:00:01"),
        )
        plan, error = receiver._traffic_demo_plan(1, thresholds)
        self.assertIsNone(error)
        clock = [0.0]

        class Process:
            def __init__(self, *, args, **_kwargs):
                self.args = args
                self.counter = args[3]
                self.ready = args[4]
                self.alive = False
                self.exitcode = None

            def start(self):
                # Simulate Windows spawn plus Scapy/interface setup exceeding
                # the old end-to-end deadline before the first packet.
                clock[0] += 11.0
                self.ready.set()
                self.alive = True

            def is_alive(self):
                if self.counter.value == plan["packet_count"]:
                    self.alive = False
                    self.exitcode = 0
                return self.alive

            def join(self, timeout=None):
                return None

            def terminate(self):
                self.alive = False
                self.exitcode = -15

            kill = terminate

        class Context(InlineProcessContext):
            def Process(self, **kwargs):
                self.process = Process(**kwargs)
                return self.process

        context = Context()

        def send_schedule_sleep(seconds):
            clock[0] += seconds
            context.process.counter.value = plan["packet_count"]

        result = receiver._run_scapy_demo_process(
            plan,
            "Test Ethernet Adapter",
            process_context=context,
            monotonic=lambda: clock[0],
            sleep=send_schedule_sleep,
        )

        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["confirmed_packets"], plan["packet_count"])
        self.assertFalse(result["unknown_in_flight_packet"])

    def test_partial_send_reports_completed_calls_instead_of_zero(self):
        thresholds = ScapyFlowBaselineThresholds(
            3.68, 221.91, 24, 0.95, 2.0,
            ("Test Ethernet Adapter", "Synthetic Ethernet Adapter", 42,
             "192.0.2.1", "02:00:00:00:00:01"),
        )
        plan, error = receiver._traffic_demo_plan(1, thresholds)
        self.assertIsNone(error)
        context = InlineProcessContext()
        interface = type("Interface", (), {"name": "Test Ethernet Adapter"})()
        packet_socket = type("FakeL2Socket", (), {
            "send": unittest.mock.Mock(
                side_effect=[100, 100, OSError("injected send failure")]
            ),
            "close": unittest.mock.Mock(),
        })()
        with patch("scapy.all.conf.L2socket", return_value=packet_socket), patch(
            "gateway.receiver.time.sleep"
        ):
            result = receiver._run_scapy_demo_process(
                plan,
                r"\Device\NPF_{00000000-0000-4000-8000-000000000001}",
                process_context=context,
            )
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["confirmed_packets"], 2)
        self.assertEqual(result["transmission_status"], "partial_or_unknown")
        self.assertIn("injected send failure", result["reason"])

    def test_scenario_worker_uses_current_baseline_and_existing_capture(self):
        thresholds = ScapyFlowBaselineThresholds(
            3.68, 221.91, 24, 0.95, 2.0,
            ("Test Ethernet Adapter", "Synthetic Ethernet Adapter", 42,
             "192.0.2.1", "02:00:00:00:00:01"),
        )
        interface = object()
        with patch(
            "gateway.receiver.load_scapy_flow_baseline_thresholds",
            return_value=thresholds,
        ) as load_baseline:
            with patch.object(
                receiver._LIVE_PACKET_CAPTURE,
                "snapshot",
                return_value={"status": {"status": "available"}},
            ):
                with patch.object(
                    receiver._LIVE_PACKET_CAPTURE,
                    "_resolve_interface",
                    return_value=interface,
                ) as resolve_interface:
                    with patch(
                        "gateway.receiver._send_scapy_demo_packets",
                        return_value={
                            "status": "completed",
                            "confirmed_packets": 48,
                            "transmission_status": "all_send_calls_returned",
                            "unknown_in_flight_packet": False,
                            "reason": None,
                        },
                    ) as send:
                        receiver._traffic_demo_worker(1)
        load_baseline.assert_called_once_with()
        resolve_interface.assert_called_once_with()
        send.assert_called_once()
        self.assertIs(send.call_args.args[1], interface)
        self.assertEqual(send.call_args.args[0]["destination_ip"], "192.0.2.10")
        with receiver._TRAFFIC_DEMO_LOCK:
            self.assertEqual(receiver._TRAFFIC_DEMO_STATE["status"], "completed")
            self.assertEqual(receiver._TRAFFIC_DEMO_STATE["packets_sent"], 48)

    def test_scenario_is_reported_unavailable_when_baseline_exceeds_safe_limits(self):
        thresholds = ScapyFlowBaselineThresholds(
            20.0, 10000.0, 24, 0.95, 2.0,
            ("Test Ethernet Adapter", "Synthetic Ethernet Adapter", 42,
             "192.0.2.1", "02:00:00:00:00:01"),
        )
        with patch(
            "gateway.receiver.load_scapy_flow_baseline_thresholds",
            return_value=thresholds,
        ):
            with patch.object(receiver._LIVE_PACKET_CAPTURE, "snapshot") as snapshot:
                with patch("gateway.receiver._send_scapy_demo_packets") as send:
                    receiver._traffic_demo_worker(1)
        snapshot.assert_not_called()
        send.assert_not_called()
        with receiver._TRAFFIC_DEMO_LOCK:
            self.assertEqual(receiver._TRAFFIC_DEMO_STATE["status"], "unavailable")
            self.assertIn("100 packets", receiver._TRAFFIC_DEMO_STATE["reason"])

    def test_only_one_button_scenario_can_run_at_a_time(self):
        with patch("gateway.receiver.Thread", side_effect=DeferredThread) as thread:
            self.assertTrue(receiver._start_traffic_demo({"button": 1}))
            self.assertFalse(receiver._start_traffic_demo({"button": 2}))
        thread.assert_called_once()
        with receiver._TRAFFIC_DEMO_LOCK:
            self.assertEqual(receiver._TRAFFIC_DEMO_STATE["status"], "running")
            self.assertEqual(receiver._TRAFFIC_DEMO_STATE["ignored_button_count"], 1)

    def test_risk_drives_green_amber_red_and_buzzer_only_on_red_entry(self):
        complete_normal = {"assessment_status": "complete", "signals": []}
        partial_suspicious = {
            "assessment_status": "partial",
            "signals": [{
                "signal": "flow_traffic_anomaly_family",
                "detection_names": ["traffic_flood"],
            }],
        }
        partial_warning = {
            "assessment_status": "partial",
            "signals": [{
                "signal": "port_scan_warning",
                "detection_names": ["port_scan"],
            }],
        }
        complete_suspicious = {
            "assessment_status": "complete",
            "signals": [{
                "signal": "flow_traffic_anomaly_family",
                "detection_names": ["traffic_flood", "traffic_volume_spike"],
            }],
        }
        self.assertEqual(
            receiver._risk_indicator_state(complete_normal),
            {"red": False, "yellow": False, "green": True},
        )
        self.assertEqual(
            receiver._risk_indicator_state(partial_suspicious),
            {"red": True, "yellow": False, "green": False},
        )
        self.assertEqual(
            receiver._risk_indicator_state(partial_warning),
            {"red": False, "yellow": True, "green": False},
        )
        with patch.object(receiver._ESP32_2_SERIAL_MANAGER, "send_indicators") as send:
            with patch("gateway.receiver.Timer") as timer:
                self.assertTrue(receiver._update_esp32_2_indicators(complete_suspicious))
                self.assertFalse(receiver._update_esp32_2_indicators(complete_suspicious))
                self.assertEqual(send.call_count, 1)
                send.assert_called_once_with(
                    red=True, yellow=False, green=False, buzzer=True,
                )
                timer.assert_called_once()
                receiver._finish_buzzer_pulse(
                    {"red": True, "yellow": False, "green": False},
                    receiver._BUZZER_PULSE_ID,
                )
                self.assertEqual(send.call_count, 2)
                self.assertFalse(send.call_args.kwargs["buzzer"])
                self.assertFalse(receiver._update_esp32_2_indicators(partial_suspicious))
                self.assertTrue(receiver._update_esp32_2_indicators(partial_warning))
                self.assertTrue(receiver._update_esp32_2_indicators(complete_normal))
        self.assertEqual(send.call_args_list[-2].kwargs, {
            "red": False, "yellow": True, "green": False, "buzzer": False,
        })
        self.assertEqual(send.call_args_list[-1].kwargs, {
            "red": False, "yellow": False, "green": True, "buzzer": False,
        })

    def test_invalid_window_cannot_clear_active_red_but_valid_normal_can(self):
        suspicious = [{
            "rule_name": "traffic_flood", "suspicious": True,
            "measured_value": 200.0, "threshold": 100.0,
        }]
        normal = [{
            "rule_name": "traffic_flood", "suspicious": False,
            "measured_value": 10.0, "threshold": 100.0,
        }]
        risk = {
            "assessment_status": "complete",
            "signals": [{
                "signal": "flow_traffic_anomaly_family",
                "detection_names": ["traffic_flood"],
            }],
        }
        now = receiver._utc_string()
        with patch.object(receiver._ESP32_2_SERIAL_MANAGER, "send_indicators") as send:
            with patch("gateway.receiver.Timer"):
                receiver._update_esp32_2_indicators(
                    risk, flow_results=suspicious, flow_window_valid=True,
                    window_started_at=now, window_completed_at=now,
                )
                self.assertEqual(send.call_count, 1)
                receiver._update_esp32_2_indicators(
                    {"assessment_status": "complete", "signals": []},
                    flow_results=normal, flow_window_valid=False,
                    window_started_at=now, window_completed_at=now,
                )
                self.assertEqual(send.call_count, 1)
                receiver._update_esp32_2_indicators(
                    {"assessment_status": "complete", "signals": []},
                    flow_results=normal, flow_window_valid=True,
                    window_started_at=now, window_completed_at=now,
                )
        self.assertEqual(send.call_count, 2)
        self.assertEqual(send.call_args.kwargs, {
            "red": False, "yellow": False, "green": True, "buzzer": False,
        })

    def test_red_demo_latch_requires_valid_assessment_after_demo_completion(self):
        started = receiver._utc_now() - timedelta(seconds=20)
        started_at = receiver._utc_string(started)
        first_window_start = receiver._utc_string(started + timedelta(seconds=2))
        first_window_end = receiver._utc_string(started + timedelta(seconds=7))
        suspicious = [{"rule_name": "traffic_flood", "suspicious": True}]
        normal = [{"rule_name": "traffic_flood", "suspicious": False}]
        risk = {
            "assessment_status": "complete",
            "signals": [{
                "signal": "flow_traffic_anomaly_family",
                "detection_names": ["traffic_flood"],
            }],
        }
        with receiver._TRAFFIC_DEMO_LOCK:
            receiver._TRAFFIC_DEMO_STATE.update({
                "status": "running", "button": 1, "started_at": started_at,
                "completed_at": None, "detection_results": [],
            })

        with patch.object(receiver._ESP32_2_SERIAL_MANAGER, "send_indicators") as send:
            with patch("gateway.receiver.Timer"):
                receiver._update_esp32_2_indicators(
                    risk, flow_results=suspicious, flow_window_valid=True,
                    window_started_at=first_window_start,
                    window_completed_at=first_window_end,
                )
                receiver._update_esp32_2_indicators(
                    {"assessment_status": "complete", "signals": []},
                    flow_results=normal, flow_window_valid=True,
                    window_started_at=receiver._utc_string(started + timedelta(seconds=8)),
                    window_completed_at=receiver._utc_string(started + timedelta(seconds=13)),
                )
                self.assertEqual(send.call_count, 1)

                receiver._finish_traffic_demo("completed", packets_sent=10)
                with receiver._TRAFFIC_DEMO_LOCK:
                    completed_at = receiver._TRAFFIC_DEMO_STATE["completed_at"]
                before_completion_window = receiver._parse_utc_timestamp(completed_at) - timedelta(seconds=1)
                receiver._update_esp32_2_indicators(
                    {"assessment_status": "complete", "signals": []},
                    flow_results=normal, flow_window_valid=True,
                    window_started_at=receiver._utc_string(before_completion_window),
                    window_completed_at=completed_at,
                )
                self.assertEqual(send.call_count, 1)

                after_completion = receiver._parse_utc_timestamp(completed_at) + timedelta(seconds=1)
                receiver._update_esp32_2_indicators(
                    {"assessment_status": "complete", "signals": []},
                    flow_results=normal, flow_window_valid=True,
                    window_started_at=receiver._utc_string(after_completion),
                    window_completed_at=receiver._utc_string(after_completion + timedelta(seconds=5)),
                )

        self.assertEqual(send.call_count, 2)
        self.assertFalse(send.call_args.kwargs["red"])
        self.assertFalse(receiver._ACTIVE_RED_RULES)
        self.assertNotIn("traffic_flood", receiver._RED_DEMO_LATCHES)

    def test_security_alerts_deduplicate_overlaps_and_survive_valid_clearance(self):
        suspicious = [{
            "rule_name": "traffic_flood", "suspicious": True,
            "metric": "packets_per_second", "measured_value": 200.0,
            "threshold": 100.0,
        }]
        normal = [{"rule_name": "traffic_flood", "suspicious": False}]
        risk = {"overall_score": 27, "risk_level": "LOW"}
        receiver._record_security_alerts(
            "capture-1", "2026-11-14T00:00:00Z", suspicious, risk,
            flow_window_valid=True,
        )
        receiver._record_security_alerts(
            "capture-2", "2026-11-14T00:00:05Z", suspicious, risk,
            flow_window_valid=True,
        )
        receiver._record_security_alerts(
            "capture-incomplete", "2026-11-14T00:00:10Z", normal, risk,
            flow_window_valid=False,
        )
        self.assertEqual(len(receiver._security_alert_snapshot()), 1)

        receiver._record_security_alerts(
            "capture-clear", "2026-11-14T00:00:15Z", normal, risk,
            flow_window_valid=True,
        )
        receiver._record_security_alerts(
            "capture-3", "2026-11-14T00:00:20Z", suspicious, risk,
            flow_window_valid=True,
        )
        alerts = receiver._security_alert_snapshot()
        self.assertEqual(len(alerts), 2)
        self.assertEqual(alerts[0]["capture_id"], "capture-3")
        self.assertEqual(alerts[1]["capture_id"], "capture-1")
        self.assertEqual(alerts[0]["risk_score"], 27)

    def test_stale_buzzer_timer_cannot_turn_off_new_red_pulse(self):
        normal = {"assessment_status": "complete", "signals": []}
        suspicious = {
            "assessment_status": "complete",
            "signals": [{
                "signal": "flow_traffic_anomaly_family",
                "detection_names": ["traffic_flood"],
            }],
        }
        timers = []

        class FakeTimer:
            def __init__(self, _delay, function, args):
                self.function = function
                self.args = args
                self.cancelled = False
                timers.append(self)

            def start(self):
                return None

            def cancel(self):
                self.cancelled = True

        with patch.object(receiver._ESP32_2_SERIAL_MANAGER, "send_indicators") as send:
            with patch("gateway.receiver.Timer", FakeTimer):
                receiver._update_esp32_2_indicators(suspicious)
                old_timer = timers[-1]
                old_pulse = old_timer.args[1]
                receiver._update_esp32_2_indicators(normal)
                receiver._update_esp32_2_indicators(suspicious)
                new_timer = timers[-1]
                self.assertNotEqual(old_pulse, new_timer.args[1])
                old_timer.function(*old_timer.args)
                self.assertEqual(send.call_count, 3)
                new_timer.function(*new_timer.args)
                self.assertEqual(send.call_count, 4)
                self.assertFalse(send.call_args.kwargs["buzzer"])

    def test_buzzer_off_deadline_retries_after_led_recovery_command(self):
        normal = {"assessment_status": "complete", "signals": []}
        suspicious = {
            "assessment_status": "complete",
            "signals": [{
                "signal": "flow_traffic_anomaly_family",
                "detection_names": ["traffic_flood"],
            }],
        }
        timers = []

        class FakeTimer:
            def __init__(self, delay, function, args):
                self.delay = delay
                self.function = function
                self.args = args
                timers.append(self)

            def start(self):
                return None

            def cancel(self):
                return None

        with patch.object(
            receiver._ESP32_2_SERIAL_MANAGER,
            "send_indicators",
            side_effect=["red-on", "green-off", "deadline-off"],
        ) as send, patch("gateway.receiver.Timer", FakeTimer):
            receiver._update_esp32_2_indicators(suspicious)
            timer = timers[-1]
            receiver._update_esp32_2_indicators(normal)
            self.assertEqual(send.call_count, 2)
            self.assertFalse(send.call_args.kwargs["buzzer"])
            timer.function(*timer.args)

        self.assertEqual(timer.delay, 0.25)
        self.assertEqual(send.call_count, 3)
        self.assertEqual(send.call_args.kwargs, {
            "red": False, "yellow": False, "green": True, "buzzer": False,
        })

    def test_buzzer_off_write_failure_is_reported_and_firmware_fallback_is_explicit(self):
        suspicious = {
            "assessment_status": "complete",
            "signals": [{
                "signal": "flow_traffic_anomaly_family",
                "detection_names": ["traffic_flood"],
            }],
        }
        with patch.object(
            receiver._ESP32_2_SERIAL_MANAGER,
            "send_indicators",
            side_effect=["command-on", SerialManagerError("serial disconnected")],
        ), patch("gateway.receiver.Timer"):
            receiver._update_esp32_2_indicators(suspicious)
            receiver._finish_buzzer_pulse(
                {"red": True, "yellow": False, "green": False},
                receiver._BUZZER_PULSE_ID,
            )
        with receiver._TRAFFIC_DEMO_LOCK:
            self.assertEqual(
                receiver._TRAFFIC_DEMO_STATE["indicator_write_status"],
                "off_write_failed_retry_pending_firmware_timeout_fallback",
            )
            self.assertIn("serial disconnected", receiver._TRAFFIC_DEMO_STATE["indicator_error"])
            self.assertFalse(receiver._TRAFFIC_DEMO_STATE["hardware_acknowledged"])

    def test_existing_esp32_post_format_is_validated_and_retained(self):
        response = self.client.post(
            "/data",
            headers={"Authorization": f"Bearer {receiver.ESP32_TELEMETRY_TOKEN}"},
            json={
                "device": "ESP32-1",
                "packet_size": 120,
                "port": 80,
                "frequency": 5,
            },
        )
        self.assertEqual(response.status_code, 200)
        telemetry = self.client.get("/api/dashboard").get_json()["telemetry"]
        self.assertEqual(telemetry["status"], "available")
        self.assertEqual(telemetry["data"]["device"], "ESP32-1")
        self.assertEqual(telemetry["application_features"], [120.0, 80.0, 5.0])

    def test_invalid_telemetry_is_rejected(self):
        invalid = self.client.post(
            "/data",
            headers={"Authorization": f"Bearer {receiver.ESP32_TELEMETRY_TOKEN}"},
            json={"device": "ESP32-2", "packet_size": 120, "port": 80, "frequency": 5},
        )
        self.assertEqual(invalid.status_code, 400)
        self.assertEqual(
            self.client.get("/api/dashboard").get_json()["telemetry"]["status"],
            "unavailable",
        )

    def test_stale_telemetry_is_reported_as_stale(self):
        old_time = receiver._utc_string(
            receiver._utc_now() - timedelta(seconds=receiver.TELEMETRY_STALE_SECONDS + 1)
        )
        with receiver._STATE_LOCK:
            receiver._STATE["telemetry"] = {
                "payload": {
                    "device": "ESP32-1",
                    "packet_size": 120,
                    "port": 80,
                    "frequency": 5,
                },
                "application_features": [120.0, 80.0, 5.0],
                "received_at": old_time,
            }
        telemetry = self.client.get("/api/dashboard").get_json()["telemetry"]
        self.assertEqual(telemetry["status"], "stale")

    def test_dashboard_omits_manual_start_and_exposes_automatic_monitoring_and_demo(self):
        with patch("gateway.receiver.observe_scapy_window") as observe:
            page = self.client.get("/")
            script = self.client.get("/static/dashboard.js")
        self.assertEqual(page.status_code, 200)
        self.assertNotIn(b"Start monitoring", page.data)
        self.assertIn(b"IoT Network Security Gateway", page.data)
        self.assertIn(b"Live Network Traffic", page.data)
        self.assertIn(b'id="monitor-status"', page.data)
        self.assertIn(b'id="traffic-demo-activity"', page.data)
        self.assertEqual(page.data.count(b"<section"), 9)
        self.assertEqual(script.status_code, 200)
        self.assertIn(b"/api/dashboard", script.get_data())
        self.assertIn(b"live_packet_events", script.get_data())
        self.assertIn(b"renderTrafficDemo", script.get_data())
        self.assertIn(b"isActualIpAddress", script.get_data())
        script.close()
        observe.assert_not_called()

    def test_automatic_backend_start_waits_for_capture_and_is_idempotent(self):
        def launch_monitoring(*_args, **_kwargs):
            with receiver._STATE_LOCK:
                receiver._STATE["monitoring"]["status"] = "starting"
                receiver._STATE["monitoring"]["session_id"] = "auto-session"
            return True, {"status": "starting", "session_id": "auto-session"}, 202

        with (
            patch.object(receiver._ESP32_2_BRIDGE_SERVER, "start", return_value=5001) as bridge_start,
            patch.object(receiver._LIVE_PACKET_CAPTURE, "start", return_value={"status": "starting"}) as capture_start,
            patch.object(
                receiver._LIVE_PACKET_CAPTURE,
                "snapshot",
                return_value={"status": {"status": "available", "reason": None}},
            ),
            patch.object(
                receiver,
                "_launch_monitoring_session",
                side_effect=launch_monitoring,
            ) as launch,
        ):
            first = receiver.start_backend_services()
            second = receiver.start_backend_services()

        self.assertEqual(first["status"], "starting")
        self.assertEqual(second["status"], "starting")
        bridge_start.assert_called_once_with()
        capture_start.assert_called_once_with()
        launch.assert_called_once_with(receiver.MONITORING_WINDOW_SECONDS, allow_existing=True)

    def test_automatic_backend_start_reports_capture_failure_without_monitoring(self):
        with (
            patch.object(receiver._ESP32_2_BRIDGE_SERVER, "start", return_value=5001),
            patch.object(
                receiver._LIVE_PACKET_CAPTURE,
                "start",
                return_value={"status": "error", "reason": "Npcap unavailable"},
            ),
            patch.object(receiver, "_launch_monitoring_session") as launch,
        ):
            state = receiver.start_backend_services()

        self.assertEqual(state["status"], "failed")
        self.assertIn("Npcap unavailable", state["error"])
        launch.assert_not_called()

    def test_esp32_2_button_callback_starts_existing_demo_worker(self):
        with patch("gateway.receiver._start_traffic_demo", return_value=True) as start_demo:
            for button in (1, 2):
                receiver._on_esp32_2_button_event({"button": button, "sequence": button})
        self.assertEqual(
            start_demo.call_args_list,
            [
                call({"button": 1, "sequence": 1}),
                call({"button": 2, "sequence": 2}),
            ],
        )

    def test_button_demo_records_only_matching_detection_from_overlapping_window(self):
        started = receiver._utc_string(datetime(2026, 11, 14, 10, 0, tzinfo=timezone.utc))
        completed = receiver._utc_string(datetime(2026, 11, 14, 10, 0, 10, tzinfo=timezone.utc))
        with receiver._TRAFFIC_DEMO_LOCK:
            receiver._TRAFFIC_DEMO_STATE.update({
                "button": 1,
                "status": "completed",
                "started_at": started,
                "completed_at": completed,
                "detection_results": [],
            })

        receiver._record_traffic_demo_detection(
            receiver._utc_string(datetime(2026, 11, 14, 10, 0, 2, tzinfo=timezone.utc)),
            receiver._utc_string(datetime(2026, 11, 14, 10, 0, 7, tzinfo=timezone.utc)),
            "capture-1",
            [
                {"rule_name": "traffic_flood", "suspicious": True, "measured_value": 30, "threshold": 20},
                {"rule_name": "traffic_volume_spike", "suspicious": False, "measured_value": 100, "threshold": 200},
            ],
        )

        with receiver._TRAFFIC_DEMO_LOCK:
            self.assertEqual(receiver._TRAFFIC_DEMO_STATE["detection_status"], "detected")
            self.assertEqual(len(receiver._TRAFFIC_DEMO_STATE["detection_results"]), 1)
            self.assertEqual(
                receiver._TRAFFIC_DEMO_STATE["detection_results"][0]["rule_name"],
                "traffic_flood",
            )

    def test_start_requires_ethernet2_confirmation_and_short_window(self):
        missing_confirmation = self.client.post(
            "/api/monitoring/start",
            json={"window_seconds": 3, "ethernet2_confirmed": True},
        )
        too_long = self.client.post(
            "/api/monitoring/start",
            json=start_payload(window_seconds=11),
        )
        self.assertEqual(missing_confirmation.status_code, 400)
        self.assertEqual(too_long.status_code, 400)

    def test_start_stop_and_concurrent_session_guard(self):
        with patch("gateway.receiver.Thread", DeferredThread):
            started = self.client.post(
                "/api/monitoring/start",
                json=start_payload(),
            )
            duplicate = self.client.post(
                "/api/monitoring/start",
                json=start_payload(),
            )
            stopped = self.client.post("/api/monitoring/stop")
            receiver._MONITOR_THREAD.run()

        self.assertEqual(started.status_code, 202)
        self.assertEqual(started.get_json()["status"], "starting")
        self.assertEqual(duplicate.status_code, 409)
        self.assertEqual(stopped.status_code, 202)
        state = self.client.get("/api/dashboard").get_json()["monitoring"]
        self.assertEqual(state["status"], "stopped")
        self.assertEqual(state["window_count"], 0)

    def test_stop_request_finishes_the_active_mocked_window(self):
        def fake_observe(_component_id, _duration, _interval, **kwargs):
            kwargs["sleep"](0.01)
            receiver._MONITOR_STOP_EVENT.set()
            self.assertTrue(kwargs["sleep"](1))
            return [
                observation_window(
                    kwargs["run_id"],
                    kwargs["window_index_start"],
                    [],
                )
            ]

        with (
            patch("gateway.receiver.observe_scapy_window", side_effect=fake_observe),
            patch("gateway.receiver.Thread", ImmediateThread),
        ):
            response = self.client.post(
                "/api/monitoring/start",
                json=start_payload(),
            )

        state = self.client.get("/api/dashboard").get_json()["monitoring"]
        self.assertEqual(response.status_code, 202)
        self.assertEqual(state["status"], "stopped")
        self.assertEqual(state["window_count"], 1)
        self.assertIsNotNone(state["last_successful_update"])

    def test_capture_ids_are_unique_across_completed_monitoring_sessions(self):
        capture_ids = []

        def fake_observe(_component_id, _duration, _interval, **kwargs):
            index = kwargs["window_index_start"]
            result = observation_window(kwargs["run_id"], index, [])
            capture_ids.append(result["capture_id"])
            receiver._MONITOR_STOP_EVENT.set()
            return [result]

        with (
            patch("gateway.receiver.observe_scapy_window", side_effect=fake_observe),
            patch("gateway.receiver.Thread", ImmediateThread),
        ):
            first = self.client.post(
                "/api/monitoring/start",
                json=start_payload(),
            )
            second = self.client.post(
                "/api/monitoring/start",
                json=start_payload(),
            )

        self.assertEqual(first.status_code, 202)
        self.assertEqual(second.status_code, 202)
        self.assertEqual(len(capture_ids), 2)
        self.assertNotEqual(capture_ids[0], capture_ids[1])

    def test_retained_detector_evidence_has_a_hard_memory_bound(self):
        history = deque(
            [
                {
                    "completed_monotonic": 10.0,
                    "records": [{} for _ in range(
                        receiver.MAX_SESSION_EVIDENCE_RECORDS + 1
                    )],
                }
            ]
        )
        count, dropped = receiver._trim_evidence_history(
            history,
            now=10.0,
            retention_seconds=60.0,
        )
        self.assertEqual(count, receiver.MAX_SESSION_EVIDENCE_RECORDS)
        self.assertEqual(dropped, 1)

    def test_empty_completed_windows_remain_complete(self):
        calls, fake_observe = self._run_schedule([[], []])
        with (
            patch(
                "gateway.receiver.MAX_SESSION_EVIDENCE_RECORDS",
                1,
            ),
            patch(
                "gateway.receiver.detect_connection_attempts",
                wraps=detect_connection_attempts,
            ) as detector,
            patch("gateway.receiver.observe_scapy_window", side_effect=fake_observe),
            patch("gateway.receiver.Thread", ImmediateThread),
        ):
            self.client.post(
                "/api/monitoring/start",
                json=start_payload(),
            )

        self.assertEqual(len(calls), 2)
        self.assertEqual(
            [
                call.kwargs["observation_complete"]
                for call in detector.call_args_list
            ],
            [True, True, True, True],
        )

    def test_observation_completeness_is_false_after_records_are_dropped(self):
        first = [packet(0)]
        second = [packet(1, capture_index=1)]
        calls, fake_observe = self._run_schedule([first, second])
        with (
            patch(
                "gateway.receiver.MAX_SESSION_EVIDENCE_RECORDS",
                1,
            ),
            patch(
                "gateway.receiver.detect_connection_attempts",
                wraps=detect_connection_attempts,
            ) as detector,
            patch("gateway.receiver.observe_scapy_window", side_effect=fake_observe),
            patch("gateway.receiver.Thread", ImmediateThread),
        ):
            self.client.post(
                "/api/monitoring/start",
                json=start_payload(),
            )

        self.assertEqual(len(calls), 2)
        self.assertEqual(
            [
                call.kwargs["observation_complete"]
                for call in detector.call_args_list
            ],
            [True, True, False, True],
        )

    def test_successive_windows_publish_cross_window_connection_attempts(self):
        first = [packet(index, capture_index=0) for index in range(6)]
        second = [
            packet(index + 6, capture_index=1)
            for index in range(5)
        ]
        observed_between_windows = []

        def inspect_after_first(index):
            if index == 1:
                state = self.client.get("/api/dashboard").get_json()["monitoring"]
                observed_between_windows.append(state["window_count"])

        calls, fake_observe = self._run_schedule(
            [first, second],
            before_window=inspect_after_first,
        )
        with (
            patch("gateway.receiver.observe_scapy_window", side_effect=fake_observe),
            patch("gateway.receiver.Thread", ImmediateThread),
        ):
            response = self.client.post(
                "/api/monitoring/start",
                json=start_payload(),
            )

        state = self.client.get("/api/dashboard").get_json()["monitoring"]
        self.assertEqual(response.status_code, 202)
        self.assertEqual(len(calls), 2)
        self.assertEqual(observed_between_windows, [1])
        self.assertEqual(state["window_count"], 2)
        self.assertEqual(len(state["connection_attempt_findings"]), 1)
        finding = state["connection_attempt_findings"][0]
        self.assertEqual(finding["attempt_count"], 11)
        self.assertEqual(
            set(finding["capture_ids"]),
            {window["capture_id"] for window in state["windows"]},
        )
        self.assertEqual(state["risk_assessment"]["overall_score"], 20)

    def test_recomputed_risk_does_not_accumulate_duplicate_session_findings(self):
        first = [packet(index) for index in range(11)]
        second = [packet(11, capture_index=1)]
        calls, fake_observe = self._run_schedule([first, second])
        with (
            patch("gateway.receiver.observe_scapy_window", side_effect=fake_observe),
            patch("gateway.receiver.Thread", ImmediateThread),
        ):
            self.client.post("/api/monitoring/start", json=start_payload())

        state = self.client.get("/api/dashboard").get_json()["monitoring"]
        risk = state["risk_assessment"]
        connection_signals = [
            signal for signal in risk["signals"]
            if signal["signal"] == "possible_repeated_connection_attempts"
        ]
        self.assertEqual(len(calls), 2)
        self.assertEqual(len(connection_signals), 1)
        self.assertEqual(connection_signals[0]["assigned_points"], 15)
        self.assertEqual(risk["overall_score"], 20)

    def test_current_risk_returns_to_normal_while_historical_alert_is_retained(self):
        def fake_observe(_component_id, _duration, _interval, **kwargs):
            index = kwargs["window_index_start"]
            window = observation_window(
                kwargs["run_id"],
                index,
                [],
                traffic_anomaly=index == 0,
            )
            if index == 1:
                receiver._MONITOR_STOP_EVENT.set()
            return [window]

        with (
            patch("gateway.receiver.observe_scapy_window", side_effect=fake_observe),
            patch("gateway.receiver.Thread", ImmediateThread),
            patch.object(
                receiver._ESP32_2_SERIAL_MANAGER,
                "send_indicators",
                return_value="indicator-command",
            ),
            patch("gateway.receiver.Timer"),
        ):
            self.client.post("/api/monitoring/start", json=start_payload())

        monitoring = self.client.get("/api/dashboard").get_json()["monitoring"]
        self.assertEqual(monitoring["risk_assessment"]["overall_score"], 20)
        self.assertEqual(monitoring["risk_assessment"]["assessment_scope"], "monitoring_session")
        self.assertEqual(monitoring["current_risk_assessment"]["overall_score"], 0)
        self.assertEqual(monitoring["current_risk_assessment"]["risk_level"], "NORMAL")
        self.assertEqual(
            monitoring["current_risk_assessment"]["capture_id"],
            monitoring["windows"][-1]["capture_id"],
        )
        alerts = self.client.get("/api/dashboard").get_json()["security_alerts"]
        self.assertTrue(any(alert["detection_type"] == "traffic_flood" for alert in alerts))

    def test_incomplete_window_keeps_last_valid_current_risk(self):
        def fake_observe(_component_id, _duration, _interval, **kwargs):
            index = kwargs["window_index_start"]
            window = observation_window(
                kwargs["run_id"],
                index,
                [],
                traffic_anomaly=index == 0,
            )
            if index == 1:
                window["capture_window"]["event_sequence_complete"] = False
                window["capture_window"]["missing_event_count"] = 1
            if index == 1:
                receiver._MONITOR_STOP_EVENT.set()
            return [window]

        with (
            patch("gateway.receiver.observe_scapy_window", side_effect=fake_observe),
            patch("gateway.receiver.Thread", ImmediateThread),
            patch.object(
                receiver._ESP32_2_SERIAL_MANAGER,
                "send_indicators",
                return_value="indicator-command",
            ),
            patch("gateway.receiver.Timer"),
        ):
            self.client.post("/api/monitoring/start", json=start_payload())

        monitoring = self.client.get("/api/dashboard").get_json()["monitoring"]
        self.assertFalse(monitoring["windows"][-1]["capture_window"]["event_sequence_complete"])
        self.assertEqual(monitoring["current_risk_assessment"]["overall_score"], 20)
        self.assertEqual(monitoring["current_risk_assessment"]["risk_level"], "SUSPICIOUS")
        self.assertNotEqual(
            monitoring["current_risk_assessment"]["capture_id"],
            monitoring["windows"][-1]["capture_id"],
        )

    def test_risk_combines_traffic_port_scan_and_connection_evidence(self):
        records = [packet(index, port=80) for index in range(11)]
        scan_source_mac = "02:aa:bb:cc:dd:ee"
        scan_identity = _verified_identity("test-client", scan_source_mac)
        records.extend(
            packet(
                index + 11,
                port=10000 + index,
                source={
                    "source_ip": "198.51.100.3",
                    "source_mac": scan_source_mac,
                    "classification": {
                        "classification": "EXPECTED",
                        "source_identity": scan_identity,
                        "destination_identity": _verified_identity(
                            "gateway-ethernet",
                            "02:00:00:00:00:01",
                        ),
                        "explanation": "Verified source identity.",
                    },
                },
            )
            for index in range(11)
        )

        def fake_observe(component_id, duration, interval, **kwargs):
            run_id = kwargs["run_id"]
            index = kwargs["window_index_start"]
            window = observation_window(
                run_id,
                index,
                records,
                traffic_anomaly=True,
            )
            receiver._MONITOR_STOP_EVENT.set()
            return [window]

        with (
            patch("gateway.receiver.observe_scapy_window", side_effect=fake_observe),
            patch("gateway.receiver.Thread", ImmediateThread),
            patch.object(
                receiver._ESP32_2_SERIAL_MANAGER,
                "send_indicators",
                return_value="test-indicator-command",
            ) as indicator_send,
            patch("gateway.receiver.Timer"),
        ):
            self.client.post("/api/monitoring/start", json=start_payload())

        state = self.client.get("/api/dashboard").get_json()["monitoring"]
        # The active risk score uses flow rules and connection attempts;
        # port-scan findings remain available as diagnostics only.
        self.assertEqual(state["risk_assessment"]["overall_score"], 35)
        self.assertEqual(state["risk_assessment"]["risk_level"], "SUSPICIOUS")
        self.assertEqual(len(state["port_scan_findings"]), 1)
        self.assertEqual(len(state["connection_attempt_findings"]), 1)
        self.assertNotIn(
            "possible_port_scan",
            [signal["signal"] for signal in state["risk_assessment"]["signals"]],
        )
        indicator_send.assert_called_once_with(
            red=True, yellow=False, green=False, buzzer=True,
        )
        alerts = self.client.get("/api/dashboard").get_json()["security_alerts"]
        self.assertEqual(
            [alert["detection_type"] for alert in alerts],
            ["traffic_volume_spike", "traffic_flood"],
        )

    def test_detector_deduplication_is_scoped_to_capture_id(self):
        repeated_first = packet(0)
        repeated_second = deepcopy(repeated_first)
        repeated_second["timestamp"] = "12:00:01.000001"

        def fake_observe(_component_id, _duration, _interval, **kwargs):
            index = kwargs["window_index_start"]
            record = repeated_first if index == 0 else repeated_second
            run_id = kwargs["run_id"]
            result = observation_window(run_id, index, [record])
            if index == 1:
                receiver._MONITOR_STOP_EVENT.set()
            return [result]

        with (
            patch("gateway.receiver.observe_scapy_window", side_effect=fake_observe),
            patch("gateway.receiver.Thread", ImmediateThread),
        ):
            self.client.post("/api/monitoring/start", json=start_payload())

        state = self.client.get("/api/dashboard").get_json()["monitoring"]
        self.assertEqual(state["connection_attempt_analysis"]["deduplicated_record_count"], 0)
        self.assertEqual(state["evidence_record_count"], 2)
        self.assertNotEqual(
            state["windows"][0]["capture_id"],
            state["windows"][1]["capture_id"],
        )

    def test_duplicate_appearance_in_one_capture_is_deduplicated(self):
        original = packet(0)
        duplicate = deepcopy(original)
        duplicate["appearance"] = 1

        def fake_observe(_component_id, _duration, _interval, **kwargs):
            result = observation_window(
                kwargs["run_id"],
                0,
                [original, duplicate],
            )
            receiver._MONITOR_STOP_EVENT.set()
            return [result]

        with (
            patch("gateway.receiver.observe_scapy_window", side_effect=fake_observe),
            patch("gateway.receiver.Thread", ImmediateThread),
        ):
            self.client.post("/api/monitoring/start", json=start_payload())

        state = self.client.get("/api/dashboard").get_json()["monitoring"]
        self.assertEqual(state["connection_attempt_analysis"]["deduplicated_record_count"], 1)
        self.assertEqual(state["evidence_record_count"], 2)

    def test_fallback_records_are_skipped_and_not_mixed_with_native_timestamps(self):
        records = [
            packet(index, port=10000 + index)
            for index in range(10)
        ]
        fallback = packet(
            10,
            port=20000,
            source={"timestamp_source": "fallback"},
        )
        records.append(fallback)

        def fake_observe(_component_id, _duration, _interval, **kwargs):
            result = observation_window(kwargs["run_id"], 0, records)
            receiver._MONITOR_STOP_EVENT.set()
            return [result]

        with (
            patch("gateway.receiver.observe_scapy_window", side_effect=fake_observe),
            patch("gateway.receiver.Thread", ImmediateThread),
        ):
            self.client.post("/api/monitoring/start", json=start_payload())

        state = self.client.get("/api/dashboard").get_json()["monitoring"]
        scan = state["port_scan_analysis"]
        attempts = state["connection_attempt_analysis"]
        self.assertEqual(scan["skipped_record_count"], 1)
        self.assertEqual(attempts["skipped_record_count"], 1)
        self.assertIn("fallback", " ".join(scan["skipped_reasons"]))
        self.assertEqual(state["port_scan_findings"], [])
        self.assertEqual(state["connection_attempt_findings"], [])

    def test_missing_scapy_baseline_keeps_flow_rules_unevaluated(self):
        def fake_observe(_component_id, _duration, _interval, **kwargs):
            result = observation_window(kwargs["run_id"], 0, [])
            receiver._MONITOR_STOP_EVENT.set()
            return [result]

        with (
            patch("gateway.receiver.load_scapy_flow_baseline_thresholds",
                  side_effect=ValueError("Scapy baseline missing")),
            patch("gateway.receiver.observe_scapy_window", side_effect=fake_observe),
            patch("gateway.receiver.Thread", ImmediateThread),
        ):
            self.client.post("/api/monitoring/start", json=start_payload())
        monitoring = self.client.get("/api/dashboard").get_json()["monitoring"]
        self.assertEqual(monitoring["flow_traffic_rule_analysis"]["status"], "unevaluated")
        self.assertIsNone(monitoring["risk_assessment"]["overall_score"])

    def test_event_gap_makes_flow_and_detector_results_incomplete(self):
        def fake_observe(_component_id, _duration, _interval, **kwargs):
            result = observation_window(kwargs["run_id"], 0, [])
            result["capture_window"].update({
                "event_sequence_complete": False,
                "missing_event_count": 2,
            })
            result["flow_traffic_measurement"].update({
                "status": "incomplete",
                "baseline_eligible": False,
                "capture_completeness": "unknown",
                "packets_per_second": None,
                "bytes_per_second": None,
                "incomplete_reasons": ["lost local event IDs"],
            })
            receiver._MONITOR_STOP_EVENT.set()
            return [result]

        with (
            patch("gateway.receiver.observe_scapy_window", side_effect=fake_observe),
            patch("gateway.receiver.Thread", ImmediateThread),
        ):
            self.client.post("/api/monitoring/start", json=start_payload())
        monitoring = self.client.get("/api/dashboard").get_json()["monitoring"]
        self.assertEqual(monitoring["flow_traffic_rule_analysis"]["status"], "unevaluated")
        self.assertFalse(monitoring["port_scan_analysis"]["observation_complete"])
        self.assertFalse(monitoring["connection_attempt_analysis"]["observation_complete"])
        self.assertIsNone(monitoring["risk_assessment"]["overall_score"])

    def test_worker_error_is_visible_and_previous_data_is_not_fabricated(self):
        with (
            patch(
                "gateway.receiver.observe_scapy_window",
                side_effect=PortObservationError("PktMon stop failed"),
            ),
            patch("gateway.receiver.Thread", ImmediateThread),
        ):
            response = self.client.post(
                "/api/monitoring/start",
                json=start_payload(),
            )

        monitoring = self.client.get("/api/dashboard").get_json()["monitoring"]
        self.assertEqual(response.status_code, 202)
        self.assertEqual(monitoring["status"], "failed")
        self.assertIn("PktMon stop failed", monitoring["reason"])
        self.assertEqual(monitoring["window_count"], 0)
        self.assertIsNone(monitoring["risk_assessment"])

    def test_capture_ids_match_window_packets_and_detector_evidence(self):
        records = [packet(index, port=10000 + index) for index in range(11)]

        def fake_observe(_component_id, _duration, _interval, **kwargs):
            result = observation_window(kwargs["run_id"], 0, records)
            receiver._MONITOR_STOP_EVENT.set()
            return [result]

        with (
            patch("gateway.receiver.observe_scapy_window", side_effect=fake_observe),
            patch("gateway.receiver.Thread", ImmediateThread),
        ):
            self.client.post("/api/monitoring/start", json=start_payload())

        payload = self.client.get("/api/dashboard").get_json()
        monitoring = payload["monitoring"]
        capture_id = monitoring["windows"][0]["capture_id"]
        self.assertTrue(all(
            packet_record["capture_id"] == capture_id
            for packet_record in monitoring["windows"][0]["observations"]
        ))
        self.assertEqual(
            monitoring["port_scan_findings"][0]["capture_ids"],
            [capture_id],
        )
        self.assertEqual(
            monitoring["risk_assessment"]["capture_ids"],
            [capture_id],
        )
        self.assertEqual(
            monitoring["traffic_measurement"]["received_packets_per_second"],
            7.0,
        )
        self.assertIn("flow_traffic_rule_analysis", monitoring["windows"][0])
        self.assertEqual(
            monitoring["flow_traffic_rule_analysis"],
            monitoring["windows"][0]["flow_traffic_rule_analysis"],
        )
        self.assertEqual(
            monitoring["traffic_measurement"]["measurement_source"],
            "windows_ethernet_counters",
        )


if __name__ == "__main__":
    unittest.main()
