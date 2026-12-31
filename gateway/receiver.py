"""HTTP receiver and dashboard API for the Cybersecurity Gateway."""

from collections import deque
from copy import deepcopy
from datetime import datetime, timezone
import ipaddress
from pathlib import Path
from math import floor, isfinite
import multiprocessing
from queue import Empty
from threading import Event, Lock, Thread as _SamplingThread, Thread, Timer
import atexit
import time
import uuid

from flask import Flask, jsonify, render_template, request
from werkzeug.exceptions import BadRequest, RequestEntityTooLarge

from gateway.connection_attempts import detect_connection_attempts
from gateway.device_inventory import DeviceInventory, ESP32_MAC
from gateway.network_config import LAPTOP_IP, NETWORK
from gateway.traffic_policy import TrafficPolicy
from gateway.features import FeatureExtractionError, extract_features
from gateway.link_stats import LinkStatsError, read_ethernet2_counters, rates_from_readings
from gateway.live_packet_capture import LivePacketCapture, _npcap_interface_name
from gateway.live_packet_capture import (
    ETHERNET2_DESCRIPTION,
    ETHERNET2_INDEX,
    ETHERNET2_IP,
    ETHERNET2_MAC,
    ETHERNET2_NAME,
)
from gateway.quiet_baseline import (
    collect_scapy_flow_baseline,
    scapy_baseline_window_provider,
)
from gateway.port_scan import detect_port_scans
from gateway.port_observe import (
    PortObservationError,
    observe_scapy_window as _observe_scapy_window,
    _evaluate_window_scapy_flow_rules,
)
from gateway.risk_assessment import assess_current_window_risk, assess_risk
from gateway.rules import (
    BaselineError,
    DEFAULT_SCAPY_FLOW_BASELINE_PATH,
    ScapyFlowBaselineThresholds,
    load_scapy_flow_baseline_thresholds,
)
from gateway.serial_manager import Esp32SerialManager, SerialManagerError
from gateway.esp32_bridge import Esp32BridgeServer, DEFAULT_BRIDGE_PORT
from gateway.security import (
    authentication_required_response,
    request_is_authorized,
)
from gateway.security_config import configured_ipv4, configured_secret


PROJECT_ROOT = Path(__file__).resolve().parents[1]
GATEWAY_AUTH_TOKEN = configured_secret("GATEWAY_AUTH_TOKEN")
ESP32_TELEMETRY_TOKEN = configured_secret("GATEWAY_ESP32_TOKEN")
BRIDGE_AUTH_TOKEN = configured_secret("GATEWAY_BRIDGE_TOKEN")
GATEWAY_BIND_HOST = configured_ipv4("GATEWAY_BIND_HOST", "127.0.0.1")
BRIDGE_BIND_HOST = configured_ipv4("GATEWAY_BRIDGE_HOST", "127.0.0.1")
TELEMETRY_STALE_SECONDS = 15
OBSERVATION_STALE_SECONDS = 120
MONITORING_MAX_WINDOW_SECONDS = 10
MONITORING_WINDOW_SECONDS = 5
SESSION_EVIDENCE_RETENTION_SECONDS = 60
MAX_SESSION_EVIDENCE_RECORDS = 20000
MAX_SESSION_WINDOWS = 64
MAX_PACKETS_PER_WINDOW = 200
MAX_DASHBOARD_PACKETS = 100
MAX_SECURITY_ALERTS = 200
LIVE_TRAFFIC_SAMPLE_INTERVAL_SECONDS = 1.0
MAX_LIVE_TRAFFIC_SAMPLES = 180
SCAPY_BASELINE_DURATION_SECONDS = 100
SCAPY_BASELINE_WINDOW_SECONDS = 5
SCAPY_BASELINE_MINIMUM_SAMPLES = 20
TRAFFIC_DEMO_DURATION_SECONDS = 10.0
TRAFFIC_DEMO_SETUP_TIMEOUT_SECONDS = 5.0
TRAFFIC_DEMO_COMPLETION_GRACE_SECONDS = 1.0
TRAFFIC_DEMO_MAX_PACKETS = 100
TRAFFIC_DEMO_MAX_PAYLOAD_BYTES = 1200
TRAFFIC_DEMO_UDP_PORT = 65000
TRAFFIC_DEMO_PACKET_OVERHEAD_BYTES = 42
TRAFFIC_DEMO_SMALL_PAYLOAD_BYTES = 0
TRAFFIC_DEMO_MAX_MEASUREMENT_WINDOW_SECONDS = 5.25
TRAFFIC_DEMO_THRESHOLD_MARGIN = 1.20
TRAFFIC_DEMO_BUZZER_PULSE_SECONDS = 0.25
BUZZER_OFF_RETRY_SECONDS = 1.0
CAPTURE_STARTUP_TIMEOUT_SECONDS = 10.0

app = Flask(
    __name__,
    template_folder=str(PROJECT_ROOT / "templates"),
    static_folder=str(PROJECT_ROOT / "static"),
)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024


@app.before_request
def require_request_authentication():
    if request.endpoint == "receive_telemetry":
        if request_is_authorized(ESP32_TELEMETRY_TOKEN):
            return None
        return authentication_required_response(
            'Bearer realm="ESP32 telemetry"'
        )

    if request.endpoint is None or request_is_authorized(
        GATEWAY_AUTH_TOKEN,
        allow_basic=True,
    ):
        return None
    return authentication_required_response(
        'Basic realm="IoT Cybersecurity Gateway"'
    )


_STATE_LOCK = Lock()
_DEVICE_INVENTORY = DeviceInventory()
_STATE = {
    "telemetry": None,
    "monitoring": {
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
        "live_traffic_samples": [],
        "live_traffic_status": {"status": "unavailable", "reason": "No live sample yet."},
    },
}
_MONITOR_STOP_EVENT = None
_MONITOR_THREAD = None
_MONITOR_ACTIVE = False
_BACKEND_START_LOCK = Lock()
_BACKEND_SERVICES_STARTED = False
_TRAFFIC_DEMO_LOCK = Lock()
_TRAFFIC_DEMO_STATE = {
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
    "ignored_button_count": 0,
}
_INDICATOR_LOCK = Lock()
_LAST_INDICATOR_STATE = None
_LATEST_INDICATOR_STATE = None
_BUZZER_TIMER = None
_BUZZER_PULSE_ID = 0
_ACTIVE_RED_RULES = set()
_RED_DEMO_LATCHES = {}
_SECURITY_ALERT_LOCK = Lock()
_SECURITY_ALERT_HISTORY = deque(maxlen=MAX_SECURITY_ALERTS)
_ACTIVE_SECURITY_ALERT_RULES = set()


def _on_esp32_2_button_event(event):
    _start_traffic_demo(event)


def _on_esp32_2_command_ack(acknowledgment):
    """Retain every matching command ACK, including delayed prior commands."""
    command_id = acknowledgment.get("command_id")
    with _INDICATOR_LOCK:
        with _TRAFFIC_DEMO_LOCK:
            acknowledgments = _TRAFFIC_DEMO_STATE.setdefault(
                "indicator_acknowledgments", []
            )
            acknowledgments.append(deepcopy(acknowledgment))
            del acknowledgments[:-32]
            if _TRAFFIC_DEMO_STATE.get("indicator_command_id") == command_id:
                _TRAFFIC_DEMO_STATE.update({
                    "indicator_write_status": "hardware_acknowledged",
                    "indicator_error": None,
                    "hardware_acknowledged": True,
                })


_ESP32_2_SERIAL_MANAGER = Esp32SerialManager(
    button_event_callback=_on_esp32_2_button_event,
    command_ack_callback=_on_esp32_2_command_ack,
)
_ESP32_2_BRIDGE_SERVER = Esp32BridgeServer(
    _ESP32_2_SERIAL_MANAGER,
    host=BRIDGE_BIND_HOST,
    auth_token=BRIDGE_AUTH_TOKEN,
)
_LIVE_PACKET_CAPTURE = LivePacketCapture()
_MONITOR_EVENT_CURSOR = 0
atexit.register(_LIVE_PACKET_CAPTURE.stop)
atexit.register(_ESP32_2_BRIDGE_SERVER.stop)
_SCAPY_BASELINE_LOCK = Lock()
_SCAPY_BASELINE_THREAD = None
_SCAPY_BASELINE_STATUS = {
    "status": "idle",
    "started_at": None,
    "completed_at": None,
    "duration_seconds": SCAPY_BASELINE_DURATION_SECONDS,
    "window_seconds": SCAPY_BASELINE_WINDOW_SECONDS,
    "minimum_valid_samples": SCAPY_BASELINE_MINIMUM_SAMPLES,
    "valid_samples": 0,
    "output_path": str(DEFAULT_SCAPY_FLOW_BASELINE_PATH),
    "error_reason": None,
}


class TelemetryValidationError(ValueError):
    """An ESP32 telemetry message does not match the supported contract."""


def _start_traffic_demo(event):
    """Start one bounded Scapy sender worker for a validated button event."""
    if not isinstance(event, dict) or event.get("button") not in (1, 2):
        return False
    with _TRAFFIC_DEMO_LOCK:
        if _TRAFFIC_DEMO_STATE["status"] == "running":
            _TRAFFIC_DEMO_STATE["ignored_button_count"] += 1
            return False
        _TRAFFIC_DEMO_STATE.update({
            "status": "running",
            "button": event["button"],
            "started_at": _utc_string(),
            "completed_at": None,
            "packets_sent": 0,
            "reason": None,
            "detection_status": "awaiting_monitoring",
            "detection_results": [],
        })
        worker = Thread(
            target=_traffic_demo_worker,
            args=(event["button"],),
            daemon=True,
            name="esp32-2-traffic-demo",
        )
        try:
            worker.start()
        except RuntimeError as error:
            _TRAFFIC_DEMO_STATE.update({
                "status": "failed",
                "completed_at": _utc_string(),
                "reason": f"could not start traffic scenario: {error}",
            })
            return False
    return True


def _traffic_demo_plan(button, thresholds):
    """Return a bounded, threshold-derived 10-second UDP scenario or a reason."""
    if button not in (1, 2):
        return None, "button must be 1 or 2"
    destination_ip = _DEVICE_INVENTORY.confirmed_esp32_ip_is_fresh(
        OBSERVATION_STALE_SECONDS
    )
    if destination_ip is None:
        return None, "ESP32-1 IP is not confirmed by recent telemetry evidence"
    packet_threshold = getattr(thresholds, "packet_rate_threshold", None)
    byte_threshold = getattr(thresholds, "byte_rate_threshold", None)
    if any(
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not isfinite(value)
        or value <= 0
        for value in (packet_threshold, byte_threshold)
    ):
        return None, "loaded Scapy flow thresholds are invalid"
    expected_interface = (
        ETHERNET2_NAME,
        ETHERNET2_DESCRIPTION,
        ETHERNET2_INDEX,
        ETHERNET2_IP,
        ETHERNET2_MAC,
    )
    if getattr(thresholds, "interface_identity", None) != expected_interface:
        return None, "Scapy baseline is not scoped to the verified capture adapter"

    window_seconds = TRAFFIC_DEMO_MAX_MEASUREMENT_WINDOW_SECONDS
    margin = TRAFFIC_DEMO_THRESHOLD_MARGIN
    # Rates are packet/byte counts divided by the actual measurement elapsed
    # time. Plan against a 5.25-second window and a 20% threshold margin.
    if button == 1:
        packets_per_window = floor(packet_threshold * margin * window_seconds) + 1
        payload_bytes = TRAFFIC_DEMO_SMALL_PAYLOAD_BYTES
        if packets_per_window / window_seconds < packet_threshold * margin:
            return None, "packet-rate margin cannot be met by this plan"
        if (
            packets_per_window * TRAFFIC_DEMO_PACKET_OVERHEAD_BYTES
            / window_seconds >= byte_threshold
        ):
            return None, "minimum-size packets would also exceed the byte-rate threshold"
    else:
        # Stay well below the packet-rate threshold, including one packet of
        # window-boundary variation.
        packets_per_window = min(50, floor(packet_threshold * 2.5))
        if (
            packets_per_window < 1
            or (packets_per_window + 1) / 5.0 >= packet_threshold
        ):
            return None, "no bounded integer packet rate is below the flood threshold"
        required_frame_bytes = (
            byte_threshold * margin * window_seconds / packets_per_window
        )
        payload_bytes = max(
            64,
            floor(required_frame_bytes - TRAFFIC_DEMO_PACKET_OVERHEAD_BYTES) + 1,
        )
        if (
            packets_per_window * 2 > TRAFFIC_DEMO_MAX_PACKETS
            or packets_per_window * (
                TRAFFIC_DEMO_PACKET_OVERHEAD_BYTES + payload_bytes
            ) / window_seconds < byte_threshold * margin
        ):
            return None, "byte-rate margin cannot be met within packet limits"

    packet_count = packets_per_window * 2
    if packet_count > TRAFFIC_DEMO_MAX_PACKETS:
        return None, "packet-rate threshold requires more than 100 packets"
    if payload_bytes > TRAFFIC_DEMO_MAX_PAYLOAD_BYTES:
        return None, "byte-rate threshold requires a payload larger than the safe cap"
    return {
        "button": button,
        "duration_seconds": TRAFFIC_DEMO_DURATION_SECONDS,
        "packets_per_five_seconds": packets_per_window,
        "packet_count": packet_count,
        "payload_bytes": payload_bytes,
        "destination_ip": destination_ip,
        "destination_port": TRAFFIC_DEMO_UDP_PORT,
        "interface_name": ETHERNET2_NAME,
        "interval_seconds": 5.0 / packets_per_window,
        "rate_calculation_window_seconds": window_seconds,
        "threshold_margin": margin,
        "expected_packet_rate": packets_per_window / window_seconds,
        "expected_byte_rate": (
            packets_per_window
            * (TRAFFIC_DEMO_PACKET_OVERHEAD_BYTES + payload_bytes)
            / window_seconds
        ),
    }, None


def _traffic_demo_worker(button):
    try:
        thresholds = load_scapy_flow_baseline_thresholds()
        plan, reason = _traffic_demo_plan(button, thresholds)
        if plan is None:
            _finish_traffic_demo("unavailable", reason=reason)
            return
        capture_snapshot = _LIVE_PACKET_CAPTURE.snapshot()
        capture_status = capture_snapshot.get("status")
        if not isinstance(capture_status, dict) or capture_status.get("status") != "available":
            _finish_traffic_demo(
                "unavailable",
                reason="the existing local Scapy capture is not available",
            )
            return
        confirmed_ip = _DEVICE_INVENTORY.confirmed_esp32_ip_is_fresh(
            OBSERVATION_STALE_SECONDS
        )
        if confirmed_ip is None or plan.get("destination_ip") != confirmed_ip:
            _finish_traffic_demo(
                "unavailable",
                reason="ESP32-1 IP confirmation is missing, stale, or changed",
            )
            return
        interface = _LIVE_PACKET_CAPTURE._resolve_interface()
        result = _send_scapy_demo_packets(plan, interface)
        _finish_traffic_demo(
            result["status"],
            packets_sent=result["confirmed_packets"],
            transmission_status=result["transmission_status"],
            unknown_in_flight_packet=result["unknown_in_flight_packet"],
            reason=result.get("reason"),
        )
    except (BaselineError, OSError, RuntimeError, TypeError, ValueError) as error:
        _finish_traffic_demo("unavailable", reason=str(error))
    except Exception as error:
        _finish_traffic_demo("failed", reason=str(error))


def _send_scapy_demo_packets(plan, interface):
    """Run the bounded Scapy sender in a process with a hard deadline."""
    interface_name = getattr(interface, "name", None)
    npcap_interface_name = _npcap_interface_name(interface)
    confirmed_ip = _DEVICE_INVENTORY.confirmed_esp32_ip_is_fresh(
        OBSERVATION_STALE_SECONDS
    )
    if (
        interface_name != ETHERNET2_NAME
        or npcap_interface_name is None
        or not _valid_traffic_demo_plan(plan)
        or confirmed_ip is None
        or plan.get("destination_ip") != confirmed_ip
    ):
        return {
            "status": "unavailable",
            "confirmed_packets": 0,
            "transmission_status": "not_started",
            "unknown_in_flight_packet": False,
            "reason": "traffic plan, verified capture adapter, or fresh ESP32 IP confirmation is invalid",
        }
    return _run_scapy_demo_process(plan, npcap_interface_name)


def _valid_traffic_demo_plan(plan):
    if not isinstance(plan, dict):
        return False
    packet_count = plan.get("packet_count")
    payload_bytes = plan.get("payload_bytes")
    duration = plan.get("duration_seconds")
    interval = plan.get("interval_seconds")
    return (
        plan.get("interface_name") == ETHERNET2_NAME
        and _is_safe_esp32_target_ip(plan.get("destination_ip"))
        and plan.get("destination_port") == TRAFFIC_DEMO_UDP_PORT
        and isinstance(packet_count, int)
        and not isinstance(packet_count, bool)
        and 1 <= packet_count <= TRAFFIC_DEMO_MAX_PACKETS
        and isinstance(payload_bytes, int)
        and not isinstance(payload_bytes, bool)
        and 0 <= payload_bytes <= TRAFFIC_DEMO_MAX_PAYLOAD_BYTES
        and isinstance(duration, (int, float))
        and not isinstance(duration, bool)
        and 0 < duration <= TRAFFIC_DEMO_DURATION_SECONDS
        and isinstance(interval, (int, float))
        and not isinstance(interval, bool)
        and isfinite(interval)
        and 0 < interval <= TRAFFIC_DEMO_DURATION_SECONDS
        and interval * (packet_count - 1) <= duration
    )


def _is_safe_esp32_target_ip(value):
    try:
        address = ipaddress.ip_address(value)
    except (TypeError, ValueError):
        return False
    return (
        isinstance(address, ipaddress.IPv4Address)
        and address in NETWORK
        and str(address) not in (
            str(NETWORK.network_address),
            LAPTOP_IP,
            str(NETWORK.broadcast_address),
        )
    )


def _scapy_demo_process(
    plan,
    interface_name,
    progress_queue,
    confirmed_counter,
    ready_event=None,
):
    """Send the bounded scenario through one pre-opened Ethernet socket."""
    from scapy.all import Ether, IP, UDP, Raw, conf

    packet_socket = None
    try:
        if (
            _npcap_interface_name(interface_name) is None
            or not _valid_traffic_demo_plan(plan)
        ):
            raise ValueError("child rejected an invalid or out-of-scope traffic plan")
        frames = []
        for index in range(plan["packet_count"]):
            frame = (
                Ether(src=ETHERNET2_MAC, dst=ESP32_MAC)
                / IP(src=ETHERNET2_IP, dst=plan["destination_ip"])
                / UDP(sport=49152 + (index % 16384), dport=TRAFFIC_DEMO_UDP_PORT)
            )
            if plan["payload_bytes"]:
                frame = frame / Raw(load=b"D" * plan["payload_bytes"])
            frames.append(frame)

        # Explicit Ethernet addresses avoid ARP. Reuse one Npcap socket instead
        # of opening and closing a layer-2 socket for every individual packet.
        packet_socket = conf.L2socket(iface=interface_name)
        if ready_event is not None:
            ready_event.set()
        for index, frame in enumerate(frames):
            packet_socket.send(frame)
            confirmed_counter.value += 1
            if index + 1 < len(frames):
                time.sleep(plan["interval_seconds"])
    except Exception as error:
        progress_queue.put(str(error))
    finally:
        if packet_socket is not None:
            try:
                packet_socket.close()
            except Exception as error:
                progress_queue.put(f"could not close Scapy sender socket: {error}")


def _run_scapy_demo_process(
    plan,
    interface_name,
    *,
    process_context=None,
    monotonic=time.monotonic,
    sleep=time.sleep,
):
    context = process_context or multiprocessing.get_context("spawn")
    progress_queue = context.Queue()
    confirmed_counter = context.RawValue("i", 0)
    ready_event = context.Event()
    process = context.Process(
        target=_scapy_demo_process,
        args=(plan, interface_name, progress_queue, confirmed_counter, ready_event),
        name="ethernet2-scapy-traffic-demo-sender",
        daemon=True,
    )
    setup_timed_out = False
    timed_out = False
    error_message = None
    process_started = False
    try:
        process.start()
        process_started = True
        setup_deadline = monotonic() + TRAFFIC_DEMO_SETUP_TIMEOUT_SECONDS
        while process.is_alive() and not ready_event.is_set():
            try:
                error_message = progress_queue.get_nowait()
                break
            except Empty:
                pass
            remaining = setup_deadline - monotonic()
            if remaining <= 0:
                setup_timed_out = True
                break
            sleep(min(0.02, remaining))

        if setup_timed_out or (not ready_event.is_set() and error_message is None):
            if process.is_alive():
                process.terminate()
                process.join(timeout=0.5)
                if process.is_alive():
                    process.kill()
                    process.join(timeout=0.5)

        # The 10-second limit covers the bounded send schedule, not Windows
        # spawn, Scapy import, or opening the interface's single send socket.
        schedule_deadline = monotonic() + TRAFFIC_DEMO_DURATION_SECONDS
        total_deadline = schedule_deadline + TRAFFIC_DEMO_COMPLETION_GRACE_SECONDS
        while True:
            process_alive = process.is_alive()
            now = monotonic()
            if not process_alive:
                if now > total_deadline:
                    timed_out = True
                break
            if not ready_event.is_set():
                break
            try:
                if error_message is None:
                    error_message = progress_queue.get_nowait()
                if error_message is not None:
                    process.terminate()
                    process.join(timeout=0.5)
                    if process.is_alive():
                        process.kill()
                        process.join(timeout=0.5)
                    break
            except Empty:
                pass
            remaining = total_deadline - monotonic()
            if remaining <= 0:
                timed_out = True
                process.terminate()
                process.join(timeout=0.5)
                if process.is_alive():
                    process.kill()
                    process.join(timeout=0.5)
                break
            sleep(min(0.02, remaining))
        process.join(timeout=0.1)
        if error_message is None and not process.is_alive():
            try:
                error_message = progress_queue.get_nowait()
            except Empty:
                pass
    except Exception as error:
        if process_started and process.is_alive():
            process.terminate()
            process.join(timeout=0.5)
            if process.is_alive():
                process.kill()
                process.join(timeout=0.5)
        confirmed = int(confirmed_counter.value)
        return {
            "status": "partial" if confirmed else "failed",
            "confirmed_packets": confirmed,
            "transmission_status": "partial_or_unknown" if confirmed else "unknown",
            "unknown_in_flight_packet": process_started,
            "reason": f"Scapy sender monitoring failed: {error}",
        }
    finally:
        try:
            progress_queue.close()
        except (AttributeError, OSError, ValueError):
            pass

    confirmed = int(confirmed_counter.value)
    if setup_timed_out or (not ready_event.is_set() and error_message is None):
        return {
            "status": "failed",
            "confirmed_packets": confirmed,
            "transmission_status": "failed",
            "unknown_in_flight_packet": False,
            "reason": (
                "Scapy sender setup exceeded the 5-second limit before the "
                "packet schedule started"
            ),
        }
    if timed_out:
        return {
            "status": "partial" if confirmed else "failed",
            "confirmed_packets": confirmed,
            "transmission_status": "partial_or_unknown" if confirmed else "unknown",
            "unknown_in_flight_packet": True,
            "reason": (
                "Scapy sender exceeded the 10-second schedule deadline plus "
                f"{TRAFFIC_DEMO_COMPLETION_GRACE_SECONDS:g}-second completion grace "
                "and was terminated"
            ),
        }
    if error_message is not None or process.exitcode != 0 or confirmed != plan["packet_count"]:
        return {
            "status": "partial" if confirmed else "failed",
            "confirmed_packets": confirmed,
            "transmission_status": "partial_or_unknown" if confirmed else "failed",
            "unknown_in_flight_packet": error_message is not None or confirmed < plan["packet_count"],
            "reason": error_message or f"Scapy sender exited with code {process.exitcode}",
        }
    return {
        "status": "completed",
        "confirmed_packets": confirmed,
        "transmission_status": "all_send_calls_returned",
        "unknown_in_flight_packet": False,
        "reason": None,
    }


def _finish_traffic_demo(
    status,
    *,
    reason=None,
    packets_sent=0,
    transmission_status="not_started",
    unknown_in_flight_packet=False,
):
    completed_at = _utc_string()
    with _TRAFFIC_DEMO_LOCK:
        started_at = _TRAFFIC_DEMO_STATE.get("started_at")
        button = _TRAFFIC_DEMO_STATE.get("button")
        _TRAFFIC_DEMO_STATE.update({
            "status": status,
            "completed_at": completed_at,
            "packets_sent": packets_sent,
            "transmission_status": transmission_status,
            "unknown_in_flight_packet": unknown_in_flight_packet,
            "reason": reason,
        })
        for result in _TRAFFIC_DEMO_STATE.get("detection_results", []):
            if result.get("demo_started_at") == started_at:
                result["demo_completed_at"] = completed_at
    if started_at:
        _mark_red_demo_complete(
            button,
            started_at,
            completed_at,
        )


def _mark_red_demo_complete(button, started_at, completed_at):
    if button not in (1, 2):
        return
    rule_name = "traffic_flood" if button == 1 else "traffic_volume_spike"
    with _INDICATOR_LOCK:
        latch = _RED_DEMO_LATCHES.get(rule_name)
        if latch is not None and latch.get("demo_started_at") == started_at:
            latch["demo_completed_at"] = completed_at


def _parse_utc_timestamp(value):
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


def _record_traffic_demo_detection(
    window_started_at,
    window_completed_at,
    capture_id,
    flow_results,
):
    """Attach only the corresponding measured flow result from an overlapping window."""
    with _TRAFFIC_DEMO_LOCK:
        button = _TRAFFIC_DEMO_STATE.get("button")
        if button not in (1, 2):
            return
        expected_rule = "traffic_flood" if button == 1 else "traffic_volume_spike"
        if _TRAFFIC_DEMO_STATE.get("status") not in ("running", "completed", "partial"):
            return
        demo_started = _parse_utc_timestamp(_TRAFFIC_DEMO_STATE.get("started_at"))
        demo_completed = _parse_utc_timestamp(_TRAFFIC_DEMO_STATE.get("completed_at"))
        window_started = _parse_utc_timestamp(window_started_at)
        window_completed = _parse_utc_timestamp(window_completed_at)
        if None in (demo_started, window_started, window_completed):
            return
        demo_ended = demo_completed or _utc_now()
        if window_completed < demo_started or window_started > demo_ended:
            return

        result = next(
            (
                row for row in flow_results
                if isinstance(row, dict) and row.get("rule_name") == expected_rule
            ),
            None,
        )
        if result is None:
            return
        detection = {
            "capture_id": capture_id,
            "button": button,
            "demo_started_at": _TRAFFIC_DEMO_STATE.get("started_at"),
            "demo_completed_at": _TRAFFIC_DEMO_STATE.get("completed_at"),
            "rule_name": expected_rule,
            "status": (
                "suspicious" if result.get("suspicious") is True
                else "normal" if result.get("suspicious") is False
                else "unevaluated"
            ),
            "measured_value": result.get("measured_value"),
            "threshold": result.get("threshold"),
            "window_completed_at": window_completed_at,
        }
        results = _TRAFFIC_DEMO_STATE.setdefault("detection_results", [])
        if not any(item.get("capture_id") == capture_id for item in results):
            results.append(detection)
            del results[:-20]
        if any(item.get("status") == "suspicious" for item in results):
            _TRAFFIC_DEMO_STATE["detection_status"] = "detected"
        elif detection["status"] == "unevaluated":
            _TRAFFIC_DEMO_STATE["detection_status"] = "unevaluated"
        else:
            _TRAFFIC_DEMO_STATE["detection_status"] = "evaluated_no_detection"


def _risk_indicator_state(
    risk_report,
    *,
    flow_results=None,
    flow_window_valid=None,
    current_assessment_valid=None,
    window_started_at=None,
    window_completed_at=None,
):
    """Map current valid flow findings to indicators without losing alert latches."""
    if flow_results is not None:
        if current_assessment_valid is None:
            current_assessment_valid = flow_window_valid
        if flow_window_valid is not True:
            if _ACTIVE_RED_RULES or (
                isinstance(_LAST_INDICATOR_STATE, dict)
                and _LAST_INDICATOR_STATE.get("red") is True
            ):
                return {"red": True, "yellow": False, "green": False}
            return {"red": False, "yellow": True, "green": False}

        by_rule = {
            row.get("rule_name"): row
            for row in flow_results
            if isinstance(row, dict)
            and row.get("rule_name") in ("traffic_flood", "traffic_volume_spike")
        }
        suspicious_rules = {
            name for name, row in by_rule.items()
            if row.get("suspicious") is True
        }
        window_started = _parse_utc_timestamp(window_started_at)
        window_completed = _parse_utc_timestamp(window_completed_at)

        for rule_name in suspicious_rules:
            _ACTIVE_RED_RULES.add(rule_name)
            button = 1 if rule_name == "traffic_flood" else 2
            with _TRAFFIC_DEMO_LOCK:
                demo = dict(_TRAFFIC_DEMO_STATE)
            demo_started = _parse_utc_timestamp(demo.get("started_at"))
            demo_completed = _parse_utc_timestamp(demo.get("completed_at"))
            demo_end = demo_completed or _utc_now()
            overlaps_demo = (
                demo.get("button") == button
                and demo.get("status") in ("running", "completed", "partial")
                and demo_started is not None
                and window_started is not None
                and window_completed is not None
                and window_completed >= demo_started
                and window_started <= demo_end
            )
            if overlaps_demo:
                _RED_DEMO_LATCHES[rule_name] = {
                    "demo_started_at": demo.get("started_at"),
                    "demo_completed_at": demo.get("completed_at"),
                }

        for rule_name in tuple(_ACTIVE_RED_RULES):
            row = by_rule.get(rule_name)
            if row is None or row.get("suspicious") is not False:
                continue
            if current_assessment_valid is not True:
                continue
            demo_latch = _RED_DEMO_LATCHES.get(rule_name)
            if demo_latch is not None:
                demo_completed = _parse_utc_timestamp(
                    demo_latch.get("demo_completed_at")
                )
                if (
                    demo_completed is None
                    or window_started is None
                    or window_started <= demo_completed
                ):
                    continue
                _RED_DEMO_LATCHES.pop(rule_name, None)
            _ACTIVE_RED_RULES.discard(rule_name)

        if _ACTIVE_RED_RULES:
            return {"red": True, "yellow": False, "green": False}

        if current_assessment_valid is not True:
            return {"red": False, "yellow": True, "green": False}

        # Ignore historical flow alerts for present LED state. Preserve all
        # non-flow warnings and assessment incompleteness for yellow/green.
        current_report = deepcopy(risk_report) if isinstance(risk_report, dict) else {}
        current_report["signals"] = [
            signal for signal in current_report.get("signals", [])
            if not (
                isinstance(signal, dict)
                and signal.get("signal") == "flow_traffic_anomaly_family"
            )
        ]
        current_report["unevaluated_signals"] = [
            signal for signal in current_report.get("unevaluated_signals", [])
            if not (
                isinstance(signal, dict)
                and signal.get("signal") == "flow_traffic_anomaly_family"
            )
        ]
        return _risk_indicator_state(current_report)

    if not isinstance(risk_report, dict):
        return {"red": False, "yellow": True, "green": False}
    status = risk_report.get("assessment_status")
    signals = risk_report.get("signals")
    if isinstance(signals, list):
        flow_alert = any(
            isinstance(signal, dict)
            and signal.get("signal") == "flow_traffic_anomaly_family"
            and any(
                name in ("traffic_flood", "traffic_volume_spike")
                for name in signal.get("detection_names", [])
            )
            for signal in signals
        )
        if flow_alert:
            return {"red": True, "yellow": False, "green": False}
        if status == "complete" and not signals:
            return {"red": False, "yellow": False, "green": True}
    return {"red": False, "yellow": True, "green": False}


def _record_security_alerts(
    capture_id,
    timestamp,
    flow_results,
    risk_report,
    *,
    flow_window_valid,
):
    """Retain one alert per active suspicious flow-rule episode."""
    if flow_window_valid is not True:
        return
    risk_score = None
    risk_level = None
    if isinstance(risk_report, dict):
        score = risk_report.get("overall_score")
        if (
            isinstance(score, (int, float))
            and not isinstance(score, bool)
            and isfinite(score)
            and 0 <= score <= 100
        ):
            risk_score = score
        risk_level = risk_report.get("risk_level")

    with _TRAFFIC_DEMO_LOCK:
        demo = deepcopy(_TRAFFIC_DEMO_STATE)
    demo_results = {
        item.get("rule_name"): item
        for item in demo.get("detection_results", [])
        if item.get("capture_id") == capture_id and item.get("status") == "suspicious"
    }
    with _SECURITY_ALERT_LOCK:
        for result in flow_results:
            if not isinstance(result, dict):
                continue
            rule_name = result.get("rule_name")
            if rule_name not in ("traffic_flood", "traffic_volume_spike"):
                continue
            if result.get("suspicious") is True:
                if rule_name in _ACTIVE_SECURITY_ALERT_RULES:
                    continue
                _ACTIVE_SECURITY_ALERT_RULES.add(rule_name)
                demo_result = demo_results.get(rule_name)
                _SECURITY_ALERT_HISTORY.append({
                    "alert_id": uuid.uuid4().hex,
                    "detection_type": rule_name,
                    "title": (
                        "Traffic flood"
                        if rule_name == "traffic_flood"
                        else "Traffic volume spike"
                    ),
                    "timestamp": timestamp,
                    "severity": risk_level,
                    "risk_score": risk_score,
                    "measured_value": result.get("measured_value"),
                    "threshold": result.get("threshold"),
                    "capture_id": capture_id,
                    "source_ip": None,
                    "button": demo_result.get("button") if demo_result else None,
                    "evidence": {
                        "metric": result.get("metric") or rule_name,
                        "measured_value": result.get("measured_value"),
                        "threshold": result.get("threshold"),
                        "capture_id": capture_id,
                    },
                })
            elif result.get("suspicious") is False:
                _ACTIVE_SECURITY_ALERT_RULES.discard(rule_name)


def _security_alert_snapshot():
    with _SECURITY_ALERT_LOCK:
        return list(reversed(deepcopy(list(_SECURITY_ALERT_HISTORY))))


def _update_esp32_2_indicators(
    risk_report,
    *,
    flow_results=None,
    flow_window_valid=None,
    current_assessment_valid=None,
    window_started_at=None,
    window_completed_at=None,
):
    """Send changed risk states; pulse the buzzer once on entry to red."""
    global _LAST_INDICATOR_STATE, _LATEST_INDICATOR_STATE
    with _INDICATOR_LOCK:
        state = _risk_indicator_state(
            risk_report,
            flow_results=flow_results,
            flow_window_valid=flow_window_valid,
            current_assessment_valid=current_assessment_valid,
            window_started_at=window_started_at,
            window_completed_at=window_completed_at,
        )
        if state == _LAST_INDICATOR_STATE:
            return False
        buzzer = bool(state["red"])
        _LATEST_INDICATOR_STATE = dict(state)
        if buzzer:
            pulse_id = _replace_buzzer_off_timer(state)
        else:
            pulse_id = _BUZZER_PULSE_ID
        try:
            command_id = _ESP32_2_SERIAL_MANAGER.send_indicators(
                **state,
                buzzer=buzzer,
            )
        except (SerialManagerError, ValueError) as error:
            _set_indicator_write_status("write_failed", str(error), None)
            return False
        _LAST_INDICATOR_STATE = dict(state)
        _set_indicator_write_status(
            "write_completed_ack_pending",
            None,
            command_id,
        )
        if buzzer and pulse_id is None:
            _set_indicator_write_status(
                "buzzer_firmware_timeout_fallback",
                "backend pulse timer could not start; firmware timeout remains active",
                command_id,
            )
        # A pending pulse timer remains armed after a non-RED command. That
        # command requests buzzer OFF immediately, and the timer sends a
        # second OFF command at the bounded pulse deadline if the first write
        # was delayed or failed.
        return True


def _replace_buzzer_off_timer(state):
    """Start a new bounded OFF deadline and invalidate older callbacks."""
    global _BUZZER_TIMER, _BUZZER_PULSE_ID
    _BUZZER_PULSE_ID += 1
    pulse_id = _BUZZER_PULSE_ID
    if _BUZZER_TIMER is not None:
        _BUZZER_TIMER.cancel()
    timer = Timer(
        TRAFFIC_DEMO_BUZZER_PULSE_SECONDS,
        _finish_buzzer_pulse,
        args=(dict(state), pulse_id),
    )
    timer.daemon = True
    _BUZZER_TIMER = timer
    try:
        timer.start()
    except RuntimeError:
        _BUZZER_TIMER = None
        return None
    return pulse_id


def _set_indicator_write_status(status, error, command_id):
    with _TRAFFIC_DEMO_LOCK:
        _TRAFFIC_DEMO_STATE["indicator_write_status"] = status
        _TRAFFIC_DEMO_STATE["indicator_error"] = error
        _TRAFFIC_DEMO_STATE["indicator_command_id"] = command_id
        _TRAFFIC_DEMO_STATE["hardware_acknowledged"] = False


def _finish_buzzer_pulse(state, pulse_id):
    global _BUZZER_TIMER
    with _INDICATOR_LOCK:
        if pulse_id != _BUZZER_PULSE_ID:
            return
        led_state = dict(_LATEST_INDICATOR_STATE or state)
        try:
            command_id = _ESP32_2_SERIAL_MANAGER.send_indicators(
                **led_state,
                buzzer=False,
            )
        except (SerialManagerError, ValueError) as error:
            _set_indicator_write_status(
                "off_write_failed_retry_pending_firmware_timeout_fallback",
                f"buzzer OFF write failed; will retry after reconnect; firmware timeout remains active: {error}",
                None,
            )
            timer = Timer(
                BUZZER_OFF_RETRY_SECONDS,
                _finish_buzzer_pulse,
                args=(led_state, pulse_id),
            )
            timer.daemon = True
            _BUZZER_TIMER = timer
            try:
                timer.start()
            except RuntimeError:
                _BUZZER_TIMER = None
        else:
            _set_indicator_write_status(
                "off_write_completed_ack_pending",
                None,
                command_id,
            )
            _BUZZER_TIMER = None


def _utc_now():
    return datetime.now(timezone.utc)


def _utc_string(value=None):
    return (value or _utc_now()).isoformat().replace("+00:00", "Z")


def _age_seconds(timestamp, now):
    if not isinstance(timestamp, str):
        return None
    try:
        parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return max(0.0, (now - parsed).total_seconds())


def _validate_telemetry(payload):
    if not isinstance(payload, dict):
        raise TelemetryValidationError("telemetry body must be a JSON object")
    if payload.get("device") != "ESP32-1":
        raise TelemetryValidationError("device must be ESP32-1")
    try:
        features = extract_features(payload)
    except FeatureExtractionError as error:
        raise TelemetryValidationError(str(error)) from error
    return features


def _append_history_limit_diagnostic(report, dropped_count):
    if not dropped_count:
        return
    report["skipped_record_count"] = (
        report.get("skipped_record_count", 0) + dropped_count
    )
    reasons = report.setdefault("skipped_reasons", {})
    reasons["session_evidence_record_limit"] = (
        reasons.get("session_evidence_record_limit", 0) + dropped_count
    )


def _trim_evidence_history(history, now, retention_seconds):
    while (
        history
        and now - history[0]["completed_monotonic"] > retention_seconds
    ):
        history.popleft()

    record_count = sum(len(entry["records"]) for entry in history)
    dropped_count = 0
    while record_count > MAX_SESSION_EVIDENCE_RECORDS and history:
        excess = record_count - MAX_SESSION_EVIDENCE_RECORDS
        oldest = history[0]
        if not oldest["records"]:
            history.popleft()
            continue
        remove_count = min(excess, len(oldest["records"]))
        del oldest["records"][:remove_count]
        record_count -= remove_count
        dropped_count += remove_count
        if not oldest["records"]:
            history.popleft()
    return record_count, dropped_count


def _public_window(window, detector_records):
    result = deepcopy(window)
    for field in (
        "_detector_input_records",
        "port_scan_analysis",
        "connection_attempt_analysis",
        "risk_assessment",
    ):
        result.pop(field, None)

    observations = result.get("observations", [])
    if not isinstance(observations, list):
        raise PortObservationError("observer returned invalid packet observations")
    observation_count = result.pop("_observation_count", len(observations))
    result["observation_count"] = observation_count
    result["observation_truncated_count"] = max(
        0,
        observation_count - MAX_PACKETS_PER_WINDOW,
    )
    result["observations"] = deepcopy(
        observations[-MAX_PACKETS_PER_WINDOW:]
    )
    result["destination_ports"] = sorted(
        {
            record["destination_port"]
            for record in detector_records
            if isinstance(record.get("destination_port"), int)
            and not isinstance(record.get("destination_port"), bool)
        }
    )
    result["protocols"] = sorted(
        {
            record["transport"]
            for record in detector_records
            if isinstance(record.get("transport"), str)
        }
    )
    return result


def _aggregate_traffic_analysis(windows):
    traffic_windows = []
    baseline_errors = []
    baseline_available = True
    for window in windows:
        rules = window.get("traffic_rule_analysis")
        if not isinstance(rules, dict):
            raise PortObservationError(
                "observer window is missing traffic-rule analysis"
            )
        if rules.get("baseline_status") != "available":
            baseline_available = False
            if rules.get("baseline_error"):
                baseline_errors.append(str(rules["baseline_error"]))
        results = rules.get("results")
        if not isinstance(results, list):
            raise PortObservationError(
                "observer window has invalid traffic-rule results"
            )
        traffic_windows.append(
            {
                "window_index": window.get("window_index"),
                "capture_id": window.get("capture_id"),
                "timestamp_utc": window.get("timestamp_utc"),
                "measurement": window.get("traffic_measurement"),
                "traffic_rule_results": results,
            }
        )
    return {
        "baseline_status": "available" if baseline_available else "unavailable",
        "baseline_error": "; ".join(dict.fromkeys(baseline_errors)) or None,
        "window_count": len(traffic_windows),
        "windows": traffic_windows,
    }


def _aggregate_flow_traffic_analysis(windows):
    traffic_windows = []
    baseline_errors = []
    baseline_available = True
    for window in windows:
        rules = window.get("flow_traffic_rule_analysis")
        if not isinstance(rules, dict):
            baseline_available = False
            baseline_errors.append("flow-aware rule analysis is missing")
            rules = {"results": []}
        if rules.get("baseline_status") != "available":
            baseline_available = False
            if rules.get("baseline_error"):
                baseline_errors.append(str(rules["baseline_error"]))
        measurement = window.get("flow_traffic_measurement")
        capture_window = window.get("capture_window")
        valid_flow_window = (
            rules.get("status") == "evaluated"
            and rules.get("baseline_status") == "available"
            and rules.get("evidence_status") == "event_sequence_observed"
            and rules.get("measurement_status") == "measured"
            and isinstance(measurement, dict)
            and measurement.get("status") == "measured"
            and measurement.get("baseline_eligible") is True
            and isinstance(capture_window, dict)
            and capture_window.get("event_sequence_complete") is True
            and capture_window.get("missing_event_count") == 0
            and isinstance(capture_window.get("capture_status"), dict)
            and capture_window["capture_status"].get("status") == "available"
        )
        risk_measurement = dict(measurement) if isinstance(measurement, dict) else {}
        risk_measurement["flow_measurement_status"] = risk_measurement.get("status")
        risk_measurement["status"] = "measured" if valid_flow_window else "incomplete"
        traffic_windows.append(
            {
                "window_index": window.get("window_index"),
                "capture_id": window.get("capture_id"),
                "timestamp_utc": window.get("timestamp_utc"),
                "measurement": risk_measurement,
                "traffic_rule_results": rules.get("results", []),
            }
        )
    return {
        "baseline_status": "available" if baseline_available else "unavailable",
        "baseline_error": "; ".join(dict.fromkeys(baseline_errors)) or None,
        "window_count": len(traffic_windows),
        "windows": traffic_windows,
    }


def _set_monitor_error(session_id, error):
    with _STATE_LOCK:
        monitoring = _STATE["monitoring"]
        if monitoring["session_id"] != session_id:
            return
        monitoring["status"] = "failed"
        monitoring["error"] = str(error)
        monitoring["updated_at"] = _utc_string()
        monitoring["current_window"] = None
    app.logger.exception("Continuous monitoring failed")


def observe_scapy_window(
    component_id,
    duration_seconds,
    interval_seconds,
    *,
    sleep,
    run_id,
    window_index_start,
    include_detector_records,
):
    """Window-provider seam; reads only the already-running Scapy service."""
    del component_id, include_detector_records
    global _MONITOR_EVENT_CURSOR
    stop_event = _MONITOR_STOP_EVENT
    window, next_cursor = _observe_scapy_window(
        _LIVE_PACKET_CAPTURE,
        _MONITOR_EVENT_CURSOR,
        stop_event=stop_event,
        run_id=run_id,
        window_index=window_index_start,
        window_seconds=duration_seconds,
        sleep=sleep,
        policy=TrafficPolicy(inventory=_DEVICE_INVENTORY),
    )
    _MONITOR_EVENT_CURSOR = next_cursor
    return [window]


def _monitoring_worker(component_id, window_seconds, session_id, stop_event):
    global _MONITOR_ACTIVE, _MONITOR_EVENT_CURSOR
    evidence_history = deque()
    window_history = deque(maxlen=MAX_SESSION_WINDOWS)
    discarded_record_count = 0
    window_index = 0
    current_risk_report = None
    _MONITOR_EVENT_CURSOR = _LIVE_PACKET_CAPTURE.event_cursor()
    flow_thresholds = None
    flow_baseline_error = None
    try:
        flow_thresholds = load_scapy_flow_baseline_thresholds()
        if not isinstance(flow_thresholds, ScapyFlowBaselineThresholds):
            raise BaselineError("Scapy flow baseline loader returned invalid thresholds")
    except (BaselineError, OSError, ValueError) as error:
        flow_baseline_error = str(error)
    try:
        while not stop_event.is_set():
            with _STATE_LOCK:
                monitoring = _STATE["monitoring"]
                if monitoring["session_id"] != session_id:
                    return
                monitoring["current_window"] = window_index + 1
                monitoring["updated_at"] = _utc_string()
            if stop_event.is_set():
                break

            sample_done = Event()
            sampler = _SamplingThread(
                target=_collect_live_traffic_samples,
                args=(session_id, window_index, sample_done, stop_event),
                daemon=True,
                name="ethernet2-live-counter-sampler",
            )
            sampler.start()
            window_started_at = _utc_string()
            try:
                windows = observe_scapy_window(
                    component_id,
                    window_seconds,
                    window_seconds,
                    sleep=stop_event.wait,
                    run_id=session_id,
                    window_index_start=window_index,
                    include_detector_records=True,
                )
            finally:
                sample_done.set()
                sampler.join(timeout=2)
            if not isinstance(windows, (list, tuple)) or len(windows) != 1:
                raise PortObservationError("Scapy observer must return exactly one window")
            window = windows[0]
            if not isinstance(window, dict):
                raise PortObservationError(
                    "observer returned an invalid observation-window result"
                )
            detector_records = window.pop("_detector_input_records", None)
            if not isinstance(detector_records, list) or any(
                not isinstance(record, dict) for record in detector_records
            ):
                raise PortObservationError(
                    "observer did not return valid copied detector-input records"
                )
            capture_id = window.get("capture_id")
            expected_capture_id = f"{session_id}-window-{window_index}"
            if capture_id != expected_capture_id:
                raise PortObservationError(
                    "observer returned a capture ID inconsistent with the monitoring window"
                )

            measurement = window.get("flow_traffic_measurement")
            capture_window = window.get("capture_window")
            app.logger.info(
                "Scapy monitoring window %s capture diagnostics: events=%s "
                "observations=%s event_sequence_complete=%s missing_events=%s "
                "capture_status=%s measurement_status=%s incomplete_reasons=%r",
                capture_id,
                (measurement or {}).get("event_count"),
                window.get("observation_count"),
                (capture_window or {}).get("event_sequence_complete"),
                (capture_window or {}).get("missing_event_count"),
                ((capture_window or {}).get("capture_status") or {}).get("status"),
                (measurement or {}).get("status"),
                (measurement or {}).get("incomplete_reasons"),
            )
            flow_results = _evaluate_window_scapy_flow_rules(
                measurement,
                flow_thresholds,
                flow_baseline_error,
            )
            measurement_status = (
                measurement.get("status") if isinstance(measurement, dict) else "missing"
            )
            capture_status = window.get("capture_window", {})
            flow_evaluated = all(row.get("measured_value") is not None for row in flow_results)
            window["flow_traffic_rule_analysis"] = {
                "status": "evaluated" if flow_evaluated else "unevaluated",
                "baseline_status": "available" if flow_thresholds is not None else "unavailable",
                "baseline_error": flow_baseline_error,
                "evidence_status": (
                    "event_sequence_observed"
                    if capture_status.get("event_sequence_complete") is True
                    and capture_status.get("capture_status", {}).get("status") == "available"
                    else "incomplete_or_unknown"
                ),
                "measurement_status": measurement_status,
                "evidence_scope": window.get("interface"),
                "thresholds": (
                    {
                        "packet_rate_threshold": flow_thresholds.packet_rate_threshold,
                        "byte_rate_threshold": flow_thresholds.byte_rate_threshold,
                        "sample_count": flow_thresholds.sample_count,
                        "interface_identity": list(flow_thresholds.interface_identity),
                    }
                    if flow_thresholds is not None else None
                ),
                "results": flow_results,
            }

            observations = window.get("observations")
            if not isinstance(observations, list):
                raise PortObservationError(
                    "observer returned invalid packet observations"
                )
            window["_observation_count"] = len(observations)
            if len(observations) > MAX_PACKETS_PER_WINDOW:
                window["observations"] = observations[-MAX_PACKETS_PER_WINDOW:]
            del observations
            for field in (
                "port_scan_analysis",
                "connection_attempt_analysis",
                "risk_assessment",
            ):
                window.pop(field, None)

            window_dropped_count = max(
                0,
                len(detector_records) - MAX_SESSION_EVIDENCE_RECORDS,
            )
            if window_dropped_count:
                detector_records = detector_records[
                    -MAX_SESSION_EVIDENCE_RECORDS:
                ]
                discarded_record_count += window_dropped_count

            missing_event_count = window.get("capture_window", {}).get("missing_event_count", 0)
            if isinstance(missing_event_count, int) and not isinstance(missing_event_count, bool):
                discarded_record_count += max(0, missing_event_count)

            completed_monotonic = time.monotonic()
            evidence_history.append(
                {
                    "completed_monotonic": completed_monotonic,
                    "records": detector_records,
                }
            )
            retention = (
                SESSION_EVIDENCE_RETENTION_SECONDS + 2 * window_seconds
            )
            evidence_record_count, history_dropped_count = _trim_evidence_history(
                evidence_history,
                completed_monotonic,
                retention,
            )
            discarded_record_count += history_dropped_count
            session_records = [
                record
                for entry in evidence_history
                for record in entry["records"]
            ]
            scan_report = detect_port_scans(
                session_records,
                return_report=True,
                observation_complete=(
                    discarded_record_count == 0
                    and window.get("capture_window", {}).get("event_sequence_complete") is True
                    and window.get("flow_traffic_measurement", {}).get("status") == "measured"
                ),
            )
            attempts_report = detect_connection_attempts(
                session_records,
                return_report=True,
                observation_complete=(
                    discarded_record_count == 0
                    and window.get("capture_window", {}).get("event_sequence_complete") is True
                    and window.get("flow_traffic_measurement", {}).get("status") == "measured"
                ),
            )
            _append_history_limit_diagnostic(
                scan_report,
                discarded_record_count,
            )
            _append_history_limit_diagnostic(
                attempts_report,
                discarded_record_count,
            )

            window_history.append(_public_window(window, detector_records))
            traffic_analysis = _aggregate_flow_traffic_analysis(window_history)
            risk_report = assess_risk(
                traffic_analysis,
                scan_report,
                attempts_report,
                include_port_scan=False,
            )
            window_completed_at = _utc_string()
            _record_traffic_demo_detection(
                window_started_at,
                window_completed_at,
                capture_id,
                flow_results,
            )
            flow_measurement = window.get("flow_traffic_measurement")
            capture_window = window.get("capture_window")
            capture_status = (
                capture_window.get("capture_status")
                if isinstance(capture_window, dict)
                else None
            )
            flow_window_valid = (
                window["flow_traffic_rule_analysis"].get("status") == "evaluated"
                and window["flow_traffic_rule_analysis"].get("baseline_status") == "available"
                and window["flow_traffic_rule_analysis"].get("evidence_status") == "event_sequence_observed"
                and window["flow_traffic_rule_analysis"].get("measurement_status") == "measured"
                and isinstance(flow_measurement, dict)
                and flow_measurement.get("status") == "measured"
                and flow_measurement.get("baseline_eligible") is True
                and isinstance(capture_window, dict)
                and capture_window.get("event_sequence_complete") is True
                and capture_window.get("missing_event_count") == 0
                and isinstance(capture_status, dict)
                and capture_status.get("status") == "available"
            )
            current_assessment_valid = (
                flow_window_valid and window_dropped_count == 0
            )
            if current_assessment_valid:
                current_attempts_report = detect_connection_attempts(
                    detector_records,
                    return_report=True,
                    observation_complete=True,
                )
                current_risk_report = assess_current_window_risk(
                    flow_results,
                    None,
                    current_attempts_report,
                )
                current_risk_report["assessment_scope"] = "current_window"
                current_risk_report["capture_id"] = capture_id
                current_risk_report["timestamp_utc"] = window_completed_at
            _record_security_alerts(
                capture_id,
                window_completed_at,
                flow_results,
                risk_report,
                flow_window_valid=flow_window_valid,
            )
            _update_esp32_2_indicators(
                current_risk_report,
                flow_results=flow_results,
                flow_window_valid=flow_window_valid,
                current_assessment_valid=current_assessment_valid,
                window_started_at=window_started_at,
                window_completed_at=window_completed_at,
            )
            risk_report["assessment_scope"] = "monitoring_session"
            risk_report["run_id"] = session_id
            risk_report["window_count"] = window_index + 1
            risk_report["evidence_history_truncated"] = (
                discarded_record_count > 0
            )

            completed_at = _utc_string()
            with _STATE_LOCK:
                monitoring = _STATE["monitoring"]
                if monitoring["session_id"] != session_id:
                    return
                monitoring.update(
                    {
                        "status": (
                            "stopping" if stop_event.is_set() else "running"
                        ),
                        "updated_at": completed_at,
                        "last_successful_update": completed_at,
                        "error": None,
                        "current_window": None,
                        "window_count": window_index + 1,
                        "windows": deepcopy(list(window_history)),
                        "port_scan_analysis": deepcopy(scan_report),
                        "connection_attempt_analysis": deepcopy(attempts_report),
                        "risk_assessment": deepcopy(risk_report),
                        "current_risk_assessment": deepcopy(current_risk_report),
                        "evidence_record_count": evidence_record_count,
                        "discarded_evidence_record_count": (
                            discarded_record_count
                        ),
                    }
                )
            window_index += 1
    except (PortObservationError, OSError, ValueError, TypeError) as error:
        _set_monitor_error(session_id, error)
    except Exception as error:
        _set_monitor_error(session_id, error)
        raise
    finally:
        stopped_at = _utc_string()
        with _STATE_LOCK:
            monitoring = _STATE["monitoring"]
            if monitoring["session_id"] == session_id and monitoring["status"] in (
                "starting",
                "running",
                "stopping",
            ):
                monitoring["status"] = "stopped"
                monitoring["stopped_at"] = stopped_at
                monitoring["updated_at"] = stopped_at
                monitoring["current_window"] = None
            if monitoring["session_id"] == session_id:
                _MONITOR_ACTIVE = False


def _packet_classifications(windows):
    records = []
    for window in windows:
        for packet in window.get("observations", ()):
            if not isinstance(packet, dict):
                continue
            classification = packet.get("classification")
            if not isinstance(classification, dict):
                classification = {}
            records.append(
                {
                    "timestamp": packet.get("timestamp"),
                    "capture_id": packet.get("capture_id"),
                    "source_ip": packet.get("source_ip"),
                    "source_mac": packet.get("source_mac"),
                    "source_identity": classification.get("source_identity"),
                    "destination_ip": packet.get("destination_ip"),
                    "destination_mac": packet.get("destination_mac"),
                    "destination_identity": classification.get(
                        "destination_identity"
                    ),
                    "destination_port": packet.get("destination_port"),
                    "transport": packet.get("transport"),
                    "classification": classification.get(
                        "classification",
                        "UNAVAILABLE",
                    ),
                    "explanation": classification.get("explanation"),
                }
            )
    return records


def _dashboard_payload():
    now = _utc_now()
    live_packet_snapshot = _LIVE_PACKET_CAPTURE.snapshot()
    with _STATE_LOCK:
        state = deepcopy(_STATE)

    telemetry = state["telemetry"]
    if telemetry is None:
        telemetry_data = {
            "status": "unavailable",
            "reason": "No ESP32-1 telemetry has been received.",
            "received_at": None,
            "age_seconds": None,
            "data": None,
            "application_features": None,
        }
    else:
        age = _age_seconds(telemetry["received_at"], now)
        telemetry_data = {
            "status": (
                "stale"
                if age is None or age > TELEMETRY_STALE_SECONDS
                else "available"
            ),
            "reason": (
                "Telemetry has not been refreshed recently."
                if age is None or age > TELEMETRY_STALE_SECONDS
                else None
            ),
            "received_at": telemetry["received_at"],
            "age_seconds": age,
            "data": telemetry["payload"],
            "application_features": telemetry["application_features"],
        }

    monitoring = state["monitoring"]
    windows = monitoring["windows"]
    latest_window = windows[-1] if windows else None
    last_update = monitoring["last_successful_update"]
    age = _age_seconds(last_update, now)
    monitoring_data_status = (
        "unavailable"
        if latest_window is None
        else "stale"
        if age is None or age > OBSERVATION_STALE_SECONDS
        else "available"
    )
    packet_records = _packet_classifications(windows)
    with _TRAFFIC_DEMO_LOCK:
        traffic_demo = deepcopy(_TRAFFIC_DEMO_STATE)
    observation_count = sum(
        window.get("observation_count", len(window.get("observations", [])))
        for window in windows
    )
    scan_analysis = monitoring["port_scan_analysis"] or {}
    attempts_analysis = monitoring["connection_attempt_analysis"] or {}
    monitoring_data = {
        "status": monitoring["status"],
        "data_status": monitoring_data_status,
        "reason": (
            monitoring["error"]
            or (
                "No monitoring window has completed."
                if latest_window is None
                else None
            )
        ),
        "session_id": monitoring["session_id"],
        "component_id": monitoring["component_id"],
        "window_seconds": monitoring["window_seconds"],
        "started_at": monitoring["started_at"],
        "stopped_at": monitoring["stopped_at"],
        "updated_at": monitoring["updated_at"],
        "last_successful_update": last_update,
        "age_seconds": age,
        "current_window": monitoring["current_window"],
        "window_count": monitoring["window_count"],
        "windows": windows,
        "latest_window": latest_window,
        "traffic_measurement": (
            latest_window.get("traffic_measurement")
            if latest_window is not None
            else None
        ),
        "flow_traffic_measurement": (
            latest_window.get("flow_traffic_measurement")
            if latest_window is not None
            else None
        ),
        "flow_traffic_rule_analysis": (
            latest_window.get("flow_traffic_rule_analysis")
            if latest_window is not None
            else None
        ),
        "destination_ports": (
            latest_window.get("destination_ports", [])
            if latest_window is not None
            else []
        ),
        "protocols": (
            latest_window.get("protocols", [])
            if latest_window is not None
            else []
        ),
        "packet_classification_count": observation_count,
        "packet_classifications": packet_records[-MAX_DASHBOARD_PACKETS:],
        "live_traffic_samples": monitoring.get("live_traffic_samples", [])[-MAX_LIVE_TRAFFIC_SAMPLES:],
        "live_traffic_status": monitoring.get("live_traffic_status"),
        "live_packet_events": live_packet_snapshot["packet_events"],
        "live_packet_event_count": live_packet_snapshot["packet_event_count"],
        "live_packet_capture_status": live_packet_snapshot["status"],
        # Preserved API field; Scapy mode does not emit PktMon logical IDs.
        "pktmon_logical_packet_count": None,
        "port_scan_analysis": scan_analysis,
        "port_scan_findings": scan_analysis.get("findings", []),
        "connection_attempt_analysis": attempts_analysis,
        "connection_attempt_findings": attempts_analysis.get(
            "findings",
            [],
        ),
        "risk_assessment": monitoring["risk_assessment"],
        "current_risk_assessment": monitoring.get("current_risk_assessment"),
        "evidence_record_count": monitoring["evidence_record_count"],
        "discarded_evidence_record_count": (
            monitoring["discarded_evidence_record_count"]
        ),
    }

    observed_devices = _DEVICE_INVENTORY.observed_devices(
        live_packet_snapshot["packet_events"]
    )
    return {
        "gateway": {
            "status": "online",
            "server_time": _utc_string(now),
        },
        "telemetry": telemetry_data,
        "network_inventory": {
            "source": "verified_ethernet2_observations",
            "devices": observed_devices,
            "device_count": len(observed_devices),
        },
        "security_alerts": _security_alert_snapshot(),
        "monitoring": monitoring_data,
        "observation": monitoring_data,
        "esp32_2": _ESP32_2_SERIAL_MANAGER.snapshot(),
        "traffic_demo": traffic_demo,
    }


def _collect_live_traffic_samples(session_id, window_index, done_event, stop_event):
    """Publish bounded adapter-wide rates as unattributed diagnostics only."""
    previous = None
    while not done_event.wait(LIVE_TRAFFIC_SAMPLE_INTERVAL_SECONDS):
        if stop_event.is_set():
            return
        try:
            current = read_ethernet2_counters()
            if previous is None:
                previous = current
                continue
            rate = rates_from_readings(previous, current)
            packet_delta = current.total_packets - previous.total_packets
            previous = current
            if rate.counter_reset:
                _publish_live_traffic_sample(
                    session_id,
                    None,
                    "capture-adapter counters reset; rate is unavailable for this interval.",
                )
                continue
            _publish_live_traffic_sample(
                session_id,
                {
                    "status": "measured",
                    "sampled_at": _utc_string(),
                    "capture_id": f"{session_id}-window-{window_index}",
                    "measurement_source": "windows_ethernet_counters",
                    "scope": "adapter_wide_unattributed_diagnostic",
                    "packets_per_second": rate.packets_per_second,
                    "bytes_per_second": rate.bytes_per_second,
                    "packet_delta": packet_delta,
                    "elapsed_seconds": rate.elapsed_seconds,
                },
                None,
            )
        except LinkStatsError as error:
            previous = None
            _publish_live_traffic_sample(session_id, None, str(error))


def _publish_live_traffic_sample(session_id, sample, reason):
    with _STATE_LOCK:
        monitoring = _STATE["monitoring"]
        if monitoring.get("session_id") != session_id:
            return
        if sample is not None:
            samples = monitoring.setdefault("live_traffic_samples", [])
            samples.append(sample)
            del samples[:-MAX_LIVE_TRAFFIC_SAMPLES]
            monitoring["live_traffic_status"] = {
                "status": "available",
                "reason": None,
                "updated_at": sample["sampled_at"],
            }
        elif reason:
            monitoring["live_traffic_status"] = {
                "status": "unavailable",
                "reason": reason,
                "updated_at": _utc_string(),
            }


@app.get("/")
def dashboard():
    return render_template("index.html")


@app.get("/api/dashboard")
def dashboard_api():
    return jsonify(_dashboard_payload())


def _is_loopback_request():
    remote_addr = request.remote_addr
    if not isinstance(remote_addr, str):
        return False
    try:
        address = ipaddress.ip_address(remote_addr)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return address.is_loopback


def _ensure_scapy_capture_available():
    """Use the receiver's existing capture service; never create another one."""
    status = _LIVE_PACKET_CAPTURE.start()
    deadline = time.monotonic() + 10.0
    while status.get("status") == "starting" and time.monotonic() < deadline:
        time.sleep(0.05)
        status = _LIVE_PACKET_CAPTURE.snapshot()["status"]
    if status.get("status") != "available":
        reason = status.get("reason") or "capture service did not become available"
        raise RuntimeError(f"Scapy/Npcap capture is unavailable: {reason}")


def _scapy_flow_baseline_worker():
    try:
        _ensure_scapy_capture_available()
        provider = scapy_baseline_window_provider(
            _LIVE_PACKET_CAPTURE,
            policy=TrafficPolicy(inventory=_DEVICE_INVENTORY),
        )
        valid_samples = collect_scapy_flow_baseline(
            duration_seconds=SCAPY_BASELINE_DURATION_SECONDS,
            interval_seconds=SCAPY_BASELINE_WINDOW_SECONDS,
            output_path=DEFAULT_SCAPY_FLOW_BASELINE_PATH,
            window_provider=provider,
        )
        if (
            isinstance(valid_samples, bool)
            or not isinstance(valid_samples, int)
            or valid_samples < SCAPY_BASELINE_MINIMUM_SAMPLES
        ):
            raise RuntimeError(
                "Scapy baseline collector returned fewer than 20 validated samples"
            )
        with _SCAPY_BASELINE_LOCK:
            _SCAPY_BASELINE_STATUS.update({
                "status": "successful",
                "completed_at": _utc_string(),
                "valid_samples": valid_samples,
                "error_reason": None,
            })
    except Exception as error:
        app.logger.exception("Scapy flow baseline collection failed")
        with _SCAPY_BASELINE_LOCK:
            _SCAPY_BASELINE_STATUS.update({
                "status": "failed",
                "completed_at": _utc_string(),
                "error_reason": str(error),
            })


@app.post("/api/baseline/scapy-flow/collect")
def start_scapy_flow_baseline_collection():
    global _SCAPY_BASELINE_THREAD
    if not _is_loopback_request():
        return jsonify(error="this endpoint is restricted to localhost"), 403
    with _SCAPY_BASELINE_LOCK:
        if _SCAPY_BASELINE_STATUS["status"] == "running":
            return jsonify(
                error="a Scapy flow baseline collection is already running",
                status="running",
            ), 409
        _SCAPY_BASELINE_STATUS.update({
            "status": "running",
            "started_at": _utc_string(),
            "completed_at": None,
            "valid_samples": 0,
            "error_reason": None,
        })
        worker = Thread(
            target=_scapy_flow_baseline_worker,
            args=(),
            daemon=True,
            name="scapy-flow-baseline-collector",
        )
        _SCAPY_BASELINE_THREAD = worker
        try:
            worker.start()
        except RuntimeError as error:
            _SCAPY_BASELINE_STATUS.update({
                "status": "failed",
                "completed_at": _utc_string(),
                "error_reason": str(error),
            })
            return jsonify(error="could not start Scapy baseline collection"), 500
    return jsonify(
        status="running",
        duration_seconds=SCAPY_BASELINE_DURATION_SECONDS,
        window_seconds=SCAPY_BASELINE_WINDOW_SECONDS,
        minimum_valid_samples=SCAPY_BASELINE_MINIMUM_SAMPLES,
    ), 202


@app.get("/api/baseline/scapy-flow/status")
def scapy_flow_baseline_collection_status():
    if not _is_loopback_request():
        return jsonify(error="this endpoint is restricted to localhost"), 403
    with _SCAPY_BASELINE_LOCK:
        status = deepcopy(_SCAPY_BASELINE_STATUS)
    return jsonify(status)


@app.post("/api/esp32-2/connect")
def connect_esp32_2():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify(error="request body must be a JSON object"), 400
    global _LAST_INDICATOR_STATE
    with _INDICATOR_LOCK:
        # Keep an active buzzer OFF deadline through reconnect attempts.
        _LAST_INDICATOR_STATE = None
        try:
            _ESP32_2_SERIAL_MANAGER.connect(payload.get("port"))
        except ValueError as error:
            return jsonify(error=str(error)), 400
        except SerialManagerError as error:
            return jsonify(error=str(error)), 503
    return jsonify(
        status="connecting",
        message="ESP32-2 serial reader started by operator request.",
    ), 202


@app.post("/api/esp32-2/indicators")
def send_esp32_2_indicators():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify(error="request body must be a JSON object"), 400

    fields = ("red", "yellow", "green", "buzzer")
    if set(payload) != set(fields):
        return jsonify(
            error="request body must contain exactly red, yellow, green, and buzzer"
        ), 400
    if any(type(payload[field]) is not bool for field in fields):
        return jsonify(error="red, yellow, green, and buzzer must be booleans"), 400

    global _LAST_INDICATOR_STATE, _LATEST_INDICATOR_STATE
    with _INDICATOR_LOCK:
        led_state = {
            "red": payload["red"],
            "yellow": payload["yellow"],
            "green": payload["green"],
        }
        _LATEST_INDICATOR_STATE = dict(led_state)
        _LAST_INDICATOR_STATE = None
        pulse_id = (
            _replace_buzzer_off_timer(led_state)
            if payload["buzzer"]
            else None
        )
        try:
            command_id = _ESP32_2_SERIAL_MANAGER.send_indicators(
                red=payload["red"],
                yellow=payload["yellow"],
                green=payload["green"],
                buzzer=payload["buzzer"],
            )
        except ValueError as error:
            if payload["buzzer"]:
                _set_indicator_write_status("write_failed_off_timer_armed", str(error), None)
            return jsonify(error=str(error)), 400
        except SerialManagerError as error:
            if payload["buzzer"]:
                _set_indicator_write_status("write_failed_off_timer_armed", str(error), None)
            return jsonify(error=str(error)), 503
        if payload["buzzer"]:
            _set_indicator_write_status(
                "write_completed_ack_pending" if pulse_id is not None
                else "buzzer_firmware_timeout_fallback",
                None if pulse_id is not None
                else "backend pulse timer could not start; firmware timeout remains active",
                command_id,
            )

    return jsonify(
        status="sent",
        command_id=command_id,
        serial_write_completed=True,
        hardware_acknowledged=False,
        message=(
            "Serial write completed; physical indicator state was not "
            "acknowledged by ESP32-2."
        ),
    ), 200


@app.post("/api/esp32-2/disconnect")
def disconnect_esp32_2():
    _ESP32_2_SERIAL_MANAGER.disconnect()
    return jsonify(status="disconnected"), 200


def _launch_monitoring_session(window_seconds, *, allow_existing=False):
    global _MONITOR_ACTIVE, _MONITOR_STOP_EVENT, _MONITOR_THREAD
    component_id = None

    with _STATE_LOCK:
        if (
            _MONITOR_ACTIVE
            or _STATE["monitoring"]["status"] in ("starting", "running", "stopping")
        ):
            if allow_existing:
                return True, {
                    "status": _STATE["monitoring"]["status"],
                    "session_id": _STATE["monitoring"].get("session_id"),
                    "started_at": _STATE["monitoring"].get("started_at"),
                    "existing": True,
                }, 200
            return False, {"error": "a monitoring session is already in progress"}, 409
        started_at = _utc_string()
        session_id = uuid.uuid4().hex
        stop_event = Event()
        _MONITOR_STOP_EVENT = stop_event
        _MONITOR_ACTIVE = True
        _STATE["monitoring"] = {
            "status": "starting",
            "session_id": session_id,
            "component_id": None,
            "window_seconds": window_seconds,
            "started_at": started_at,
            "stopped_at": None,
            "updated_at": started_at,
            "last_successful_update": None,
            "error": None,
            "current_window": 1,
            "window_count": 0,
            "windows": [],
            "port_scan_analysis": None,
            "connection_attempt_analysis": None,
            "risk_assessment": None,
            "current_risk_assessment": None,
            "evidence_record_count": 0,
            "discarded_evidence_record_count": 0,
            "live_traffic_samples": [],
            "live_traffic_status": {
                "status": "sampling",
                "reason": None,
            },
        }

    worker = Thread(
        target=_monitoring_worker,
        args=(component_id, window_seconds, session_id, stop_event),
        daemon=True,
        name="ethernet2-monitoring",
    )
    with _STATE_LOCK:
        _MONITOR_THREAD = worker
    try:
        worker.start()
    except RuntimeError as error:
        with _STATE_LOCK:
            monitoring = _STATE["monitoring"]
            monitoring["status"] = "failed"
            monitoring["error"] = str(error)
            monitoring["updated_at"] = _utc_string()
            monitoring["current_window"] = None
            _MONITOR_ACTIVE = False
        return False, {"error": f"could not start monitoring worker: {error}"}, 500

    return True, {
        "status": "starting",
        "message": "Monitoring startup requested; awaiting the first completed Scapy window.",
        "session_id": session_id,
        "started_at": started_at,
    }, 202


@app.post("/api/monitoring/start")
@app.post("/api/observation/start")
def start_monitoring():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify(error="request body must be a JSON object"), 400
    if payload.get("ethernet2_confirmed") is not True:
        return jsonify(
            error="confirm that the capture adapter is configured"
        ), 400

    window_seconds = payload.get("window_seconds", MONITORING_WINDOW_SECONDS)
    if isinstance(window_seconds, bool) or not isinstance(window_seconds, (int, float)):
        return jsonify(error="window_seconds must be exactly 5 for Scapy measurement"), 400
    if window_seconds > MONITORING_MAX_WINDOW_SECONDS:
        return jsonify(
            error=(
                "window_seconds must not exceed "
                f"{MONITORING_MAX_WINDOW_SECONDS} for continuous monitoring"
            )
        ), 400
    if window_seconds != MONITORING_WINDOW_SECONDS:
        return jsonify(error="Scapy traffic measurement uses fixed 5-second windows"), 400

    _started, result, status_code = _launch_monitoring_session(window_seconds)
    return jsonify(result), status_code


@app.post("/api/monitoring/stop")
@app.post("/api/observation/stop")
def stop_monitoring():
    with _STATE_LOCK:
        monitoring = _STATE["monitoring"]
        if monitoring["status"] not in ("starting", "running", "stopping"):
            return jsonify(
                error="there is no active monitoring session",
                status=monitoring["status"],
            ), 409
        monitoring["status"] = "stopping"
        monitoring["updated_at"] = _utc_string()
        stop_event = _MONITOR_STOP_EVENT
        if stop_event is None:
            return jsonify(error="monitoring stop signal is unavailable"), 500
        stop_event.set()
        return jsonify(
            status="stopping",
            message="Monitoring will stop after the active Scapy measurement window closes.",
            session_id=monitoring["session_id"],
        ), 202


@app.post("/data")
def receive_telemetry():
    if not request.is_json:
        return jsonify(error="Content-Type must be application/json"), 400
    try:
        payload = request.get_json()
    except BadRequest:
        return jsonify(error="request body contains malformed JSON"), 400

    try:
        features = _validate_telemetry(payload)
    except TelemetryValidationError as error:
        return jsonify(error=str(error)), 400

    received_at = _utc_string()
    telemetry = {
        "payload": deepcopy(payload),
        "application_features": features,
        "received_at": received_at,
    }
    with _STATE_LOCK:
        _STATE["telemetry"] = telemetry

    print("IoT Device Data Received:")
    print(payload)
    print("-" * 40)
    return jsonify(
        status="received",
        device="ESP32-1",
        received_at=received_at,
    ), 200


@app.errorhandler(RequestEntityTooLarge)
def request_too_large(error):
    return jsonify(
        error=(
            "telemetry request exceeds the 16 KiB limit: "
            f"{error.description}"
        )
    ), 413


def start_backend_services():
    """Start the ESP32 bridge, Scapy capture, and one monitoring session once."""
    global _BACKEND_SERVICES_STARTED, _MONITOR_ACTIVE
    with _BACKEND_START_LOCK:
        if _BACKEND_SERVICES_STARTED:
            with _STATE_LOCK:
                return dict(_STATE["monitoring"])
        _BACKEND_SERVICES_STARTED = True

        try:
            bridge_port = _ESP32_2_BRIDGE_SERVER.start()
            app.logger.info("ESP32-2 TCP bridge listening on port %s", bridge_port)
        except OSError:
            app.logger.exception(
                "Could not start ESP32-2 TCP bridge on port %s", DEFAULT_BRIDGE_PORT
            )

        try:
            capture_status = _LIVE_PACKET_CAPTURE.start()
        except Exception as error:
            capture_status = {"status": "error", "reason": str(error)}

        if not isinstance(capture_status, dict):
            capture_status = {"status": "error", "reason": "invalid capture startup status"}
        deadline = time.monotonic() + CAPTURE_STARTUP_TIMEOUT_SECONDS
        while capture_status.get("status") == "starting" and time.monotonic() < deadline:
            time.sleep(0.05)
            try:
                snapshot = _LIVE_PACKET_CAPTURE.snapshot()
                current_status = snapshot.get("status") if isinstance(snapshot, dict) else None
                if isinstance(current_status, dict):
                    capture_status = current_status
            except Exception as error:
                capture_status = {"status": "error", "reason": str(error)}

        if capture_status.get("status") != "available":
            reason = capture_status.get("reason") or (
                "Scapy/Npcap capture did not become available within "
                f"{CAPTURE_STARTUP_TIMEOUT_SECONDS:g} seconds"
            )
            with _STATE_LOCK:
                _MONITOR_ACTIVE = False
                _STATE["monitoring"].update({
                    "status": "failed",
                    "error": f"Scapy capture startup failed: {reason}",
                    "updated_at": _utc_string(),
                    "current_window": None,
                })
            app.logger.error("Automatic monitoring was not started: %s", reason)
            return dict(_STATE["monitoring"])

        started, result, _status_code = _launch_monitoring_session(
            MONITORING_WINDOW_SECONDS,
            allow_existing=True,
        )
        if not started:
            reason = result.get("error", "monitoring worker could not be started")
            with _STATE_LOCK:
                _STATE["monitoring"].update({
                    "status": "failed",
                    "error": reason,
                    "updated_at": _utc_string(),
                    "current_window": None,
                })
            app.logger.error("Automatic monitoring startup failed: %s", reason)
        else:
            app.logger.info("Automatic monitoring is %s", result.get("status"))
        with _STATE_LOCK:
            return dict(_STATE["monitoring"])


if __name__ == "__main__":
    print("Cybersecurity receiver and dashboard running on port 5000...")
    start_backend_services()
    app.run(host=GATEWAY_BIND_HOST, port=5000, threaded=True)
