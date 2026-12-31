"""Baseline-derived traffic rules for configured-adapter rate measurements.

Thresholds use a high empirical percentile of labeled quiet-traffic windows,
multiplied by a configurable margin. With only 55 baseline windows, these are
conservative screening indicators, not statistically conclusive attack
detection.
"""

import csv
from dataclasses import dataclass
import json
import math
from pathlib import Path
from gateway.live_packet_capture import (
    ETHERNET2_DESCRIPTION,
    ETHERNET2_INDEX,
    ETHERNET2_IP,
    ETHERNET2_MAC,
    ETHERNET2_NAME,
)


BASELINE_LABEL = "quiet_traffic_baseline"
ADAPTER_NAME = ETHERNET2_NAME
BASELINE_DIR = Path(__file__).resolve().parent.parent / "data" / "baseline"
EXAMPLE_BASELINE_PATH = BASELINE_DIR / "example_quiet_baseline.csv"
LOCAL_BASELINE_PATH = BASELINE_DIR / "local_adapter_quiet.csv"
DEFAULT_BASELINE_PATH = (
    LOCAL_BASELINE_PATH if LOCAL_BASELINE_PATH.exists() else EXAMPLE_BASELINE_PATH
)
PACKET_RATE_COLUMN = "packets_per_second"
BYTE_RATE_COLUMN = "bytes_per_second"
REQUIRED_BASELINE_COLUMNS = (
    "baseline_label",
    "adapter",
    PACKET_RATE_COLUMN,
    BYTE_RATE_COLUMN,
    "counter_reset",
)
FLOW_BASELINE_LABEL = "flow_aware_quiet_baseline"
FLOW_MEASUREMENT_SOURCE = "pktmon_packet_records"
FLOW_CAPTURE_COMPLETENESS = "reconciled_component_scope"
EXAMPLE_FLOW_BASELINE_PATH = BASELINE_DIR / "example_flow_baseline.csv"
LOCAL_FLOW_BASELINE_PATH = BASELINE_DIR / "local_adapter_flow_quiet.csv"
DEFAULT_FLOW_BASELINE_PATH = (
    LOCAL_FLOW_BASELINE_PATH
    if LOCAL_FLOW_BASELINE_PATH.exists()
    else EXAMPLE_FLOW_BASELINE_PATH
)
FLOW_BASELINE_FIELDS = (
    "timestamp_utc",
    "baseline_label",
    "adapter",
    "measurement_source",
    "measurement_status",
    "component_ids",
    "edge_ids",
    "capture_completeness",
    "events_lost",
    "buffers_lost",
    "elapsed_seconds",
    "packets",
    "bytes",
    "packets_per_second",
    "bytes_per_second",
    "excluded_expected_esp32_receiver_packet_count",
    "configured_esp32_source_ip_mismatch_count",
)
SCAPY_FLOW_BASELINE_LABEL = "scapy_flow_aware_quiet_baseline"
SCAPY_FLOW_MEASUREMENT_SOURCE = "scapy_npcap_packet_records"
SCAPY_FLOW_CAPTURE_STATUS = "local_event_sequence_observed"
DEFAULT_SCAPY_FLOW_BASELINE_PATH = BASELINE_DIR / "local_adapter_scapy_flow_quiet.csv"
SCAPY_FLOW_BASELINE_FIELDS = (
    "timestamp_utc",
    "baseline_label",
    "adapter",
    "measurement_source",
    "measurement_status",
    "capture_completeness",
    "interface_identity",
    "elapsed_seconds",
    "packets",
    "bytes",
    "packets_per_second",
    "bytes_per_second",
    "excluded_expected_esp32_receiver_packet_count",
    "configured_esp32_source_ip_mismatch_count",
    "event_count",
)


class BaselineError(Exception):
    """The quiet-traffic baseline is missing, invalid, or too small."""


class RuleInputError(Exception):
    """The measured traffic rates cannot be evaluated safely."""


@dataclass(frozen=True)
class BaselineThresholds:
    """Configured thresholds derived from valid quiet-traffic windows."""

    packet_rate_threshold: float
    byte_rate_threshold: float
    sample_count: int
    percentile: float
    multiplier: float


@dataclass(frozen=True)
class FlowBaselineThresholds:
    """Thresholds derived only from reconciled PktMon flow-aware windows."""

    packet_rate_threshold: float
    byte_rate_threshold: float
    sample_count: int
    percentile: float
    multiplier: float
    component_ids: tuple
    edge_ids: tuple


@dataclass(frozen=True)
class ScapyFlowBaselineThresholds:
    """Thresholds derived only from validated Scapy/Npcap window samples."""

    packet_rate_threshold: float
    byte_rate_threshold: float
    sample_count: int
    percentile: float
    multiplier: float
    interface_identity: tuple


def load_scapy_flow_baseline_thresholds(
    path=DEFAULT_SCAPY_FLOW_BASELINE_PATH,
    *, percentile=0.95, multiplier=2.0, minimum_samples=20,
):
    """Load the separate Scapy baseline; PktMon CSVs fail schema/source checks."""
    _validate_configuration(percentile, multiplier, minimum_samples)
    expected_identity = (
        ETHERNET2_NAME, ETHERNET2_DESCRIPTION, ETHERNET2_INDEX,
        ETHERNET2_IP, ETHERNET2_MAC,
    )
    try:
        with Path(path).open("r", newline="", encoding="utf-8-sig") as csv_file:
            reader = csv.DictReader(csv_file)
            missing = [field for field in SCAPY_FLOW_BASELINE_FIELDS
                       if field not in (reader.fieldnames or ())]
            if missing:
                raise BaselineError(
                    "Scapy flow baseline is missing required columns: " + ", ".join(missing)
                )
            packet_rates = []
            byte_rates = []
            interface_identity = None
            for row_number, row in enumerate(reader, start=2):
                if row.get("baseline_label") != SCAPY_FLOW_BASELINE_LABEL:
                    raise BaselineError(f"row {row_number} has the wrong Scapy baseline label")
                if row.get("adapter") != ETHERNET2_NAME:
                    raise BaselineError(f"row {row_number} is not from {ETHERNET2_NAME}")
                if row.get("measurement_source") != SCAPY_FLOW_MEASUREMENT_SOURCE:
                    raise BaselineError(f"row {row_number} is not a Scapy/Npcap sample")
                if row.get("measurement_status") != "measured":
                    raise BaselineError(f"row {row_number} is not a measured window")
                if row.get("capture_completeness") != SCAPY_FLOW_CAPTURE_STATUS:
                    raise BaselineError(f"row {row_number} has invalid event-sequence status")
                try:
                    identity_obj = json.loads(row.get("interface_identity", ""))
                    identity = (
                        identity_obj["name"], identity_obj["description"],
                        identity_obj["index"], identity_obj["ip"],
                        str(identity_obj["mac"]).lower(),
                    )
                except (KeyError, TypeError, ValueError, json.JSONDecodeError) as error:
                    raise BaselineError(f"row {row_number} has invalid interface identity") from error
                if identity != expected_identity:
                    raise BaselineError(f"row {row_number} has a configured identity mismatch")
                if interface_identity is None:
                    interface_identity = identity
                elif identity != interface_identity:
                    raise BaselineError(f"row {row_number} has inconsistent interface identity")
                if not isinstance(row.get("timestamp_utc"), str) or not row["timestamp_utc"].strip():
                    raise BaselineError(f"row {row_number} is missing timestamp_utc")
                elapsed = _parse_baseline_rate(row.get("elapsed_seconds"), "elapsed_seconds", row_number)
                if not math.isclose(elapsed, 5.0, rel_tol=0, abs_tol=0.25):
                    raise BaselineError(f"row {row_number} is not a five-second window")
                packets = _parse_nonnegative_int(row.get("packets"), "packets", row_number)
                byte_count = _parse_nonnegative_int(row.get("bytes"), "bytes", row_number)
                excluded = _parse_nonnegative_int(
                    row.get("excluded_expected_esp32_receiver_packet_count"), "excluded packet count", row_number
                )
                mismatch = _parse_nonnegative_int(
                    row.get("configured_esp32_source_ip_mismatch_count"), "ESP32 IP mismatch count", row_number
                )
                _parse_nonnegative_int(row.get("event_count"), "event_count", row_number)
                if mismatch:
                    raise BaselineError(f"row {row_number} has a configured ESP32 IP mismatch")
                packet_rate = _parse_baseline_rate(row.get("packets_per_second"), "packets_per_second", row_number)
                byte_rate = _parse_baseline_rate(row.get("bytes_per_second"), "bytes_per_second", row_number)
                if not math.isclose(packet_rate, packets / elapsed, rel_tol=1e-9, abs_tol=1e-9):
                    raise BaselineError(f"row {row_number} packet rate does not match counts")
                if not math.isclose(byte_rate, byte_count / elapsed, rel_tol=1e-9, abs_tol=1e-9):
                    raise BaselineError(f"row {row_number} byte rate does not match counts")
                packet_rates.append(packet_rate)
                byte_rates.append(byte_rate)
    except BaselineError:
        raise
    except (OSError, UnicodeError, csv.Error, TypeError, ValueError) as error:
        raise BaselineError(f"could not read Scapy flow baseline CSV: {error}") from error
    if len(packet_rates) < minimum_samples:
        raise BaselineError(
            f"Scapy flow baseline has {len(packet_rates)} valid samples; at least {minimum_samples} are required"
        )
    return ScapyFlowBaselineThresholds(
        _percentile(packet_rates, percentile) * multiplier,
        _percentile(byte_rates, percentile) * multiplier,
        len(packet_rates), percentile, multiplier, interface_identity,
    )


def load_flow_baseline_thresholds(
    path=DEFAULT_FLOW_BASELINE_PATH,
    *,
    percentile=0.95,
    multiplier=2.0,
    minimum_samples=20,
):
    """Load only validated flow-aware CSV samples and derive separate limits."""
    _validate_configuration(percentile, multiplier, minimum_samples)
    try:
        with Path(path).open("r", newline="", encoding="utf-8-sig") as csv_file:
            reader = csv.DictReader(csv_file)
            columns = reader.fieldnames or ()
            missing = [field for field in FLOW_BASELINE_FIELDS if field not in columns]
            if missing:
                raise BaselineError(
                    "flow baseline is missing required columns: " + ", ".join(missing)
                )
            packet_rates = []
            byte_rates = []
            baseline_scope = None
            for row_number, row in enumerate(reader, start=2):
                if not isinstance(row.get("timestamp_utc"), str) or not row["timestamp_utc"].strip():
                    raise BaselineError(f"row {row_number} is missing timestamp_utc")
                if row.get("baseline_label") != FLOW_BASELINE_LABEL:
                    raise BaselineError(
                        f"row {row_number} is not labeled {FLOW_BASELINE_LABEL}"
                    )
                if row.get("adapter") != ADAPTER_NAME:
                    raise BaselineError(f"row {row_number} is not from adapter {ADAPTER_NAME}")
                if row.get("measurement_source") != FLOW_MEASUREMENT_SOURCE:
                    raise BaselineError(f"row {row_number} has the wrong measurement source")
                if row.get("measurement_status") != "reconciled":
                    raise BaselineError(f"row {row_number} is not a reconciled measurement")
                if row.get("capture_completeness") != FLOW_CAPTURE_COMPLETENESS:
                    raise BaselineError(f"row {row_number} has invalid capture completeness")
                if _parse_nonnegative_int(row.get("events_lost"), "EventsLost", row_number) != 0:
                    raise BaselineError(f"row {row_number} has nonzero EventsLost")
                if _parse_nonnegative_int(row.get("buffers_lost"), "BuffersLost", row_number) != 0:
                    raise BaselineError(f"row {row_number} has nonzero BuffersLost")
                if _parse_nonnegative_int(
                    row.get("configured_esp32_source_ip_mismatch_count"),
                    "configured ESP32 IP mismatch count",
                    row_number,
                ) != 0:
                    raise BaselineError(f"row {row_number} has an ESP32 identity/IP mismatch")
                component_ids = _parse_scope_ids(row.get("component_ids"), "component_ids", row_number)
                edge_ids = _parse_scope_ids(row.get("edge_ids"), "edge_ids", row_number)
                scope = (component_ids, edge_ids)
                if baseline_scope is None:
                    baseline_scope = scope
                elif scope != baseline_scope:
                    raise BaselineError(f"row {row_number} has a mismatched component/edge scope")

                elapsed = _parse_baseline_rate(row.get("elapsed_seconds"), "elapsed_seconds", row_number)
                if elapsed <= 0:
                    raise BaselineError(f"row {row_number} has invalid elapsed_seconds")
                packets = _parse_nonnegative_int(row.get("packets"), "packets", row_number)
                byte_count = _parse_nonnegative_int(row.get("bytes"), "bytes", row_number)
                _parse_nonnegative_int(
                    row.get("excluded_expected_esp32_receiver_packet_count"),
                    "excluded expected ESP32 packet count",
                    row_number,
                )
                packet_rate = _parse_baseline_rate(
                    row.get("packets_per_second"), "packets_per_second", row_number
                )
                byte_rate = _parse_baseline_rate(
                    row.get("bytes_per_second"), "bytes_per_second", row_number
                )
                if not math.isclose(packet_rate, packets / elapsed, rel_tol=1e-9, abs_tol=1e-9):
                    raise BaselineError(f"row {row_number} packet rate does not match its counts")
                if not math.isclose(byte_rate, byte_count / elapsed, rel_tol=1e-9, abs_tol=1e-9):
                    raise BaselineError(f"row {row_number} byte rate does not match its counts")
                packet_rates.append(packet_rate)
                byte_rates.append(byte_rate)
    except BaselineError:
        raise
    except (OSError, UnicodeError, csv.Error, TypeError, ValueError) as error:
        raise BaselineError(f"could not read flow baseline CSV: {error}") from error

    sample_count = len(packet_rates)
    if sample_count < minimum_samples:
        raise BaselineError(
            f"flow baseline has {sample_count} valid samples; at least {minimum_samples} are required"
        )
    return FlowBaselineThresholds(
        packet_rate_threshold=_percentile(packet_rates, percentile) * multiplier,
        byte_rate_threshold=_percentile(byte_rates, percentile) * multiplier,
        sample_count=sample_count,
        percentile=percentile,
        multiplier=multiplier,
        component_ids=baseline_scope[0],
        edge_ids=baseline_scope[1],
    )


def _parse_scope_ids(value, name, row_number):
    try:
        decoded = json.loads(value)
    except (TypeError, ValueError) as error:
        raise BaselineError(f"row {row_number} has invalid {name}") from error
    if (
        not isinstance(decoded, list)
        or not decoded
        or any(isinstance(item, bool) or not isinstance(item, int) or item < 1 for item in decoded)
        or len(set(decoded)) != len(decoded)
    ):
        raise BaselineError(f"row {row_number} has invalid {name}")
    return tuple(sorted(decoded))


def _parse_nonnegative_int(value, name, row_number):
    try:
        number = int(value)
    except (TypeError, ValueError) as error:
        raise BaselineError(f"row {row_number} has invalid {name}") from error
    if str(number) != str(value).strip() or number < 0:
        raise BaselineError(f"row {row_number} has invalid {name}")
    return number


def load_baseline_thresholds(
    path=DEFAULT_BASELINE_PATH,
    *,
    percentile=0.95,
    multiplier=2.0,
    minimum_samples=20,
):
    """Load labeled adapter-specific quiet windows and derive conservative limits.

    Counter-reset windows are excluded. For each rate, the threshold is the
    linearly interpolated empirical percentile multiplied by ``multiplier``.
    """
    _validate_configuration(percentile, multiplier, minimum_samples)

    try:
        with Path(path).open("r", newline="", encoding="utf-8-sig") as csv_file:
            reader = csv.DictReader(csv_file)
            columns = reader.fieldnames or ()
            missing = [column for column in REQUIRED_BASELINE_COLUMNS if column not in columns]
            if missing:
                raise BaselineError(
                    "baseline is missing required columns: " + ", ".join(missing)
                )
            packet_rates = []
            byte_rates = []
            for row_number, row in enumerate(reader, start=2):
                if row.get("baseline_label") != BASELINE_LABEL:
                    raise BaselineError(
                        f"row {row_number} is not labeled {BASELINE_LABEL}"
                    )
                if row.get("adapter") != ADAPTER_NAME:
                    raise BaselineError(
                        f"row {row_number} is not from adapter {ADAPTER_NAME}"
                    )
                reset = _parse_reset(row.get("counter_reset"), row_number)
                if reset:
                    continue
                packet_rates.append(
                    _parse_baseline_rate(row.get(PACKET_RATE_COLUMN), PACKET_RATE_COLUMN, row_number)
                )
                byte_rates.append(
                    _parse_baseline_rate(row.get(BYTE_RATE_COLUMN), BYTE_RATE_COLUMN, row_number)
                )
    except BaselineError:
        raise
    except (OSError, UnicodeError, csv.Error, TypeError, ValueError) as error:
        raise BaselineError(f"could not read baseline CSV: {error}") from error

    sample_count = len(packet_rates)
    if sample_count < minimum_samples:
        raise BaselineError(
            f"baseline has {sample_count} valid quiet windows; "
            f"at least {minimum_samples} are required"
        )

    return BaselineThresholds(
        packet_rate_threshold=_percentile(packet_rates, percentile) * multiplier,
        byte_rate_threshold=_percentile(byte_rates, percentile) * multiplier,
        sample_count=sample_count,
        percentile=percentile,
        multiplier=multiplier,
    )


def evaluate_traffic_rules(measurement, thresholds):
    """Evaluate packet-flood and byte-volume indicators for one window.

    A reset window is explicitly unevaluated rather than treated as benign or
    suspicious. Results are screening indicators, not confirmed attacks.
    """
    if not isinstance(thresholds, BaselineThresholds):
        raise RuleInputError("thresholds must come from load_baseline_thresholds")
    if (
        not _valid_threshold(thresholds.packet_rate_threshold)
        or not _valid_threshold(thresholds.byte_rate_threshold)
        or isinstance(thresholds.sample_count, bool)
        or not isinstance(thresholds.sample_count, int)
        or thresholds.sample_count < 1
    ):
        raise RuleInputError("thresholds contain invalid values")
    if not isinstance(measurement, dict):
        raise RuleInputError("measurement must be a window measurement object")

    reset = measurement.get("counter_reset", False)
    if not isinstance(reset, bool):
        raise RuleInputError("counter_reset must be a boolean")

    if reset:
        return [
            _unavailable_result(
                "traffic_flood",
                thresholds.packet_rate_threshold,
                "packets_per_second",
            ),
            _unavailable_result(
                "traffic_volume_spike",
                thresholds.byte_rate_threshold,
                "bytes_per_second",
            ),
        ]

    packet_rate = _measurement_rate(measurement, PACKET_RATE_COLUMN)
    byte_rate = _measurement_rate(measurement, BYTE_RATE_COLUMN)
    return [
        _rule_result(
            "traffic_flood",
            packet_rate,
            thresholds.packet_rate_threshold,
            "packets_per_second",
            "Elevated capture-adapter packet rate may indicate a traffic flood.",
        ),
        _rule_result(
            "traffic_volume_spike",
            byte_rate,
            thresholds.byte_rate_threshold,
            "bytes_per_second",
            "Elevated capture-adapter byte rate may indicate a traffic-volume spike.",
        ),
    ]


def evaluate_flow_traffic_rules(measurement, thresholds, evidence):
    """Evaluate TCP/UDP flow rates only from validated reconciled PktMon data.

    This metric covers TCP/UDP packet records, not ARP or every protocol seen
    by PktMon. Generic evidence is required to validate capture scope and loss.
    """
    if not isinstance(thresholds, FlowBaselineThresholds):
        raise RuleInputError("thresholds must come from load_flow_baseline_thresholds")
    if (
        not _valid_threshold(thresholds.packet_rate_threshold)
        or not _valid_threshold(thresholds.byte_rate_threshold)
        or isinstance(thresholds.sample_count, bool)
        or not isinstance(thresholds.sample_count, int)
        or thresholds.sample_count < 1
    ):
        raise RuleInputError("flow thresholds contain invalid values")
    if not isinstance(measurement, dict) or not isinstance(evidence, dict):
        raise RuleInputError("flow measurement and PktMon evidence are required")
    if (
        measurement.get("status") != "reconciled"
        or measurement.get("baseline_eligible") is not True
        or measurement.get("measurement_source") != FLOW_MEASUREMENT_SOURCE
        or measurement.get("capture_completeness") != FLOW_CAPTURE_COMPLETENESS
        or evidence.get("status") != "reconciled"
        or evidence.get("reconciled") is not True
    ):
        raise RuleInputError("flow measurement or PktMon evidence is incomplete")
    for field in ("events_lost", "buffers_lost"):
        value = evidence.get(field)
        if isinstance(value, bool) or value != 0:
            raise RuleInputError(f"PktMon {field} is missing, invalid, or nonzero")
    scope = evidence.get("scope")
    if not isinstance(scope, dict):
        raise RuleInputError("PktMon evidence scope is missing")
    components = scope.get("component_ids")
    edges = scope.get("edge_ids")
    if (
        not isinstance(components, list)
        or any(isinstance(value, bool) or not isinstance(value, int) for value in components)
        or tuple(components) != thresholds.component_ids
        or not isinstance(edges, list)
        or any(isinstance(value, bool) or not isinstance(value, int) for value in edges)
        or tuple(edges) != thresholds.edge_ids
        or measurement.get("component_id") not in thresholds.component_ids
        or isinstance(measurement.get("component_id"), bool)
        or not isinstance(measurement.get("component_id"), int)
        or not isinstance(measurement.get("edge_ids"), list)
        or any(isinstance(value, bool) or not isinstance(value, int)
               for value in measurement.get("edge_ids", ()))
        or tuple(measurement.get("edge_ids", ())) != thresholds.edge_ids
        or isinstance(measurement.get("configured_esp32_source_ip_mismatch_count", 0), bool)
        or measurement.get("configured_esp32_source_ip_mismatch_count", 0) != 0
        or isinstance(evidence.get("configured_esp32_source_ip_mismatch_count"), bool)
        or evidence.get("configured_esp32_source_ip_mismatch_count") != 0
    ):
        raise RuleInputError("flow baseline and measurement component/edge scope mismatch")
    elapsed = measurement.get("elapsed_seconds")
    packets = measurement.get("packets")
    byte_count = measurement.get("bytes")
    if (
        not _valid_threshold(elapsed)
        or elapsed == 0
        or isinstance(packets, bool)
        or not isinstance(packets, int)
        or packets < 0
        or isinstance(byte_count, bool)
        or not isinstance(byte_count, int)
        or byte_count < 0
    ):
        raise RuleInputError("flow measurement counts or elapsed time are invalid")
    packet_rate = _measurement_rate(measurement, PACKET_RATE_COLUMN)
    byte_rate = _measurement_rate(measurement, BYTE_RATE_COLUMN)
    if (
        not math.isclose(packet_rate, packets / elapsed, rel_tol=1e-9, abs_tol=1e-9)
        or not math.isclose(byte_rate, byte_count / elapsed, rel_tol=1e-9, abs_tol=1e-9)
    ):
        raise RuleInputError("flow measurement rates do not match its counts and elapsed time")
    return [
        _rule_result(
            "traffic_flood", packet_rate, thresholds.packet_rate_threshold,
            "packets_per_second",
            "Elevated reconciled TCP/UDP packet rate may indicate a traffic flood.",
        ),
        _rule_result(
            "traffic_volume_spike", byte_rate, thresholds.byte_rate_threshold,
            "bytes_per_second",
            "Elevated reconciled TCP/UDP byte rate may indicate a traffic-volume spike.",
        ),
    ]


def evaluate_scapy_flow_traffic_rules(measurement, thresholds):
    """Evaluate captured TCP/UDP Scapy records against a Scapy-only baseline."""
    if not isinstance(thresholds, ScapyFlowBaselineThresholds):
        raise RuleInputError("thresholds must come from load_scapy_flow_baseline_thresholds")
    if (
        not _valid_threshold(thresholds.packet_rate_threshold)
        or not _valid_threshold(thresholds.byte_rate_threshold)
        or isinstance(thresholds.sample_count, bool)
        or not isinstance(thresholds.sample_count, int)
        or thresholds.sample_count < 1
    ):
        raise RuleInputError("Scapy flow thresholds contain invalid values")
    if not isinstance(measurement, dict):
        raise RuleInputError("Scapy flow measurement is required")
    interface = measurement.get("interface")
    try:
        identity = (
            interface["name"], interface["description"], interface["index"],
            interface["ip"], str(interface["mac"]).lower(),
        )
    except (KeyError, TypeError) as error:
        raise RuleInputError("Scapy measurement interface identity is missing") from error
    if (
        measurement.get("status") != "measured"
        or measurement.get("baseline_eligible") is not True
        or measurement.get("measurement_source") != SCAPY_FLOW_MEASUREMENT_SOURCE
        or measurement.get("capture_completeness") != SCAPY_FLOW_CAPTURE_STATUS
        or identity != thresholds.interface_identity
        or measurement.get("configured_esp32_source_ip_mismatch_count") != 0
        or measurement.get("incomplete_reasons") != []
    ):
        raise RuleInputError("Scapy measurement or interface scope is incomplete or mismatched")
    elapsed = measurement.get("elapsed_seconds")
    packets = measurement.get("packets")
    byte_count = measurement.get("bytes")
    packet_rate = measurement.get("packets_per_second")
    byte_rate = measurement.get("bytes_per_second")
    if (
        not _valid_threshold(elapsed) or elapsed <= 0
        or isinstance(packets, bool) or not isinstance(packets, int) or packets < 0
        or isinstance(byte_count, bool) or not isinstance(byte_count, int) or byte_count < 0
        or not _valid_threshold(packet_rate) or not _valid_threshold(byte_rate)
        or not math.isclose(packet_rate, packets / elapsed, rel_tol=1e-9, abs_tol=1e-9)
        or not math.isclose(byte_rate, byte_count / elapsed, rel_tol=1e-9, abs_tol=1e-9)
    ):
        raise RuleInputError("Scapy flow rates do not match valid captured counts")
    event_ids = measurement.get("event_ids")
    event_count = measurement.get("event_count")
    if (
        not isinstance(event_ids, list)
        or isinstance(event_count, bool) or not isinstance(event_count, int)
        or event_count != len(event_ids)
        or any(isinstance(value, bool) or not isinstance(value, int) or value < 1 for value in event_ids)
        or len(event_ids) != len(set(event_ids))
    ):
        raise RuleInputError("Scapy event identities are missing, duplicated, or invalid")
    excluded_count = measurement.get("excluded_expected_esp32_receiver_packet_count")
    if isinstance(excluded_count, bool) or not isinstance(excluded_count, int) or excluded_count < 0:
        raise RuleInputError("Scapy expected-flow exclusion count is invalid")
    return [
        _rule_result(
            "traffic_flood", packet_rate, thresholds.packet_rate_threshold,
            "packets_per_second",
            "Elevated Scapy/Npcap TCP/UDP captured-record rate may indicate a traffic flood.",
        ),
        _rule_result(
            "traffic_volume_spike", byte_rate, thresholds.byte_rate_threshold,
            "bytes_per_second",
            "Elevated Scapy/Npcap TCP/UDP captured-record byte rate may indicate a traffic-volume spike.",
        ),
    ]


def _validate_configuration(percentile, multiplier, minimum_samples):
    if isinstance(percentile, bool) or not isinstance(percentile, (int, float)):
        raise ValueError("percentile must be a number greater than 0 and at most 1")
    if not math.isfinite(percentile) or percentile <= 0 or percentile > 1:
        raise ValueError("percentile must be a number greater than 0 and at most 1")
    if isinstance(multiplier, bool) or not isinstance(multiplier, (int, float)):
        raise ValueError("multiplier must be a finite number greater than 1")
    if not math.isfinite(multiplier) or multiplier <= 1:
        raise ValueError("multiplier must be a finite number greater than 1")
    if isinstance(minimum_samples, bool) or not isinstance(minimum_samples, int):
        raise ValueError("minimum_samples must be a positive integer")
    if minimum_samples < 1:
        raise ValueError("minimum_samples must be a positive integer")


def _parse_reset(value, row_number):
    if value == "True" or value == "true":
        return True
    if value == "False" or value == "false":
        return False
    raise BaselineError(f"row {row_number} has an invalid counter_reset value")


def _parse_baseline_rate(value, name, row_number):
    if value is None or value.strip() == "":
        raise BaselineError(f"row {row_number} is missing {name}")
    try:
        number = float(value)
    except (TypeError, ValueError) as error:
        raise BaselineError(f"row {row_number} has an invalid {name}") from error
    if not math.isfinite(number) or number < 0:
        raise BaselineError(f"row {row_number} has an invalid {name}")
    return number


def _percentile(values, percentile):
    ordered = sorted(values)
    position = (len(ordered) - 1) * percentile
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return ordered[lower]
    fraction = position - lower
    return ordered[lower] + (ordered[upper] - ordered[lower]) * fraction


def _measurement_rate(measurement, name):
    if name not in measurement:
        raise RuleInputError(f"measurement is missing {name}")
    value = measurement[name]
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise RuleInputError(f"measurement {name} must be a finite non-negative number")
    if not math.isfinite(value) or value < 0:
        raise RuleInputError(f"measurement {name} must be a finite non-negative number")
    return float(value)


def _valid_threshold(value):
    return (
        not isinstance(value, bool)
        and isinstance(value, (int, float))
        and math.isfinite(value)
        and value >= 0
    )


def _rule_result(rule_name, measured_value, threshold, metric, explanation):
    suspicious = measured_value > threshold
    if suspicious:
        action = (
            "Review monitored traffic and corroborating telemetry; "
            "do not automatically isolate a relay."
        )
    else:
        action = "Continue monitoring the observed traffic."
    return {
        "suspicious": suspicious,
        "rule_name": rule_name,
        "measured_value": measured_value,
        "threshold": threshold,
        "explanation": (
            explanation
            if suspicious
            else f"Measured {metric} is within the quiet-baseline threshold."
        ),
        "recommended_action": action,
    }


def _unavailable_result(rule_name, threshold, metric):
    return {
        "suspicious": False,
        "rule_name": rule_name,
        "measured_value": None,
        "threshold": threshold,
        "explanation": (
            f"Cannot evaluate {metric} because the measurement window has a counter reset."
        ),
        "recommended_action": (
            "Read fresh adapter counters and reevaluate; do not treat this window "
            "as evidence of an attack."
        ),
    }
