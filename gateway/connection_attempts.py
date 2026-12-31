"""Passive indicators for repeated initial TCP connection attempts."""

from collections import defaultdict, deque
import ipaddress
import math
import re
import warnings

from gateway.port_scan import (
    _NANOSECONDS_PER_SECOND,
    _parse_timestamp,
    _unwrap_time_of_day_records,
)
from gateway.traffic_policy import IDENTITY_UNVERIFIED


DEFAULT_TIME_WINDOW_SECONDS = 60.0
DEFAULT_ATTEMPT_THRESHOLD = 10

_MAC_ADDRESS = re.compile(r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}")
_TCP_FLAG_NAMES = {"FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"}
_TCP_FLAG_ORDER = ("FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR")
_DEFAULT_CAPTURE_SCOPE = object()


def detect_connection_attempts(
    records,
    *,
    time_window_seconds=DEFAULT_TIME_WINDOW_SECONDS,
    attempt_threshold=DEFAULT_ATTEMPT_THRESHOLD,
    return_report=False,
    observation_complete=True,
):
    """Find groups with more than ``attempt_threshold`` unanswered TCP opens.

    Records passed in one call are assumed to come from one capture unless
    records carry distinct ``capture_id`` values. Repeated PktMon appearances
    are collapsed only when both PktGroupId and PktNumber, capture scope, and
    the packet tuple match. Records without both identifiers are retained and
    surfaced as deduplication uncertainty. Handshakes completed in the captured
    records are excluded. Unanswered SYNs are possible indicators only; the
    detector cannot prove a connection failed from missing packet evidence.

    Set ``observation_complete`` to False when the supplied records do not cover
    the complete observation window. Incomplete handshakes are then reported as
    uncertain diagnostics and do not contribute to findings.
    """
    _validate_configuration(time_window_seconds, attempt_threshold)
    if not isinstance(return_report, bool):
        raise ValueError("return_report must be a boolean")
    if not isinstance(observation_complete, bool):
        raise ValueError("observation_complete must be a boolean")
    try:
        iterator = iter(records)
    except TypeError as error:
        raise ValueError("records must be iterable") from error

    parsed_records = []
    skipped_reasons = defaultdict(int)
    ignored_reasons = defaultdict(int)
    for record in iterator:
        parsed, reason, ignored = _parse_record(record)
        if reason is not None:
            skipped_reasons[reason] += 1
        elif ignored is not None:
            ignored_reasons[ignored] += 1
        else:
            parsed_records.append(parsed)

    parsed_records = _make_capture_relative(parsed_records, skipped_reasons)
    seen_observations = set()
    seen_identifiers = {}
    deduplicated_record_count = 0
    deduplication_uncertain_record_count = 0
    active_connections = {}
    connection_attempts = []
    orphaned_handshake_packet_count = 0

    for record in parsed_records:
        identifier_pair = (record["pkt_group_id"], record["pkt_number"])
        scapy_event_id = record.get("event_id")
        if all(identifier is not None for identifier in identifier_pair):
            identifier_key = ("pktmon", record["capture_scope"], *identifier_pair)
        elif scapy_event_id is not None:
            identifier_key = ("scapy", record["capture_scope"], scapy_event_id)
        else:
            identifier_key = None
        if identifier_key is not None:
            observation_key = (identifier_key, record["packet_tuple"])
            if observation_key in seen_observations:
                deduplicated_record_count += 1
                continue
            previous_tuples = seen_identifiers.setdefault(identifier_key, set())
            if previous_tuples:
                record["deduplication_uncertainty_reasons"].append(
                    "packet identifiers were reused with a different packet tuple"
                )
            previous_tuples.add(record["packet_tuple"])
            seen_observations.add(observation_key)
            record["deduplication_uncertain"] = False
        else:
            record["deduplication_uncertain"] = True
            record["deduplication_uncertainty_reasons"].append(
                "capture packet identity is missing; duplicate status is uncertain"
            )
            deduplication_uncertain_record_count += 1

        if record["capture_id"] is None:
            record["evidence_incomplete_reasons"].append(
                "capture ID is missing; records in this call are assumed to share one capture"
            )

        timestamp_ns = record["elapsed_ns"]
        record["timestamp_ns"] = timestamp_ns
        packet_kind = record["packet_kind"]
        connection_key = _connection_key(record, packet_kind)

        if packet_kind == "initial_syn":
            attempt = active_connections.get(connection_key)
            if attempt is not None:
                attempt["syn_records"].append(record)
                continue

            attempt = {
                "connection_key": connection_key,
                "start_timestamp_ns": timestamp_ns,
                "syn_records": [record],
                "syn_ack_records": [],
                "ack_records": [],
                "successful": False,
                "uncertainty_reasons": [],
            }
            active_connections[connection_key] = attempt
            connection_attempts.append(attempt)
            continue

        attempt = active_connections.get(connection_key)
        if attempt is None:
            if packet_kind == "syn_ack":
                orphaned_handshake_packet_count += 1
            continue
        if (
            timestamp_ns < attempt["start_timestamp_ns"]
        ):
            if packet_kind == "syn_ack":
                orphaned_handshake_packet_count += 1
            continue

        if packet_kind == "syn_ack":
            attempt["syn_ack_records"].append(record)
        elif packet_kind == "ack":
            if attempt["syn_ack_records"]:
                attempt["ack_records"].append(record)
                attempt["successful"] = True
                active_connections.pop(connection_key, None)
            else:
                attempt["ack_records"].append(record)

    unanswered_attempts = []
    handshake_incomplete_attempts = []
    observation_incomplete_attempts = []
    successful_connection_count = 0
    for attempt in connection_attempts:
        if attempt["successful"]:
            attempt["outcome"] = "successful"
            successful_connection_count += 1
        elif not observation_complete:
            attempt["outcome"] = "observation_incomplete"
            attempt["uncertainty_reasons"].append(
                "observation window is incomplete; connection outcome is unknown"
            )
            observation_incomplete_attempts.append(attempt)
        elif attempt["syn_ack_records"] or attempt["ack_records"]:
            attempt["outcome"] = "handshake_incomplete"
            if not attempt["syn_ack_records"]:
                attempt["uncertainty_reasons"].append(
                    "ACK evidence exists but no matching SYN-ACK was observed"
                )
            if not attempt["ack_records"]:
                attempt["uncertainty_reasons"].append(
                    "SYN-ACK was observed but no matching final ACK was observed"
                )
            handshake_incomplete_attempts.append(attempt)
        else:
            attempt["outcome"] = "unanswered"
            attempt["uncertainty_reasons"].append(
                "no matching SYN-ACK was observed; connection failure is not confirmed"
            )
            if len(attempt["syn_records"]) > 1:
                attempt["uncertainty_reasons"].append(
                    "Repeated SYNs with the same connection tuple were counted once; "
                    "retransmission and source-port reuse cannot be distinguished."
                )
            unanswered_attempts.append(attempt)

    findings = _build_findings(
        unanswered_attempts,
        time_window_seconds,
        attempt_threshold,
    ) if observation_complete else []
    uncertainty_reasons = _unique_reasons(
        reason
        for attempt in connection_attempts
        for reason in attempt["uncertainty_reasons"]
    )
    if handshake_incomplete_attempts:
        uncertainty_reasons.append(
            "Some connection handshakes have SYN-ACK or ACK evidence but are incomplete."
        )
    if observation_incomplete_attempts:
        uncertainty_reasons.append(
            "Some connection outcomes could not be evaluated because the observation window is incomplete."
        )
    if unanswered_attempts:
        uncertainty_reasons.append(
            "Unanswered SYNs are possible indicators only; missing responses do not prove connection failure."
        )
    if orphaned_handshake_packet_count:
        uncertainty_reasons.append(
            "Handshake packets without a matching observed initial SYN could not be correlated."
        )

    report = {
        "findings": findings,
        "skipped_record_count": sum(skipped_reasons.values()),
        "skipped_reasons": dict(sorted(skipped_reasons.items())),
        "ignored_record_count": sum(ignored_reasons.values()),
        "ignored_reasons": dict(sorted(ignored_reasons.items())),
        "deduplicated_record_count": deduplicated_record_count,
        "deduplication_uncertain_record_count": (
            deduplication_uncertain_record_count
        ),
        "observation_complete": observation_complete,
        "successful_connection_count": successful_connection_count,
        "unanswered_connection_count": len(unanswered_attempts),
        "handshake_incomplete_connection_count": len(
            handshake_incomplete_attempts
        ),
        "observation_incomplete_connection_count": len(
            observation_incomplete_attempts
        ),
        "uncertain_connection_count": (
            len(unanswered_attempts)
            + len(handshake_incomplete_attempts)
            + len(observation_incomplete_attempts)
        ),
        "orphaned_handshake_packet_count": orphaned_handshake_packet_count,
        "uncertainty_reasons": uncertainty_reasons,
    }
    if return_report:
        return report

    if (
        report["skipped_record_count"]
        or report["deduplication_uncertain_record_count"]
        or report["uncertain_connection_count"]
        or report["orphaned_handshake_packet_count"]
    ):
        warnings.warn(
            _report_warning(report),
            RuntimeWarning,
            stacklevel=2,
        )
    return report["findings"]


def _validate_configuration(time_window_seconds, attempt_threshold):
    if (
        isinstance(time_window_seconds, bool)
        or not isinstance(time_window_seconds, (int, float))
        or not math.isfinite(time_window_seconds)
        or time_window_seconds <= 0
    ):
        raise ValueError("time_window_seconds must be a positive finite number")
    if (
        isinstance(attempt_threshold, bool)
        or not isinstance(attempt_threshold, int)
        or attempt_threshold < 1
    ):
        raise ValueError("attempt_threshold must be a positive integer")


def _parse_record(record):
    if not isinstance(record, dict):
        return None, "malformed_record", None

    transport = record.get("transport")
    protocol = record.get("protocol")
    if transport is None:
        transport = protocol
    elif protocol is not None and (
        not isinstance(transport, str)
        or not isinstance(protocol, str)
        or transport.upper() != protocol.upper()
    ):
        return None, "conflicting_transport", None
    if not isinstance(transport, str) or transport.upper() not in ("TCP", "UDP"):
        return None, "malformed_transport", None
    if transport.upper() != "TCP":
        return None, None, "non_tcp_record"

    flags_value = record.get("tcp_flags")
    if flags_value is None:
        return None, "missing_tcp_flags", None
    if not isinstance(flags_value, (list, tuple, set)) or any(
        not isinstance(flag, str) for flag in flags_value
    ):
        return None, "malformed_tcp_flags", None
    flags = {flag.strip().upper() for flag in flags_value if flag.strip()}
    if not flags.issubset(_TCP_FLAG_NAMES):
        return None, "malformed_tcp_flags", None
    if "RST" in flags:
        return None, None, "reset_packet"
    if "SYN" in flags and "ACK" in flags:
        packet_kind = "syn_ack"
    elif "SYN" in flags:
        packet_kind = "initial_syn"
    elif "ACK" in flags:
        packet_kind = "ack"
    else:
        return None, None, "not_handshake_packet"

    timestamp = record.get("timestamp")
    if not isinstance(timestamp, str) or not timestamp.strip():
        return None, "missing_timestamp", None
    timestamp_source = record.get("timestamp_source")
    if timestamp_source == "fallback":
        return None, "fallback_timestamp", None
    if timestamp_source not in (None, "pktmon", "scapy"):
        return None, "invalid_timestamp_source", None
    try:
        timestamp_kind, timestamp_value = _parse_timestamp(timestamp)
    except (TypeError, ValueError, OverflowError):
        return None, "invalid_timestamp", None

    source_ip, reason = _normalize_ip(record.get("source_ip"), "source_ip")
    if reason:
        return None, reason, None
    destination_ip, reason = _normalize_ip(
        record.get("destination_ip"),
        "destination_ip",
    )
    if reason:
        return None, reason, None
    source_port, reason = _normalize_port(record.get("source_port"), "source_port")
    if reason:
        return None, reason, None
    destination_port, reason = _normalize_port(
        record.get("destination_port"),
        "destination_port",
    )
    if reason:
        return None, reason, None

    source_mac, source_mac_reason = _normalize_optional_mac(
        record.get("source_mac")
    )
    if source_mac_reason == "MAC address is malformed":
        return None, "malformed_source_mac", None
    destination_mac, destination_mac_reason = _normalize_optional_mac(
        record.get("destination_mac")
    )
    source_status, source_device_id, source_identity_mac, source_identity_reason = (
        _endpoint_identity(record, "source", source_mac)
    )
    (
        destination_status,
        destination_device_id,
        destination_identity_mac,
        destination_identity_reason,
    ) = _endpoint_identity(record, "destination", destination_mac)

    capture_id = record.get("capture_id")
    if isinstance(capture_id, str):
        capture_id = capture_id.strip() or None
    capture_id_reason = None
    if isinstance(capture_id, bool) or not isinstance(
        capture_id, (str, int, type(None))
    ):
        capture_id = None
        capture_id_reason = "capture ID is malformed"

    pkt_group_id = _valid_packet_id(record.get("pkt_group_id"))
    pkt_number = _valid_packet_id(record.get("pkt_number"))
    normalized_flags = tuple(flag for flag in _TCP_FLAG_ORDER if flag in flags)
    packet_tuple = (
        source_ip,
        source_mac,
        source_port,
        destination_ip,
        destination_mac,
        destination_port,
        "TCP",
        normalized_flags,
    )
    evidence_reasons = [
        value
        for value in (
            source_mac_reason,
            destination_mac_reason,
            source_identity_reason,
            destination_identity_reason,
            capture_id_reason,
        )
        if value
    ]
    return {
        "timestamp_kind": timestamp_kind,
        "timestamp_value": timestamp_value,
        "timestamp": timestamp.strip(),
        "source_ip": source_ip,
        "source_mac": source_mac,
        "source_port": source_port,
        "destination_ip": destination_ip,
        "destination_mac": destination_mac,
        "destination_port": destination_port,
        "transport": "TCP",
        "packet_kind": packet_kind,
        "tcp_flags": list(normalized_flags),
        "pkt_group_id": pkt_group_id,
        "pkt_number": pkt_number,
        "event_id": _valid_packet_id(record.get("event_id"))
        if record.get("capture_source") == "scapy_npcap_ethernet2" else None,
        "capture_source": record.get("capture_source", "pktmon"),
        "capture_id": capture_id,
        "capture_scope": (
            capture_id if capture_id is not None else _DEFAULT_CAPTURE_SCOPE
        ),
        "appearance": record.get("appearance"),
        "component_id": record.get("component_id"),
        "edge": record.get("edge"),
        "source_identity_status": source_status,
        "source_device_id": source_device_id,
        "source_identity_mac": source_identity_mac,
        "source_identity_reason": source_identity_reason,
        "destination_identity_status": destination_status,
        "destination_device_id": destination_device_id,
        "destination_identity_mac": destination_identity_mac,
        "destination_identity_reason": destination_identity_reason,
        "packet_tuple": packet_tuple,
        "evidence_incomplete_reasons": evidence_reasons,
        "deduplication_uncertainty_reasons": [],
    }, None, None


def _make_capture_relative(records, skipped_reasons):
    timestamp_kinds = {record["timestamp_kind"] for record in records}
    if len(timestamp_kinds) > 1:
        skipped_reasons["mixed_timestamp_basis"] += len(records)
        return []
    if timestamp_kinds == {"time_of_day"}:
        unwrapped = _unwrap_time_of_day_records(
            [
                (record["timestamp_kind"], record["timestamp_value"], record)
                for record in records
            ],
            skipped_reasons,
        )
        return [
            {**record, "elapsed_ns": timestamp_ns}
            for timestamp_ns, record in unwrapped
        ]
    if not records:
        return []

    records.sort(key=lambda item: item["timestamp_value"])
    first_timestamp = records[0]["timestamp_value"]
    for record in records:
        record["elapsed_ns"] = record["timestamp_value"] - first_timestamp
    return records


def _normalize_ip(value, field):
    if not isinstance(value, str) or not value.strip():
        return None, f"missing_or_malformed_{field}"
    try:
        return str(ipaddress.ip_address(value.strip())), None
    except ValueError:
        return None, f"malformed_{field}"


def _normalize_port(value, field):
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not 1 <= value <= 65535
    ):
        return None, f"malformed_{field}"
    return value, None


def _normalize_optional_mac(value):
    if value is None or (isinstance(value, str) and not value.strip()):
        return None, "MAC address is missing"
    if not isinstance(value, str) or _MAC_ADDRESS.fullmatch(value.strip()) is None:
        return None, "MAC address is malformed"
    return value.strip().replace("-", ":").lower(), None


def _valid_packet_id(value):
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def _endpoint_identity(record, endpoint, packet_mac):
    classification = record.get("classification")
    identity = (
        classification.get(f"{endpoint}_identity")
        if isinstance(classification, dict)
        else None
    )
    if (
        isinstance(identity, dict)
        and identity.get("status") == "verified"
        and isinstance(identity.get("device_id"), str)
        and identity["device_id"].strip()
    ):
        identity_mac, mac_reason = _normalize_optional_mac(
            identity.get("mac_address")
        )
        if mac_reason is None and packet_mac is not None and identity_mac == packet_mac:
            return "verified", identity["device_id"], identity_mac, None
        if packet_mac is None:
            reason = f"{endpoint} packet MAC is missing"
        elif identity_mac != packet_mac:
            reason = f"{endpoint} packet MAC conflicts with classified identity"
        else:
            reason = f"{endpoint} classified identity MAC is missing or malformed"
        return IDENTITY_UNVERIFIED, None, identity_mac, reason
    if isinstance(identity, dict) and isinstance(identity.get("reason"), str):
        reason = identity["reason"].strip() or f"{endpoint} identity is unverified"
    else:
        reason = f"{endpoint} identity is unavailable or unverified"
    return IDENTITY_UNVERIFIED, None, None, reason


def _build_finding(queue, time_window_seconds, threshold):
    syn_records = [
        record
        for attempt in queue
        for record in attempt["syn_records"]
    ]
    source_status, source_device_id, source_reasons = _consistent_endpoint_identity(
        syn_records,
        "source",
    )
    destination_status, destination_device_id, destination_reasons = (
        _consistent_endpoint_identity(syn_records, "destination")
    )
    destination_mac, destination_mac_reasons = _consistent_mac(
        syn_records,
        "destination_mac",
        "destination",
    )
    uncertainty_reasons = _unique_reasons(
        [
            reason
            for record in syn_records
            for reason in record["evidence_incomplete_reasons"]
        ]
        + source_reasons
        + destination_reasons
        + destination_mac_reasons
        + [
            reason
            for attempt in queue
            for reason in attempt["uncertainty_reasons"]
        ]
        + [
            reason
            for record in syn_records
            for reason in record["deduplication_uncertainty_reasons"]
        ]
    )
    deduplication_reasons = _unique_reasons(
        reason
        for record in syn_records
        for reason in record["deduplication_uncertainty_reasons"]
    )
    captures = _unique_values(record["capture_id"] for record in syn_records)
    first = queue[0]["syn_records"][0]
    last = queue[-1]["syn_records"][0]
    retransmitted_syn_count = sum(
        max(0, len(attempt["syn_records"]) - 1)
        for attempt in queue
    )
    return {
        "classification": "POSSIBLE_REPEATED_CONNECTION_ATTEMPTS",
        "source_ip": first["source_ip"],
        "source_mac": first["source_mac"],
        "destination_ip": first["destination_ip"],
        "destination_mac": destination_mac,
        "destination_identity_status": destination_status,
        "destination_device_id": destination_device_id,
        "capture_ids": captures,
        "destination_port": first["destination_port"],
        "protocol": "TCP",
        "attempt_count": len(queue),
        "unanswered_attempt_count": len(queue),
        "retransmitted_syn_observation_count": retransmitted_syn_count,
        "connection_outcome": "no_handshake_response_observed",
        "failed_connection_confirmed": False,
        "outcome_uncertain": True,
        "uncertainty_reasons": uncertainty_reasons,
        "time_window": {
            "duration_seconds": time_window_seconds,
            "start_timestamp": first["timestamp"],
            "end_timestamp": last["timestamp"],
            "start_elapsed_seconds": (
                first["timestamp_ns"] / _NANOSECONDS_PER_SECOND
            ),
            "end_elapsed_seconds": last["timestamp_ns"] / _NANOSECONDS_PER_SECOND,
        },
        "source_identity_status": source_status,
        "source_device_id": source_device_id,
        "source_identity_reasons": source_reasons,
        "destination_identity_reasons": destination_reasons,
        "deduplication_uncertain": any(
            record["deduplication_uncertain"] for record in syn_records
        ),
        "deduplication_uncertain_record_count": sum(
            record["deduplication_uncertain"] for record in syn_records
        ),
        "deduplication_uncertainty_reasons": deduplication_reasons,
        "evidence_incomplete_reasons": uncertainty_reasons,
        "supporting_evidence": [
            {
                "timestamp": record["timestamp"],
                "capture_source": record.get("capture_source", "pktmon"),
                "event_id": record.get("event_id"),
                "elapsed_seconds": (
                    record["timestamp_ns"] / _NANOSECONDS_PER_SECOND
                ),
                "capture_id": record["capture_id"],
                "source_port": record["source_port"],
                "tcp_flags": list(record["tcp_flags"]),
                "pkt_group_id": record["pkt_group_id"],
                "pkt_number": record["pkt_number"],
                "appearance": record["appearance"],
                "component_id": record["component_id"],
                "edge": record["edge"],
                "packet_tuple": {
                    "source_ip": record["source_ip"],
                    "source_mac": record["source_mac"],
                    "source_port": record["source_port"],
                    "destination_ip": record["destination_ip"],
                    "destination_mac": record["destination_mac"],
                    "destination_port": record["destination_port"],
                    "protocol": record["transport"],
                },
                "source_identity_status": record["source_identity_status"],
                "source_device_id": record["source_device_id"],
                "destination_identity_status": record[
                    "destination_identity_status"
                ],
                "destination_device_id": record["destination_device_id"],
                "is_retransmission": is_retransmission,
                "deduplication_uncertain": record["deduplication_uncertain"],
                "deduplication_uncertainty_reasons": list(
                    record["deduplication_uncertainty_reasons"]
                ),
                "evidence_incomplete_reasons": list(
                    record["evidence_incomplete_reasons"]
                ),
            }
            for attempt in queue
            for index, record in enumerate(attempt["syn_records"])
            for is_retransmission in (index > 0,)
        ],
        "explanation": (
            f"Observed {len(queue)} distinct TCP connection attempts with no "
            "matching handshake response "
            f"from {first['source_ip']} to "
            f"{first['destination_ip']}:{first['destination_port']} "
            f"within {time_window_seconds:g} seconds, exceeding the "
            f"configured threshold of {threshold}; possible repeated "
            "connection attempts. Missing handshake responses do not confirm "
            "that the connections failed; this is not a confirmed attack."
        ),
    }


def _connection_key(record, packet_kind):
    if packet_kind == "syn_ack":
        return (
            record["destination_ip"],
            record["destination_port"],
            record["source_ip"],
            record["source_port"],
            record["transport"],
        )
    return (
        record["source_ip"],
        record["source_port"],
        record["destination_ip"],
        record["destination_port"],
        record["transport"],
    )


def _build_findings(attempts, time_window_seconds, threshold):
    window_ns = int(round(time_window_seconds * _NANOSECONDS_PER_SECOND))
    grouped = defaultdict(list)
    for attempt in attempts:
        first_syn = attempt["syn_records"][0]
        group_key = (
            first_syn["source_ip"],
            first_syn["source_mac"],
            first_syn["destination_ip"],
            first_syn["destination_port"],
            first_syn["transport"],
        )
        grouped[group_key].append(attempt)

    findings = []
    for group_key in sorted(
        grouped,
        key=lambda group: tuple("" if value is None else str(value) for value in group),
    ):
        ordered_attempts = sorted(
            grouped[group_key],
            key=lambda attempt: attempt["start_timestamp_ns"],
        )
        queue = deque()
        finding = None
        for attempt in ordered_attempts:
            while (
                queue
                and attempt["start_timestamp_ns"] - queue[0]["start_timestamp_ns"]
                > window_ns
            ):
                queue.popleft()
            queue.append(attempt)
            if len(queue) > threshold:
                finding = _build_finding(
                    list(queue),
                    time_window_seconds,
                    threshold,
                )
        if finding is not None:
            findings.append(finding)
    return findings


def _consistent_endpoint_identity(records, endpoint):
    status_key = f"{endpoint}_identity_status"
    device_key = f"{endpoint}_device_id"
    if any(record[status_key] != "verified" or not record[device_key] for record in records):
        reasons = _unique_reasons(
            record[f"{endpoint}_identity_reason"]
            for record in records
            if record[status_key] != "verified"
        )
        return IDENTITY_UNVERIFIED, None, reasons
    device_ids = {record[device_key] for record in records}
    identity_macs = {record[f"{endpoint}_identity_mac"] for record in records}
    if len(device_ids) != 1 or len(identity_macs) != 1:
        return (
            IDENTITY_UNVERIFIED,
            None,
            [f"{endpoint} identity is inconsistent across supporting packets"],
        )
    return "verified", next(iter(device_ids)), []


def _consistent_mac(records, field, endpoint):
    values = {record[field] for record in records if record[field] is not None}
    if not values:
        return None, [f"{endpoint} MAC is unavailable"]
    if len(values) > 1:
        return None, [f"{endpoint} MAC is inconsistent across supporting packets"]
    reasons = []
    if any(record[field] is None for record in records):
        reasons.append(f"{endpoint} MAC is missing from some supporting packets")
    return next(iter(values)), reasons


def _unique_values(values):
    result = []
    seen = set()
    for value in values:
        if value is not None and value not in seen:
            result.append(value)
            seen.add(value)
    return sorted(result, key=str)


def _unique_reasons(values):
    return list(
        dict.fromkeys(
            value for value in values if isinstance(value, str) and value
        )
    )


def _report_warning(report):
    parts = []
    if report["skipped_record_count"]:
        reasons = ", ".join(
            f"{reason}={count}"
            for reason, count in report["skipped_reasons"].items()
        )
        parts.append(
            f"skipped {report['skipped_record_count']} record(s): {reasons}"
        )
    if report["deduplication_uncertain_record_count"]:
        parts.append(
            "deduplication uncertain for "
            f"{report['deduplication_uncertain_record_count']} record(s) "
            "without both PktGroupId and PktNumber"
        )
    if report["uncertain_connection_count"]:
        parts.append(
            f"{report['uncertain_connection_count']} connection outcome(s) "
            "are uncertain"
        )
    if report["orphaned_handshake_packet_count"]:
        parts.append(
            f"{report['orphaned_handshake_packet_count']} SYN-ACK packet(s) "
            "had no matching initial SYN"
        )
    return "Connection-attempt detector: " + "; ".join(parts)
