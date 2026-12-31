"""Passive port-scan indicators for observed TCP/UDP packet records."""

from collections import defaultdict, deque
from datetime import datetime, timezone
import ipaddress
import math
import re
import warnings

from gateway.traffic_policy import IDENTITY_UNVERIFIED


DEFAULT_TIME_WINDOW_SECONDS = 60.0
DEFAULT_UNIQUE_PORT_THRESHOLD = 10
_NANOSECONDS_PER_SECOND = 1_000_000_000
_NANOSECONDS_PER_DAY = 86_400 * _NANOSECONDS_PER_SECOND
_PKTMON_TIME = re.compile(
    r"(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})"
    r"(?:\.(?P<fraction>\d{1,9}))?"
)
_MAC_ADDRESS = re.compile(r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}")
_DEFAULT_CAPTURE_SCOPE = object()


def detect_port_scans(
    records,
    *,
    time_window_seconds=DEFAULT_TIME_WINDOW_SECONDS,
    unique_port_threshold=DEFAULT_UNIQUE_PORT_THRESHOLD,
    return_report=False,
    observation_complete=True,
):
    """Return possible scan indicators with packet and outcome diagnostics."""
    _validate_configuration(time_window_seconds, unique_port_threshold)
    if not isinstance(return_report, bool):
        raise ValueError("return_report must be a boolean")
    if not isinstance(observation_complete, bool):
        raise ValueError("observation_complete must be a boolean")
    try:
        iterator = iter(records)
    except TypeError as error:
        raise ValueError("records must be iterable") from error

    window_ns = int(round(time_window_seconds * _NANOSECONDS_PER_SECOND))
    valid_records = []
    skipped_reasons = defaultdict(int)
    for record in iterator:
        parsed, reason = _parse_record(record)
        if reason is not None:
            skipped_reasons[reason] += 1
        else:
            valid_records.append(parsed)

    valid_records = _make_capture_relative(valid_records, skipped_reasons)
    unique_records = []
    uncertain_record_ids = set()
    uncertainty_reasons = defaultdict(int)
    seen_identifiers = {}
    seen_cross_capture_snapshots = {}
    deduplicated_record_count = 0
    for record in valid_records:
        identifier_pair = (record["pkt_group_id"], record["pkt_number"])
        scapy_event_id = record.get("event_id")
        if all(identifier is not None for identifier in identifier_pair):
            identifier_key = ("pktmon", record["capture_scope"], *identifier_pair)
        elif scapy_event_id is not None:
            identifier_key = ("scapy", record["capture_scope"], scapy_event_id)
        else:
            identifier_key = None
        if identifier_key is not None:
            packet_evidence = (
                record["packet_tuple"],
                tuple(sorted(record["tcp_flags"] or ())),
            )
            previous_evidence = seen_identifiers.setdefault(identifier_key, set())
            if packet_evidence in previous_evidence:
                deduplicated_record_count += 1
                continue
            if previous_evidence:
                record["evidence_reasons"].append(
                    "packet identifiers were reused with different packet evidence"
                )
                _mark_uncertain(
                    record,
                    "packet identifiers were reused with different packet evidence",
                    uncertain_record_ids,
                    uncertainty_reasons,
                )
            previous_evidence.add(packet_evidence)
            cross_capture_key = (
                record.get("capture_source", "pktmon"),
                identifier_pair,
                packet_evidence,
                record["timestamp_kind"],
                record["timestamp_value"],
            )
            previous_capture = seen_cross_capture_snapshots.get(
                cross_capture_key
            )
            if (
                previous_capture is not None
                and record["capture_id"] is not None
                and previous_capture != record["capture_id"]
            ):
                deduplicated_record_count += 1
                continue
            seen_cross_capture_snapshots.setdefault(
                cross_capture_key,
                record["capture_id"],
            )
        else:
            reason = (
                "capture packet identity is missing; "
                "duplicate status is uncertain"
            )
            record["evidence_reasons"].append(reason)
            _mark_uncertain(
                record,
                reason,
                uncertain_record_ids,
                uncertainty_reasons,
            )
        if record["capture_id"] is None:
            reason = (
                "capture ID is missing; capture scope is limited to this detector call"
            )
            record["evidence_reasons"].append(reason)
            _mark_uncertain(
                record,
                reason,
                uncertain_record_ids,
                uncertainty_reasons,
            )
        unique_records.append(record)

    udp_candidates = []
    tcp_attempts = []
    pending_attempts = {}
    missing_flag_records = []
    orphaned_handshake_packet_count = 0
    for record in unique_records:
        if record["transport"] == "UDP":
            record["connection_outcome"] = "udp_packet_observed"
            record["outcome_uncertain"] = False
            udp_candidates.append(record)
            continue

        packet_kind = record["tcp_packet_kind"]
        if packet_kind is None:
            if record["tcp_flags_error"] is not None:
                missing_flag_records.append(record)
                _mark_uncertain(
                    record,
                    record["tcp_flags_error"],
                    uncertain_record_ids,
                    uncertainty_reasons,
                )
            continue

        connection_key = _connection_key(record)
        reverse_key = _reverse_connection_key(record)
        timestamp_ns = record["elapsed_ns"]

        if packet_kind == "initial_syn":
            attempt = pending_attempts.get(connection_key)
            if (
                attempt is not None
                and timestamp_ns - attempt["start_timestamp_ns"]
                <= window_ns
            ):
                attempt["syn_records"].append(record)
                continue
            attempt = {
                "connection_key": connection_key,
                "start_timestamp_ns": timestamp_ns,
                "syn_records": [record],
                "syn_ack_records": [],
                "ack_records": [],
                "reset_records": [],
                "successful": False,
                "refused": False,
                "source_reset": False,
            }
            tcp_attempts.append(attempt)
            pending_attempts[connection_key] = attempt
            continue

        if packet_kind == "syn_ack":
            attempt = pending_attempts.get(reverse_key)
            if (
                attempt is not None
                and 0 <= timestamp_ns - attempt["start_timestamp_ns"] <= window_ns
            ):
                attempt["syn_ack_records"].append(record)
            else:
                orphaned_handshake_packet_count += 1
                _mark_uncertain(
                    record,
                    "SYN-ACK has no matching initial SYN in the observed evidence",
                    uncertain_record_ids,
                    uncertainty_reasons,
                )
            continue

        if packet_kind == "ack":
            attempt = pending_attempts.get(connection_key)
            if (
                attempt is None
                or timestamp_ns - attempt["start_timestamp_ns"] > window_ns
            ):
                _mark_uncertain(
                    record,
                    "ACK has no matching initial SYN in the observed evidence",
                    uncertain_record_ids,
                    uncertainty_reasons,
                )
                continue
            attempt["ack_records"].append(record)
            if attempt["syn_ack_records"]:
                attempt["successful"] = True
                pending_attempts.pop(connection_key, None)
            continue

        if packet_kind == "reset":
            attempt = pending_attempts.get(reverse_key)
            if (
                attempt is not None
                and 0 <= timestamp_ns - attempt["start_timestamp_ns"] <= window_ns
            ):
                attempt["refused"] = True
                attempt["reset_records"].append(record)
                pending_attempts.pop(reverse_key, None)
                continue
            attempt = pending_attempts.get(connection_key)
            if (
                attempt is not None
                and 0 <= timestamp_ns - attempt["start_timestamp_ns"] <= window_ns
            ):
                attempt["source_reset"] = True
                attempt["reset_records"].append(record)
                pending_attempts.pop(connection_key, None)
            else:
                _mark_uncertain(
                    record,
                    "RST has no matching initial SYN in the observed evidence",
                    uncertain_record_ids,
                    uncertainty_reasons,
                )

    tcp_candidates = []
    for attempt in tcp_attempts:
        if attempt["successful"] or attempt["source_reset"]:
            continue
        if attempt["refused"]:
            outcome = "refused_connection"
            outcome_reasons = []
            outcome_uncertain = False
        elif attempt["syn_ack_records"]:
            outcome = "incomplete_handshake"
            outcome_reasons = [
                "SYN-ACK was observed but no matching final ACK was observed; "
                "the handshake outcome is uncertain"
            ]
            outcome_uncertain = True
        else:
            matching_missing_flags = [
                record
                for record in missing_flag_records
                if _record_matches_connection(record, attempt["connection_key"])
                and 0
                <= record["elapsed_ns"] - attempt["start_timestamp_ns"]
                <= window_ns
            ]
            if matching_missing_flags:
                outcome = "incomplete_evidence"
                outcome_reasons = [
                    "TCP packet evidence for this connection has missing or "
                    "malformed flags; its outcome is uncertain"
                ]
                outcome_uncertain = True
            elif attempt["ack_records"]:
                outcome = "incomplete_handshake"
                outcome_reasons = [
                    "ACK was observed without a matching SYN-ACK; "
                    "the handshake outcome is uncertain"
                ]
                outcome_uncertain = True
            else:
                outcome = "unanswered_syn"
                outcome_reasons = [
                    "No matching SYN-ACK or reset was observed; "
                    "this does not confirm connection failure"
                ]
                outcome_uncertain = True

        if outcome == "incomplete_evidence":
            for record in attempt["syn_records"]:
                _mark_uncertain(
                    record,
                    outcome_reasons[0],
                    uncertain_record_ids,
                    uncertainty_reasons,
                )
            continue
        if outcome == "incomplete_handshake" and not attempt["syn_ack_records"]:
            for record in attempt["syn_records"]:
                _mark_uncertain(
                    record,
                    outcome_reasons[0],
                    uncertain_record_ids,
                    uncertainty_reasons,
                )
            continue

        for record in attempt["syn_records"]:
            record["connection_outcome"] = outcome
            record["outcome_uncertain"] = outcome_uncertain
            record["connection_uncertainty_reasons"] = list(outcome_reasons)
            record["outcome_evidence_records"] = (
                attempt["reset_records"]
                if attempt["refused"]
                else attempt["syn_ack_records"]
            )
            if outcome_uncertain:
                _mark_uncertain(
                    record,
                    outcome_reasons[0],
                    uncertain_record_ids,
                    uncertainty_reasons,
                )
            tcp_candidates.append(record)

    candidate_records = sorted(
        udp_candidates + tcp_candidates,
        key=lambda record: record["elapsed_ns"],
    )
    active_records = defaultdict(deque)
    active_port_counts = defaultdict(dict)
    findings = {}
    for record in candidate_records:
        key = (
            record["source_ip"],
            record["destination_ip"],
            record["transport"],
        )
        timestamp_ns = record["elapsed_ns"]
        queue = active_records[key]
        port_counts = active_port_counts[key]
        while queue and timestamp_ns - queue[0]["timestamp_ns"] > window_ns:
            expired = queue.popleft()
            port_counts[expired["destination_port"]] -= 1
            if port_counts[expired["destination_port"]] == 0:
                del port_counts[expired["destination_port"]]

        record["timestamp_ns"] = timestamp_ns
        queue.append(record)
        destination_port = record["destination_port"]
        port_counts[destination_port] = port_counts.get(destination_port, 0) + 1

        if len(port_counts) > unique_port_threshold:
            findings[key] = _build_finding(
                queue,
                sorted(port_counts),
                time_window_seconds,
                unique_port_threshold,
            )

    ordered_findings = [findings[key] for key in sorted(findings)]
    if orphaned_handshake_packet_count:
        uncertainty_reasons[
            "Handshake packets without a matching initial SYN could not be correlated"
        ] += orphaned_handshake_packet_count
    report = {
        "findings": ordered_findings,
        "skipped_record_count": sum(skipped_reasons.values()),
        "skipped_reasons": dict(sorted(skipped_reasons.items())),
        "deduplicated_record_count": deduplicated_record_count,
        "uncertain_record_count": len(uncertain_record_ids),
        "observation_complete": observation_complete,
        "uncertainty_reasons": (
            [] if observation_complete else [
                "Scapy capture window was incomplete or unavailable."
            ]
        ),
        "uncertainty_reasons": dict(sorted(uncertainty_reasons.items())),
    }
    if return_report:
        return report
    warning_parts = []
    if report["skipped_record_count"]:
        reason_summary = ", ".join(
            f"{reason}={count}"
            for reason, count in report["skipped_reasons"].items()
        )
        warning_parts.append(
            f"skipped {report['skipped_record_count']} record(s): {reason_summary}"
        )
    if report["uncertain_record_count"]:
        reason_summary = ", ".join(
            f"{reason}={count}"
            for reason, count in report["uncertainty_reasons"].items()
        )
        warning_parts.append(
            f"{report['uncertain_record_count']} record(s) or outcome(s) "
            f"are uncertain: {reason_summary}"
        )
    if warning_parts:
        warnings.warn(
            "Port-scan detector " + "; ".join(warning_parts),
            RuntimeWarning,
            stacklevel=2,
        )
    return ordered_findings


def _mark_uncertain(record, reason, uncertain_record_ids, uncertainty_reasons):
    uncertain_record_ids.add(id(record))
    uncertainty_reasons[reason] += 1


def _connection_key(record):
    return (
        record["source_ip"],
        record["source_port"],
        record["destination_ip"],
        record["destination_port"],
        record["transport"],
    )


def _reverse_connection_key(record):
    return (
        record["destination_ip"],
        record["destination_port"],
        record["source_ip"],
        record["source_port"],
        record["transport"],
    )


def _record_matches_connection(record, connection_key):
    return _connection_key(record) in (
        connection_key,
        (
            connection_key[2],
            connection_key[3],
            connection_key[0],
            connection_key[1],
            connection_key[4],
        ),
    )


def _validate_configuration(time_window_seconds, unique_port_threshold):
    if (
        isinstance(time_window_seconds, bool)
        or not isinstance(time_window_seconds, (int, float))
        or not math.isfinite(time_window_seconds)
        or time_window_seconds <= 0
    ):
        raise ValueError("time_window_seconds must be a positive finite number")
    if (
        isinstance(unique_port_threshold, bool)
        or not isinstance(unique_port_threshold, int)
        or unique_port_threshold < 1
    ):
        raise ValueError("unique_port_threshold must be a positive integer")


def _parse_record(record):
    if not isinstance(record, dict):
        return None, "malformed_record"

    timestamp = record.get("timestamp")
    if not isinstance(timestamp, str) or not timestamp.strip():
        return None, "missing_timestamp"
    timestamp_source = record.get("timestamp_source")
    if timestamp_source == "fallback":
        return None, "fallback_timestamp"
    if timestamp_source not in (None, "pktmon", "scapy"):
        return None, "invalid_timestamp_source"
    try:
        timestamp_kind, timestamp_value = _parse_timestamp(timestamp)
    except (TypeError, ValueError, OverflowError):
        return None, "invalid_timestamp"

    transport = record.get("transport")
    source_ip = record.get("source_ip")
    source_port = record.get("source_port")
    destination_ip = record.get("destination_ip")
    destination_port = record.get("destination_port")
    if (
        not isinstance(transport, str)
        or transport.upper() not in ("TCP", "UDP")
        or not isinstance(source_ip, str)
        or not isinstance(destination_ip, str)
        or isinstance(source_port, bool)
        or not isinstance(source_port, int)
        or not 1 <= source_port <= 65535
        or isinstance(destination_port, bool)
        or not isinstance(destination_port, int)
        or not 1 <= destination_port <= 65535
    ):
        return None, "malformed_record"

    try:
        source_ip = str(ipaddress.ip_address(source_ip.strip()))
        destination_ip = str(ipaddress.ip_address(destination_ip.strip()))
    except (AttributeError, TypeError, ValueError):
        return None, "malformed_record"

    source_mac, source_mac_reason = _normalize_optional_mac(
        record.get("source_mac")
    )
    destination_mac, destination_mac_reason = _normalize_optional_mac(
        record.get("destination_mac")
    )
    source_identity_status, source_device_id, source_identity_reason = (
        _endpoint_identity(record, "source", source_mac)
    )
    destination_identity_status, destination_device_id, destination_identity_reason = (
        _endpoint_identity(record, "destination", destination_mac)
    )

    capture_id = record.get("capture_id")
    if isinstance(capture_id, str):
        capture_id = capture_id.strip() or None
    capture_id_reason = None
    if isinstance(capture_id, bool) or not isinstance(
        capture_id, (str, int, type(None))
    ):
        capture_id = None
        capture_id_reason = "capture ID is malformed"

    transport = transport.upper()
    tcp_flags = None
    tcp_packet_kind = None
    tcp_flags_error = None
    if transport == "TCP":
        raw_flags = record.get("tcp_flags")
        allowed_flags = {"FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"}
        if raw_flags is None:
            tcp_flags_error = "TCP flags are missing; connection outcome is uncertain"
        elif not isinstance(raw_flags, (list, tuple, set)) or any(
            not isinstance(flag, str) for flag in raw_flags
        ):
            tcp_flags_error = (
                "TCP flags are malformed; connection outcome is uncertain"
            )
        else:
            tcp_flags = {flag.strip().upper() for flag in raw_flags if flag.strip()}
            if not tcp_flags.issubset(allowed_flags):
                tcp_flags = None
                tcp_flags_error = (
                    "TCP flags are malformed; connection outcome is uncertain"
                )
            elif not tcp_flags:
                tcp_flags = None
                tcp_flags_error = (
                    "TCP flags are empty; connection outcome is uncertain"
                )
            elif "RST" in tcp_flags:
                tcp_packet_kind = "reset"
            elif "SYN" in tcp_flags and "ACK" in tcp_flags:
                tcp_packet_kind = "syn_ack"
            elif "SYN" in tcp_flags:
                tcp_packet_kind = "initial_syn"
            elif "ACK" in tcp_flags:
                tcp_packet_kind = "ack"

    packet_tuple = (
        source_ip,
        source_mac,
        source_port,
        destination_ip,
        destination_mac,
        destination_port,
        transport,
    )
    evidence_reasons = [
        reason
        for reason in (
            source_mac_reason,
            destination_mac_reason,
            source_identity_reason,
            destination_identity_reason,
            capture_id_reason,
            tcp_flags_error,
        )
        if reason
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
        "transport": transport,
        "tcp_flags": tcp_flags,
        "tcp_packet_kind": tcp_packet_kind,
        "tcp_flags_error": tcp_flags_error,
        "capture_id": capture_id,
        "capture_scope": (
            capture_id if capture_id is not None else _DEFAULT_CAPTURE_SCOPE
        ),
        "pkt_group_id": _valid_packet_id(record.get("pkt_group_id")),
        "pkt_number": _valid_packet_id(record.get("pkt_number")),
        "event_id": _valid_packet_id(record.get("event_id"))
        if record.get("capture_source") == "scapy_npcap_ethernet2" else None,
        "capture_source": record.get("capture_source", "pktmon"),
        "appearance": record.get("appearance"),
        "source_identity_status": source_identity_status,
        "source_device_id": source_device_id,
        "source_identity_reason": source_identity_reason,
        "destination_identity_status": destination_identity_status,
        "destination_device_id": destination_device_id,
        "destination_identity_reason": destination_identity_reason,
        "packet_tuple": packet_tuple,
        "evidence_reasons": evidence_reasons,
    }, None


def _parse_timestamp(value):
    value = value.strip()
    match = _PKTMON_TIME.fullmatch(value)
    if match is not None:
        hour = int(match.group("hour"))
        minute = int(match.group("minute"))
        second = int(match.group("second"))
        if hour > 23 or minute > 59 or second > 59:
            raise ValueError("invalid PktMon time-of-day")
        fraction = match.group("fraction") or ""
        fractional_ns = int(fraction.ljust(9, "0")) if fraction else 0
        seconds = hour * 3600 + minute * 60 + second
        return "time_of_day", seconds * _NANOSECONDS_PER_SECOND + fractional_ns

    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        epoch = datetime(1970, 1, 1)
        kind = "datetime_naive"
    else:
        parsed = parsed.astimezone(timezone.utc)
        epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
        kind = "datetime_aware"
    delta = parsed - epoch
    timestamp_ns = (
        (delta.days * 86_400 + delta.seconds) * _NANOSECONDS_PER_SECOND
        + delta.microseconds * 1_000
    )
    return kind, timestamp_ns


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


def _unwrap_time_of_day_records(records, skipped_reasons):
    unwrapped = []
    previous_time = None
    day_offset = 0
    for record in records:
        _, time_ns, *fields = record
        if previous_time is not None and time_ns < previous_time:
            backward_delta = previous_time - time_ns
            if backward_delta > _NANOSECONDS_PER_DAY // 2:
                day_offset += _NANOSECONDS_PER_DAY
            else:
                skipped_reasons["out_of_order_time_of_day"] += 1
                continue
        previous_time = time_ns
        unwrapped.append((day_offset + time_ns, *fields))

    if not unwrapped:
        return []
    first_timestamp = unwrapped[0][0]
    return [
        (timestamp - first_timestamp, *record[1:])
        for record in unwrapped
        for timestamp in (record[0],)
    ]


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
            return "verified", identity["device_id"], None
        if packet_mac is None:
            reason = f"{endpoint} packet MAC is missing"
        elif identity_mac != packet_mac:
            reason = f"{endpoint} packet MAC conflicts with classified identity"
        else:
            reason = f"{endpoint} classified identity MAC is missing or malformed"
        return IDENTITY_UNVERIFIED, None, reason
    if isinstance(identity, dict) and isinstance(identity.get("reason"), str):
        reason = identity["reason"].strip() or f"{endpoint} identity is unverified"
    else:
        reason = f"{endpoint} identity is unavailable or unverified"
    return IDENTITY_UNVERIFIED, None, reason


def _build_finding(queue, observed_ports, time_window_seconds, threshold):
    source_status, source_device_id, source_reasons = _consistent_identity(
        queue,
        "source",
    )
    destination_status, destination_device_id, destination_reasons = (
        _consistent_identity(queue, "destination")
    )
    source_mac, source_mac_reasons = _consistent_mac(
        queue,
        "source_mac",
        "source",
    )
    destination_mac, destination_mac_reasons = _consistent_mac(
        queue,
        "destination_mac",
        "destination",
    )
    evidence_reasons = _unique_reasons(
        [
            reason
            for record in queue
            for reason in (
                record["evidence_reasons"]
                + record.get("connection_uncertainty_reasons", [])
            )
        ]
        + source_reasons
        + destination_reasons
        + source_mac_reasons
        + destination_mac_reasons
    )
    outcome_evidence = []
    for record in queue:
        for response in record.get("outcome_evidence_records", []):
            reference = _packet_reference(response)
            reference["evidence_role"] = "connection_outcome"
            outcome_evidence.append(reference)
    captures = _unique_values(
        [
            record["capture_id"]
            for record in queue
        ]
        + [
            response.get("capture_id")
            for record in queue
            for response in record.get("outcome_evidence_records", [])
        ]
    )
    start_record = queue[0]
    end_record = queue[-1]
    transport = start_record["transport"]
    if transport == "TCP":
        explanation = (
            f"Source {start_record['source_ip']} had scan-like TCP connection "
            f"evidence for {len(observed_ports)} unique destination ports on "
            f"{start_record['destination_ip']} within "
            f"{time_window_seconds:g} seconds, exceeding the configured "
            f"threshold of {threshold}; possible port scan, not a confirmed attack."
        )
    else:
        explanation = (
            f"Source {start_record['source_ip']} sent UDP packets to "
            f"{len(observed_ports)} unique destination ports on "
            f"{start_record['destination_ip']} within "
            f"{time_window_seconds:g} seconds, exceeding the configured "
            f"threshold of {threshold}; possible port scan, not a confirmed attack."
        )
    return {
        "classification": "POSSIBLE_PORT_SCAN",
        "protocol": transport,
        "source_ip": start_record["source_ip"],
        "source_mac": source_mac,
        "destination_ip": start_record["destination_ip"],
        "destination_mac": destination_mac,
        "destination_identity_status": destination_status,
        "destination_device_id": destination_device_id,
        "capture_ids": captures,
        "time_window": {
            "duration_seconds": time_window_seconds,
            "start_timestamp": start_record["timestamp"],
            "end_timestamp": end_record["timestamp"],
            "start_elapsed_seconds": (
                start_record["timestamp_ns"] / _NANOSECONDS_PER_SECOND
            ),
            "end_elapsed_seconds": (
                end_record["timestamp_ns"] / _NANOSECONDS_PER_SECOND
            ),
        },
        "unique_port_count": len(observed_ports),
        "observed_ports": observed_ports,
        "outcome_uncertain": any(
            record.get("outcome_uncertain", False) for record in queue
        ),
        "source_identity_status": source_status,
        "source_device_id": source_device_id,
        "source_identity_reasons": source_reasons,
        "destination_identity_reasons": destination_reasons,
        "evidence_incomplete_reasons": evidence_reasons,
        "supporting_packet_references": [
            _packet_reference(record) for record in queue
        ],
        "outcome_evidence_references": outcome_evidence,
        "explanation": explanation,
    }


def _packet_reference(record):
    evidence_reasons = (
        record["evidence_reasons"]
        + record.get("connection_uncertainty_reasons", [])
    )
    return {
        "capture_id": record["capture_id"],
        "capture_source": record.get("capture_source", "pktmon"),
        "event_id": record.get("event_id"),
        "pkt_group_id": record["pkt_group_id"],
        "pkt_number": record["pkt_number"],
        "appearance": record["appearance"],
        "timestamp": record["timestamp"],
        "packet_tuple": {
            "source_ip": record["source_ip"],
            "source_mac": record["source_mac"],
            "source_port": record["source_port"],
            "destination_ip": record["destination_ip"],
            "destination_mac": record["destination_mac"],
            "destination_port": record["destination_port"],
            "protocol": record["transport"],
        },
        "tcp_flags": (
            sorted(record["tcp_flags"])
            if record["tcp_flags"] is not None
            else None
        ),
        "connection_outcome": record.get("connection_outcome"),
        "outcome_uncertain": record.get("outcome_uncertain", False),
        "evidence_incomplete_reasons": _unique_reasons(evidence_reasons),
    }


def _consistent_identity(records, endpoint):
    status_key = f"{endpoint}_identity_status"
    device_key = f"{endpoint}_device_id"
    if any(
        record[status_key] != "verified" or not record[device_key]
        for record in records
    ):
        return (
            IDENTITY_UNVERIFIED,
            None,
            _unique_reasons(
                record[f"{endpoint}_identity_reason"]
                for record in records
                if record[status_key] != "verified"
            ),
        )
    device_ids = {record[device_key] for record in records}
    if len(device_ids) != 1:
        return (
            IDENTITY_UNVERIFIED,
            None,
            [f"{endpoint} device identity is inconsistent across supporting packets"],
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
