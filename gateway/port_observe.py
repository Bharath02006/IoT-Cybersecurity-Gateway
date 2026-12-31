"""Passively observe TCP/UDP ports on the configured PktMon component."""

from copy import deepcopy
from datetime import datetime, timezone
import ipaddress
import math
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import uuid

from gateway.traffic_policy import (
    EXPECTED,
    IDENTITY_UNVERIFIED,
    KNOWN_BACKGROUND,
    UNKNOWN,
    TrafficPolicy,
)
from gateway.device_inventory import (
    ESP32_DEVICE_ID,
    ESP32_MAC,
    LAPTOP_DEVICE_ID,
    LAPTOP_IP,
    LAPTOP_MAC,
)
from gateway.port_scan import detect_port_scans
from gateway.connection_attempts import detect_connection_attempts
from gateway.link_stats import LinkStatsError, read_ethernet2_counters
from gateway.live_packet_capture import (
    ETHERNET2_DESCRIPTION,
    ETHERNET2_INDEX,
    ETHERNET2_IP,
    ETHERNET2_MAC,
    ETHERNET2_NAME,
)
from gateway.risk_assessment import assess_risk
from gateway.rules import (
    BaselineError,
    BaselineThresholds,
    FlowBaselineThresholds,
    RuleInputError,
    evaluate_flow_traffic_rules,
    evaluate_scapy_flow_traffic_rules,
    evaluate_traffic_rules,
    load_baseline_thresholds,
    load_flow_baseline_thresholds,
    load_scapy_flow_baseline_thresholds,
)
from gateway.windows import WindowError, measure_window


ADAPTER_NAME = ETHERNET2_NAME
_CONNECTION_ATTEMPT_TIMESTAMP_SOURCES = "_connection_attempt_timestamp_sources"
_COUNTER_START_READING = "_ethernet2_counter_start_reading"
_COUNTER_END_READING = "_ethernet2_counter_end_reading"
_COUNTER_START_ERROR = "_ethernet2_counter_start_error"
_COUNTER_END_ERROR = "_ethernet2_counter_end_error"
_ENDPOINT = re.compile(
    r"(?<![0-9A-Za-z:.])"
    r"(?P<ip>\[[0-9A-Fa-f:.]+\]|(?:\d{1,3}\.){3}\d{1,3}|"
    r"(?=[0-9A-Fa-f:.]*:)[0-9A-Fa-f:.]+)"
    r"(?P<separator>[:.])(?P<port>\d{1,5})(?![\d.])"
)
_TIMESTAMP = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}"
    r"(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)"
)
_PKTMON_TIME = re.compile(
    r"^(?P<timestamp>\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?)"
)
_PKTMON_TRANSPORT = re.compile(r"\bproto\s+(TCP|UDP)\b", re.IGNORECASE)
_PKTMON_PACKET_START = re.compile(r"\bPktGroupId\b", re.IGNORECASE)
_PKTMON_EVENT_ID = re.compile(r"\bEvent:\s*(?P<value>\d+)\b", re.IGNORECASE)
_PKTMON_PACKET_ID = re.compile(r"\bPktGroupId\s+(?P<value>\d+)\b", re.IGNORECASE)
_PKTMON_METADATA_PATTERNS = {
    "pkt_group_id": _PKTMON_PACKET_ID,
    "pkt_number": re.compile(r"\bPktNumber\s+(?P<value>\d+)\b", re.IGNORECASE),
    "appearance": re.compile(r"\bAppearance\s+(?P<value>\d+)\b", re.IGNORECASE),
    "component_id": re.compile(r"\bComponent\s+(?P<value>\d+)\b", re.IGNORECASE),
    "edge": re.compile(r"\bEdge\s+(?P<value>\d+)\b", re.IGNORECASE),
    "original_size": re.compile(r"\bOriginalSize\s+(?P<value>\d+)\b", re.IGNORECASE),
    "logged_size": re.compile(r"\bLoggedSize\s+(?P<value>\d+)\b", re.IGNORECASE),
}
_PKTMON_DIRECTION = re.compile(r"\bDirection\s+(?P<value>Rx|Tx)\b", re.IGNORECASE)
_PKTMON_ETHER_TYPE = re.compile(r"\bethertype\s+(?P<value>[A-Za-z0-9_.-]+)", re.IGNORECASE)
_PKTMON_NETWORK_PROTOCOL = re.compile(
    r"\b(?:proto|next-header)\s+(?P<value>[A-Za-z0-9_.-]+)",
    re.IGNORECASE,
)
_MAC_ADDRESS = r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}"
_MAC_PAIR = re.compile(
    rf"(?P<source>{_MAC_ADDRESS})\s*>\s*(?P<destination>{_MAC_ADDRESS})",
    re.IGNORECASE,
)
_TCP_FLAGS = re.compile(r"\bFlags\s+\[(?P<flags>[^\]]*)\]", re.IGNORECASE)
_PKTMON_LOG_FILE = re.compile(
    r"^\s*Log file:\s*(?P<path>.+?\.etl)(?:\s|$)",
    re.IGNORECASE | re.MULTILINE,
)


class PortObservationError(Exception):
    """PktMon output or the requested observation cannot be used safely."""


class PktMonUnavailableError(PortObservationError):
    """PktMon is absent or unavailable to the current process."""


class PktMonPermissionError(PktMonUnavailableError):
    """PktMon requires permissions that the current process does not have."""


def validate_capture_options(component_id, duration_seconds, interval_seconds):
    """Validate the adapter component and window schedule."""
    if isinstance(component_id, bool) or not isinstance(component_id, int) or component_id < 1:
        raise ValueError("component_id must be a positive PktMon component ID")
    for name, value in (
        ("duration", duration_seconds),
        ("interval", interval_seconds),
    ):
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"{name} must be a positive number of seconds")
        if not math.isfinite(value) or value <= 0:
            raise ValueError(f"{name} must be a positive number of seconds")
    return component_id, float(duration_seconds), float(interval_seconds)


def parse_pktmon_output(text, fallback_timestamp):
    """Extract TCP/UDP endpoint observations from PktMon's tcpdump-style text.

    PktMon component metadata and non-port protocols are ignored. A malformed
    TCP/UDP line is reported rather than silently interpreted as a port.
    """
    observations, _ = _parse_pktmon_output_with_timestamp_sources(
        text,
        fallback_timestamp,
    )
    return observations


def _parse_pktmon_output_with_timestamp_sources(text, fallback_timestamp):
    """Return packet records and timestamp provenance as parallel lists."""
    if not isinstance(text, str):
        raise PortObservationError("PktMon text output must be a string")
    if not isinstance(fallback_timestamp, str) or not fallback_timestamp.strip():
        raise PortObservationError("a window timestamp is required")

    observations = []
    timestamp_sources = []
    lines = text.splitlines()
    packet_starts = [
        index for index, line in enumerate(lines)
        if _PKTMON_PACKET_START.search(line) is not None
    ]
    packet_start_set = set(packet_starts)
    packet_start_positions = {line_index: position for position, line_index in enumerate(packet_starts)}
    line_index = 0
    while line_index < len(lines):
        if line_index in packet_start_set:
            packet_position = packet_start_positions[line_index]
            end_index = (
                packet_starts[packet_position + 1]
                if packet_position + 1 < len(packet_starts)
                else len(lines)
            )
            parsed_packet = _parse_pktmon_packet_block(
                lines[line_index:end_index],
                line_index + 1,
                fallback_timestamp,
            )
            if parsed_packet is not None:
                record, timestamp_source = parsed_packet
                observations.append(record)
                timestamp_sources.append(timestamp_source)
            line_index = end_index
            continue

        line = lines[line_index]
        line_number = line_index + 1
        protocol_match = re.search(r"\b(TCP|UDP)\b", line, re.IGNORECASE)
        if protocol_match is None or ">" not in line:
            line_index += 1
            continue

        endpoints = _parse_endpoint_pair(line)
        if endpoints is None:
            is_pktmon_metadata = _PKTMON_TRANSPORT.search(line) is not None
            continuation_index = line_index + 1
            if (
                is_pktmon_metadata
                and continuation_index < len(lines)
                and continuation_index not in packet_start_set
                and lines[continuation_index][:1].isspace()
            ):
                endpoints = _parse_endpoint_pair(lines[continuation_index])
        if endpoints is None:
            raise PortObservationError(
                f"malformed TCP/UDP endpoint data on PktMon line {line_number}"
            )

        record, timestamp_source = _build_packet_observation(
            (line,),
            protocol_match.group(1).upper(),
            endpoints,
            fallback_timestamp,
            {},
        )
        observations.append(record)
        timestamp_sources.append(timestamp_source)
        line_index += 1
    return observations, timestamp_sources


def _parse_pktmon_packet_block(lines, line_number, fallback_timestamp):
    """Parse one PktMon packet metadata line and its continuation lines."""
    protocol_match = None
    for line in lines:
        protocol_match = re.search(r"\b(TCP|UDP)\b", line, re.IGNORECASE)
        if protocol_match is not None:
            break
    if protocol_match is None:
        return None

    endpoint_pairs = []
    for line in lines:
        endpoints = _parse_endpoint_pair(line)
        if endpoints is not None:
            endpoint_pairs.append(endpoints)
    if not endpoint_pairs:
        raise PortObservationError(
            f"malformed TCP/UDP endpoint data on PktMon line {line_number}"
        )
    if len(endpoint_pairs) > 1:
        raise PortObservationError(
            f"ambiguous TCP/UDP endpoint data on PktMon line {line_number}"
        )

    metadata = _parse_pktmon_metadata(lines[0])
    return _build_packet_observation(
        lines,
        protocol_match.group(1).upper(),
        endpoint_pairs[0],
        fallback_timestamp,
        metadata,
    )


def _parse_pktmon_metadata(line):
    """Read optional PktMon metadata without rejecting an otherwise valid packet."""
    metadata = {name: None for name in _PKTMON_METADATA_PATTERNS}
    for name, pattern in _PKTMON_METADATA_PATTERNS.items():
        match = pattern.search(line)
        if match is not None:
            try:
                metadata[name] = int(match.group("value"))
            except ValueError:
                pass

    direction_match = _PKTMON_DIRECTION.search(line)
    metadata["direction"] = (
        direction_match.group("value").capitalize()
        if direction_match is not None
        else None
    )
    return metadata


def parse_pktmon_event_evidence(text, component_id=None, *, esp32_ip=None):
    """Parse generic PktMon packet events, summaries, and ETL loss metadata.

    This evidence is deliberately separate from the TCP/UDP port observations
    used by existing classification and detection code. It describes PktMon's
    component/edge capture scope, not physical-wire completeness.
    """
    if not isinstance(text, str):
        raise PortObservationError("PktMon text output must be a string")

    packet_events = []
    flow_counters = []
    drop_counters = []
    event_blocks = []
    current = []
    for line in text.splitlines():
        if _PKTMON_EVENT_ID.search(line) is not None:
            if current:
                event_blocks.append(current)
            current = [line]
        elif current:
            current.append(line)
    if current:
        event_blocks.append(current)

    parse_errors = []
    for block in event_blocks:
        flattened = " ".join(line.strip() for line in block if line.strip())
        event_match = _PKTMON_EVENT_ID.search(flattened)
        if event_match is None:
            continue
        event_id = int(event_match.group("value"))
        if event_id in (80, 90):
            summary, error = _parse_pktmon_counter_summary(flattened, event_id)
            (drop_counters if event_id == 80 else flow_counters).append(summary)
            if error:
                parse_errors.append(error)
        elif _PKTMON_PACKET_ID.search(flattened) is not None:
            packet = _parse_pktmon_generic_packet_block(block, event_id)
            packet_events.append(packet)

    events_lost, events_lost_error = _parse_etl_loss_field(text, "EventsLost")
    buffers_lost, buffers_lost_error = _parse_etl_loss_field(text, "BuffersLost")
    if events_lost_error:
        parse_errors.append(events_lost_error)
    if buffers_lost_error:
        parse_errors.append(buffers_lost_error)

    return _reconcile_pktmon_event_evidence(
        packet_events,
        flow_counters,
        drop_counters,
        events_lost,
        buffers_lost,
        component_id,
        parse_errors,
        esp32_ip=esp32_ip,
    )


def _parse_pktmon_generic_packet_block(lines, event_id):
    flattened = " ".join(line.strip() for line in lines if line.strip())
    metadata = _parse_pktmon_metadata(lines[0])
    kind = "packet" if event_id == 160 else "unknown"
    if re.search(r"\bDrop(?:Reason|Location)?\b", flattened, re.IGNORECASE):
        kind = "drop_packet"

    source_mac = destination_mac = None
    for line in lines:
        mac_match = _MAC_PAIR.search(line)
        if mac_match:
            source_mac = mac_match.group("source").replace("-", ":").lower()
            destination_mac = mac_match.group("destination").replace("-", ":").lower()
            break

    endpoint_pairs = [
        endpoints for line in lines
        if (endpoints := _parse_endpoint_pair(line)) is not None
    ]
    endpoints = endpoint_pairs[0] if len(endpoint_pairs) == 1 else None
    source_ip = endpoints[0][0] if endpoints else None
    destination_ip = endpoints[1][0] if endpoints else None
    source_port = endpoints[0][1] if endpoints else None
    destination_port = endpoints[1][1] if endpoints else None
    if source_ip is None and source_mac == ESP32_MAC.lower().replace("-", ":"):
        arp_source = re.search(r"\btell\s+([0-9.]+)\b", flattened, re.IGNORECASE)
        if arp_source:
            source_ip = arp_source.group(1)

    ether_match = _PKTMON_ETHER_TYPE.search(flattened)
    protocol_match = _PKTMON_NETWORK_PROTOCOL.search(flattened)
    timestamp, _ = _packet_timestamp(lines, "")
    return {
        "event_id": event_id,
        "event_kind": kind,
        "timestamp": timestamp,
        "direction": metadata["direction"],
        "component_id": metadata["component_id"],
        "edge": metadata["edge"],
        "pkt_group_id": metadata["pkt_group_id"],
        "pkt_number": metadata["pkt_number"],
        "appearance": metadata["appearance"],
        "original_size": metadata["original_size"],
        "logged_size": metadata["logged_size"],
        "source_mac": source_mac,
        "destination_mac": destination_mac,
        "ether_type": ether_match.group("value").upper() if ether_match else None,
        "network_protocol": (
            protocol_match.group("value").upper() if protocol_match else None
        ),
        "source_ip": source_ip,
        "source_port": source_port,
        "destination_ip": destination_ip,
        "destination_port": destination_port,
    }


def _parse_pktmon_counter_summary(text, event_id):
    kind = "drop_counters" if event_id == 80 else "flow_counters"
    component_match = re.search(r"\bComponent\s+(\d+)\b", text, re.IGNORECASE)
    result = {
        "event_id": event_id,
        "event_kind": kind,
        "component_id": int(component_match.group(1)) if component_match else None,
        "edge": None,
        "edge_id": None,
        "rx_packets": None,
        "rx_bytes": None,
        "tx_packets": None,
        "tx_bytes": None,
    }
    error = None
    if event_id == 90:
        edge_match = re.search(
            r"\bEdge\s+(?P<edge>[A-Za-z]+)\s*,\s*Edge Id\s+(?P<id>\d+)\b",
            text,
            re.IGNORECASE,
        )
        if edge_match:
            result["edge"] = edge_match.group("edge").capitalize()
            result["edge_id"] = int(edge_match.group("id"))
    for label, direction in (("In", "rx"), ("Out", "tx")):
        match = re.search(
            rf"\bDirection\s+{label}\s*=\s*(Rx|Tx)\s*,\s*"
            rf"Packets\s+{label}\s+(\d+)\s*,\s*Bytes\s+{label}\s+(\d+)\b",
            text,
            re.IGNORECASE,
        )
        if match:
            result[f"{direction}_direction"] = match.group(1).capitalize()
            result[f"{direction}_packets"] = int(match.group(2))
            result[f"{direction}_bytes"] = int(match.group(3))
    required = ["component_id", "rx_packets", "rx_bytes", "tx_packets", "tx_bytes"]
    if event_id == 90:
        required.extend(("edge_id", "edge"))
    if any(result.get(field) is None for field in required):
        error = f"malformed or incomplete PktMon {kind} summary"
    elif result.get("rx_direction") != "Rx" or result.get("tx_direction") != "Tx":
        error = f"unexpected direction labels in PktMon {kind} summary"
    return result, error


def _parse_etl_loss_field(text, field):
    header_lines = [
        line for line in text.splitlines()
        if re.search(r"\bEvent:\s*Header\b", line, re.IGNORECASE)
    ]
    if len(header_lines) != 1:
        return None, "ETL text must contain exactly one header record"
    matches = re.findall(
        rf"\b{field}\s*:\s*([^,\s]+)", header_lines[0], re.IGNORECASE
    )
    if len(matches) != 1:
        return None, f"ETL header must contain exactly one {field} value"
    try:
        value = int(matches[0])
    except (TypeError, ValueError):
        return None, f"ETL header has malformed {field} value"
    if value < 0:
        return None, f"ETL header has invalid {field} value"
    return value, None


def _reconcile_pktmon_event_evidence(
    packet_events,
    flow_counters,
    drop_counters,
    events_lost,
    buffers_lost,
    component_id,
    parse_errors,
    esp32_ip=None,
):
    reasons = list(parse_errors)
    if events_lost != 0:
        reasons.append("EventsLost is missing, invalid, or nonzero")
    if buffers_lost != 0:
        reasons.append("BuffersLost is missing, invalid, or nonzero")
    target_components = (
        {component_id} if component_id is not None
        else {row["component_id"] for row in flow_counters if row["component_id"] is not None}
    )

    flow_summaries = {}
    for summary in flow_counters:
        if summary["component_id"] not in target_components:
            continue
        if summary["edge_id"] is None:
            continue
        for direction in ("rx", "tx"):
            key = (summary["component_id"], summary["edge_id"], direction)
            if key in flow_summaries:
                reasons.append("duplicate Flow Counter dimensions")
            flow_summaries[key] = (summary[f"{direction}_packets"], summary[f"{direction}_bytes"])

    flow_observed = {}
    flow_signatures = {}
    drop_observed = {}
    drop_signatures = {}
    logical_packets = set()
    configured_ip_mismatches = set()
    configured_ip_mismatch_packet_count = 0
    for packet in packet_events:
        component = packet["component_id"]
        if component is None:
            reasons.append("packet event lacks component identity")
            continue
        if target_components and component not in target_components:
            continue
        if packet["source_mac"] == ESP32_MAC.lower().replace("-", ":"):
            source_ip = packet["source_ip"]
            if source_ip and source_ip != esp32_ip:
                try:
                    unspecified_ip = ipaddress.ip_address(source_ip).is_unspecified
                except ValueError:
                    unspecified_ip = False
                if not unspecified_ip:
                    configured_ip_mismatches.add(source_ip)
                    configured_ip_mismatch_packet_count += 1
        identity = (packet["pkt_group_id"], packet["pkt_number"])
        if identity[0] is not None and identity[1] is not None:
            logical_packets.add(identity)
        if packet["event_kind"] == "unknown":
            reasons.append("packet event has an unknown event kind")
            continue
        if packet["direction"] not in ("Rx", "Tx"):
            reasons.append("packet event lacks a usable direction")
            continue
        size = packet["original_size"]
        if size is None or size < 0:
            reasons.append("packet event lacks a valid OriginalSize")
            continue
        if identity[0] is None or identity[1] is None:
            reasons.append("packet event lacks PktGroupId/PktNumber")
            continue
        if packet["event_kind"] == "drop_packet":
            key = (component, packet["direction"].lower())
            signature_key = (component, packet["direction"], identity)
            signatures = drop_signatures.setdefault(signature_key, set())
            signatures.add(size)
            continue
        edge_id = packet["edge"]
        if edge_id is None:
            reasons.append("packet event lacks edge identity")
            continue
        key = (component, edge_id, packet["direction"].lower())
        signature_key = (component, edge_id, packet["direction"], identity)
        flow_signatures.setdefault(signature_key, set()).add(size)

    for signature_key, sizes in flow_signatures.items():
        component, edge_id, direction, _identity = signature_key
        if len(sizes) != 1:
            reasons.append("one logical packet has conflicting sizes on a component edge")
            continue
        key = (component, edge_id, direction.lower())
        packets, byte_count = flow_observed.get(key, (0, 0))
        flow_observed[key] = (packets + 1, byte_count + next(iter(sizes)))

    drop_summary = {}
    for summary in drop_counters:
        component = summary["component_id"]
        if component not in target_components:
            continue
        for direction in ("rx", "tx"):
            key = (component, direction)
            if key in drop_summary:
                reasons.append("duplicate Drop Counter dimensions")
            drop_summary[key] = (summary[f"{direction}_packets"], summary[f"{direction}_bytes"])
    for signature_key, sizes in drop_signatures.items():
        component, direction, _identity = signature_key
        if len(sizes) != 1:
            reasons.append("one dropped logical packet has conflicting sizes")
            continue
        key = (component, direction.lower())
        packets, byte_count = drop_observed.get(key, (0, 0))
        drop_observed[key] = (packets + 1, byte_count + next(iter(sizes)))

    flow_results = []
    for key in sorted(set(flow_summaries) | set(flow_observed)):
        expected = flow_summaries.get(key)
        observed = flow_observed.get(key, (0, 0))
        matches = expected is not None and expected == observed
        flow_results.append({
            "component_id": key[0], "edge_id": key[1], "direction": key[2].upper(),
            "counter_packets_bytes": expected, "event_packets_bytes": observed,
            "matches": matches,
        })
        if not matches:
            reasons.append("Flow Counter and packet event totals do not match by component/edge/direction")
    if target_components and not flow_summaries:
        reasons.append("no complete Flow Counter summary for the requested component")

    drop_results = []
    for key in sorted(set(drop_summary) | set(drop_observed)):
        expected = drop_summary.get(key)
        observed = drop_observed.get(key, (0, 0))
        matches = expected is not None and expected == observed
        drop_results.append({
            "component_id": key[0], "direction": key[1].upper(),
            "counter_packets_bytes": expected, "event_packets_bytes": observed,
            "matches": matches,
        })
        if not matches:
            reasons.append("Drop Counter and dropped packet totals do not match by component/direction")
    if target_components and not drop_summary:
        reasons.append("no complete Drop Counter summary for the requested component")

    edge_ids = sorted({key[1] for key in flow_summaries if key[0] in target_components})
    reconciled = not reasons and bool(target_components)
    return {
        "status": "reconciled" if reconciled else "incomplete",
        "reconciled": reconciled,
        "scope": {
            "component_ids": sorted(target_components),
            "edge_ids": edge_ids,
            "description": "PktMon component/edge evidence only; not physical-wire completeness",
        },
        "events_lost": events_lost,
        "buffers_lost": buffers_lost,
        "packet_events": packet_events,
        "flow_counters": flow_counters,
        "drop_counters": drop_counters,
        "flow_reconciliation": flow_results,
        "drop_reconciliation": drop_results,
        "logical_unique_packet_count": len(logical_packets),
        "configured_esp32_source_ip_mismatch_count": configured_ip_mismatch_packet_count,
        "configured_esp32_source_ip_mismatch_ips": sorted(configured_ip_mismatches),
        "incomplete_reasons": sorted(set(reasons)),
    }


def _build_packet_observation(lines, protocol, endpoints, fallback_timestamp, metadata):
    source_ip, source_port = endpoints[0]
    destination_ip, destination_port = endpoints[1]
    source_mac = None
    destination_mac = None
    for line in lines:
        mac_match = _MAC_PAIR.search(line)
        if mac_match is not None:
            source_mac = mac_match.group("source").replace("-", ":").lower()
            destination_mac = mac_match.group("destination").replace("-", ":").lower()
            break

    timestamp, timestamp_source = _packet_timestamp(lines, fallback_timestamp)
    tcp_flags = _parse_tcp_flags(lines) if protocol == "TCP" else None
    observation = {
        "timestamp": timestamp,
        "transport": protocol,
        "source_ip": source_ip,
        "source_port": source_port,
        "destination_ip": destination_ip,
        "destination_port": destination_port,
        "source_mac": source_mac,
        "destination_mac": destination_mac,
        "tcp_flags": tcp_flags,
        "direction": metadata.get("direction"),
        "pkt_group_id": metadata.get("pkt_group_id"),
        "pkt_number": metadata.get("pkt_number"),
        "appearance": metadata.get("appearance"),
        "component_id": metadata.get("component_id"),
        "edge": metadata.get("edge"),
        "original_size": metadata.get("original_size"),
        "logged_size": metadata.get("logged_size"),
    }
    return observation, timestamp_source


def _packet_timestamp(lines, fallback_timestamp):
    for line in lines:
        candidate = line.strip()
        timestamp_match = _TIMESTAMP.match(candidate)
        if timestamp_match is not None:
            timestamp = timestamp_match.group("timestamp")
            try:
                datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
            except ValueError:
                continue
            return timestamp, "pktmon"

        # PktMon's time-of-day prefix has no date or timezone; retain it verbatim.
        time_match = _PKTMON_TIME.match(candidate)
        if time_match is not None:
            timestamp = time_match.group("timestamp")
            try:
                datetime.strptime(timestamp.split(".", 1)[0], "%H:%M:%S")
            except ValueError:
                continue
            return timestamp, "pktmon"
    return fallback_timestamp, "fallback"


def _parse_tcp_flags(lines):
    """Return recognized TCP flags in stable order; UDP records never call this."""
    flags = set()
    for line in lines:
        match = _TCP_FLAGS.search(line)
        if match is None:
            continue
        value = match.group("flags").upper()
        if re.search(r"\bSYN\b", value):
            flags.add("SYN")
        if re.search(r"\bACK\b", value):
            flags.add("ACK")
        if re.search(r"\bRST\b", value):
            flags.add("RST")
        symbols = re.sub(r"\b(?:SYN|ACK|RST)\b", "", value)
        if "S" in symbols:
            flags.add("SYN")
        if "." in symbols or "A" in symbols:
            flags.add("ACK")
        if "R" in symbols:
            flags.add("RST")
    return [flag for flag in ("SYN", "ACK", "RST") if flag in flags] or None


def build_measurement_window(
    observations,
    *,
    timestamp_utc,
    elapsed_seconds,
    component_id,
    pktmon_event_evidence=None,
    policy=None,
):
    """Summarize one capture window without classifying its traffic."""
    if not isinstance(timestamp_utc, str) or not timestamp_utc.strip():
        raise ValueError("timestamp_utc must be a non-empty string")
    if (
        isinstance(elapsed_seconds, bool)
        or not isinstance(elapsed_seconds, (int, float))
        or not math.isfinite(elapsed_seconds)
        or elapsed_seconds <= 0
    ):
        raise ValueError("elapsed_seconds must be a positive finite number")
    if isinstance(component_id, bool) or not isinstance(component_id, int) or component_id < 1:
        raise ValueError("component_id must be a positive PktMon component ID")
    if not isinstance(observations, (list, tuple)):
        raise ValueError("observations must be a list or tuple")
    for item in observations:
        if not isinstance(item, dict):
            raise ValueError("each observation must be an object")

    ports = sorted({item["destination_port"] for item in observations})
    policy = policy or TrafficPolicy()
    flow_traffic_measurement = _measure_flow_traffic(
        observations,
        float(elapsed_seconds),
        policy.inventory,
    )
    if pktmon_event_evidence is not None:
        flow_traffic_measurement = _gate_flow_measurement(
            flow_traffic_measurement,
            observations,
            pktmon_event_evidence,
            component_id,
        )
    return {
        "timestamp_utc": timestamp_utc,
        "adapter": ADAPTER_NAME,
        "component_id": component_id,
        "elapsed_seconds": float(elapsed_seconds),
        "observation_count": len(observations),
        "unique_destination_port_count": len(ports),
        "unique_destination_ports": ports,
        "observations": list(observations),
        "flow_traffic_measurement": flow_traffic_measurement,
        "status": "ok" if observations else "empty",
    }


def build_scapy_measurement_window(
    capture_window,
    *,
    timestamp_utc,
    policy=None,
    capture_id=None,
    window_index=0,
):
    """Build one TCP/UDP rate measurement from a Scapy event snapshot.

    Rates describe captured records only. Event-sequence continuity refers to
    this application's bounded history and is not a physical capture guarantee.
    """
    if not isinstance(capture_window, dict):
        raise PortObservationError("Scapy capture window must be an object")
    events = capture_window.get("events")
    if not isinstance(events, list) or any(not isinstance(row, dict) for row in events):
        raise PortObservationError("Scapy capture window has invalid event records")
    elapsed = capture_window.get("elapsed_seconds")
    if (
        isinstance(elapsed, bool) or not isinstance(elapsed, (int, float))
        or not math.isfinite(elapsed) or elapsed <= 0
    ):
        raise PortObservationError("Scapy capture window has invalid elapsed time")
    interface = capture_window.get("interface")
    interface_valid = _verified_scapy_interface(interface)
    sequence_valid = (
        capture_window.get("event_sequence_complete") is True
        and capture_window.get("measurement_status") == "captured"
    )
    observations = []
    for event in events:
        protocol = event.get("protocol")
        if protocol not in ("TCP", "UDP"):
            continue
        observations.append({
            "event_id": event.get("event_id"),
            "timestamp": event.get("timestamp"),
            "timestamp_epoch": event.get("timestamp_epoch"),
            "transport": protocol,
            "source_ip": event.get("source_ip"),
            "source_mac": event.get("source_mac"),
            "source_port": event.get("source_port"),
            "destination_ip": event.get("destination_ip"),
            "destination_mac": event.get("destination_mac"),
            "destination_port": event.get("destination_port"),
            "tcp_flags": event.get("tcp_flags"),
            "direction": {"inbound": "Rx", "outbound": "Tx"}.get(
                event.get("direction")
            ),
            "packet_size": event.get("packet_size"),
            "capture_source": "scapy_npcap_ethernet2",
            "capture_id": capture_id,
            "event_identity": ("scapy_npcap_ethernet2", event.get("event_id")),
        })
    policy = policy or TrafficPolicy()
    raw_capture_valid = (
        interface_valid
        and sequence_valid
        and isinstance(capture_window.get("capture_status"), dict)
        and capture_window["capture_status"].get("status") == "available"
        and capture_window.get("missing_event_count") == 0
        and all(
            isinstance(event.get("event_id"), int)
            and not isinstance(event.get("event_id"), bool)
            and event.get("event_id") > 0
            for event in events
        )
        and len({event.get("event_id") for event in events}) == len(events)
    )
    telemetry_events = [
        event for event in events
        if event.get("protocol") == "TCP"
        and _normalized_observation_mac(event.get("source_mac"))
        == ESP32_MAC.lower().replace("-", ":")
        and _normalized_observation_mac(event.get("destination_mac"))
        == LAPTOP_MAC.lower().replace("-", ":")
        and event.get("destination_ip") == LAPTOP_IP
        and event.get("destination_port") == 5000
        and isinstance(event.get("source_port"), int)
        and not isinstance(event.get("source_port"), bool)
        and 1 <= event.get("source_port") <= 65535
        and event.get("direction") == "inbound"
    ]
    candidate_ips = {event.get("source_ip") for event in telemetry_events}
    if raw_capture_valid and len(candidate_ips) > 1:
        policy.inventory.reject_esp32_ip_candidate()
    if raw_capture_valid and len(candidate_ips) == 1 and capture_id is not None:
        candidate_ip = next(iter(candidate_ips))
        policy.inventory.observe_esp32_telemetry_window(
            candidate_ip,
            [event.get("event_id") for event in telemetry_events],
            str(capture_id),
        )
    elif raw_capture_valid and telemetry_events:
        policy.inventory.reject_esp32_ip_candidate()
    classified = _classify_observations(observations, policy)
    measurement = _measure_scapy_flow_traffic(
        classified, events, elapsed, capture_window,
        interface_valid=interface_valid,
        sequence_valid=sequence_valid,
        inventory=policy.inventory,
    )
    ports = sorted({
        row["destination_port"] for row in classified
        if isinstance(row.get("destination_port"), int)
        and not isinstance(row.get("destination_port"), bool)
    })
    return {
        "timestamp_utc": timestamp_utc,
        "adapter": ETHERNET2_NAME,
        "component_id": None,
        "interface": interface,
        "elapsed_seconds": float(elapsed),
        "observation_count": len(classified),
        "unique_destination_port_count": len(ports),
        "unique_destination_ports": ports,
        "protocols": sorted({event.get("protocol") for event in events if event.get("protocol")}),
        "observations": classified,
        "flow_traffic_measurement": measurement,
        "capture_window": {
            "from_event_id": capture_window.get("from_event_id"),
            "to_event_id": capture_window.get("to_event_id"),
            "missing_event_count": capture_window.get("missing_event_count"),
            "event_sequence_complete": sequence_valid,
            "capture_status": capture_window.get("capture_status"),
            "capture_completeness": "local_event_sequence_only",
        },
        "window_index": window_index,
        "capture_id": capture_id,
        "status": "ok" if measurement["status"] == "measured" else "incomplete",
    }


def _verified_scapy_interface(interface):
    return (
        isinstance(interface, dict)
        and interface.get("name") == ETHERNET2_NAME
        and interface.get("description") == ETHERNET2_DESCRIPTION
        and interface.get("index") == ETHERNET2_INDEX
        and interface.get("ip") == ETHERNET2_IP
        and str(interface.get("mac", "")).lower() == ETHERNET2_MAC
    )


def _measure_scapy_flow_traffic(
    observations, events, elapsed_seconds, capture_window,
    *, interface_valid, sequence_valid, inventory,
):
    errors = []
    if not interface_valid:
        errors.append("verified capture-adapter identity mismatch")
    if not sequence_valid:
        errors.append(
            capture_window.get("measurement_reason")
            or "capture error or missing Scapy event IDs in the window"
        )
    event_ids = [event.get("event_id") for event in events]
    if any(isinstance(value, bool) or not isinstance(value, int) or value < 1 for value in event_ids):
        errors.append("Scapy event identity is missing or invalid")
    elif len(event_ids) != len(set(event_ids)):
        errors.append("duplicate Scapy event ID in measurement window")
    confirmed_ip = inventory.confirmed_esp32_ip
    if confirmed_ip is None:
        errors.append("ESP32 IP has not been confirmed from multiple valid telemetry windows")
    mismatch_ips = sorted({
        str(event.get("source_ip"))
        for event in events
        if _normalized_observation_mac(event.get("source_mac"))
        == ESP32_MAC.lower().replace("-", ":")
        and event.get("source_ip") not in (None, confirmed_ip, "0.0.0.0", "::")
    })
    if mismatch_ips:
        errors.append("configured ESP32 identity/IP mismatch was observed")

    packets = byte_count = excluded = invalid_packets = 0
    for observation in observations:
        size = observation.get("packet_size")
        event_id = observation.get("event_id")
        if (
            isinstance(event_id, bool) or not isinstance(event_id, int)
            or isinstance(size, bool) or not isinstance(size, int) or size < 0
        ):
            invalid_packets += 1
            continue
        if _is_configured_esp32_receiver_flow(observation, inventory):
            excluded += 1
            continue
        packets += 1
        byte_count += size
    if invalid_packets:
        errors.append("TCP/UDP records lack valid event IDs or packet sizes")
    valid = not errors
    return {
        "measurement_source": "scapy_npcap_packet_records",
        "status": "measured" if valid else "incomplete",
        "capture_completeness": "local_event_sequence_observed" if valid else "unknown",
        "is_lower_bound": True,
        "elapsed_seconds": float(elapsed_seconds),
        "packets": packets,
        "bytes": byte_count,
        "packets_per_second": packets / elapsed_seconds if valid else None,
        "bytes_per_second": byte_count / elapsed_seconds if valid else None,
        "counted_unique_packet_count": packets,
        "counted_packet_bytes": byte_count,
        "excluded_expected_esp32_receiver_packet_count": excluded,
        "configured_esp32_source_ip_mismatch_count": len(mismatch_ips),
        "event_count": len(events),
        "event_ids": event_ids,
        "interface": capture_window.get("interface"),
        "baseline_eligible": valid,
        "incomplete_reasons": errors,
    }


def _measure_flow_traffic(observations, elapsed_seconds, inventory=None):
    """Measure uniquely identified, sized PktMon TCP/UDP records.

    This is a lower bound over parsed evidence: PktMon loss is not reported by
    this observer, and the parser only emits TCP/UDP records. Missing packet
    identity or original size makes the evidence explicitly incomplete.
    """
    by_identity = {}
    incomplete_reasons = set()
    missing_identity_count = 0
    missing_size_count = 0

    for observation in observations:
        group_id = observation.get("pkt_group_id")
        packet_number = observation.get("pkt_number")
        if (
            isinstance(group_id, bool)
            or not isinstance(group_id, int)
            or isinstance(packet_number, bool)
            or not isinstance(packet_number, int)
        ):
            missing_identity_count += 1
            incomplete_reasons.add(
                "one or more packet records lack PktGroupId/PktNumber and were not counted"
            )
            continue

        original_size = observation.get("original_size")
        if (
            isinstance(original_size, bool)
            or not isinstance(original_size, int)
            or original_size < 0
        ):
            missing_size_count += 1
            incomplete_reasons.add(
                "one or more packet records lack a valid OriginalSize and were not counted"
            )
            continue

        identity = (group_id, packet_number)
        signature = (
            observation.get("transport"),
            observation.get("source_ip"),
            observation.get("source_mac"),
            observation.get("source_port"),
            observation.get("destination_ip"),
            observation.get("destination_mac"),
            observation.get("destination_port"),
            observation.get("direction"),
            original_size,
        )
        by_identity.setdefault(identity, []).append((signature, observation))

    packet_count = 0
    byte_count = 0
    duplicate_count = 0
    ambiguous_count = 0
    excluded_expected_count = 0
    for records in by_identity.values():
        signatures = {signature for signature, _ in records}
        if len(records) > 1:
            duplicate_count += len(records) - 1
        if len(signatures) != 1:
            ambiguous_count += 1
            incomplete_reasons.add(
                "PktGroupId/PktNumber was reused with conflicting packet evidence"
            )
            continue
        observation = records[0][1]
        if _is_configured_esp32_receiver_flow(observation, inventory):
            excluded_expected_count += 1
            continue
        packet_count += 1
        byte_count += observation["original_size"]

    if not observations:
        incomplete_reasons.add(
            "no parsed TCP/UDP packet records are available to measure"
        )
    # The current capture path does not expose a verified PktMon drop count.
    incomplete_reasons.add(
        "PktMon capture completeness is unknown; rates cover captured records only"
    )
    return {
        "measurement_source": "pktmon_packet_records",
        "status": "incomplete",
        "capture_completeness": "unknown",
        "is_lower_bound": True,
        "elapsed_seconds": elapsed_seconds,
        "packets": packet_count,
        "bytes": byte_count,
        "packets_per_second": packet_count / elapsed_seconds,
        "bytes_per_second": byte_count / elapsed_seconds,
        "counted_unique_packet_count": packet_count,
        "counted_original_bytes": byte_count,
        "excluded_expected_esp32_receiver_packet_count": excluded_expected_count,
        "duplicate_appearance_count": duplicate_count,
        "ambiguous_packet_identity_count": ambiguous_count,
        "missing_packet_identity_count": missing_identity_count,
        "missing_original_size_count": missing_size_count,
        "incomplete_reasons": sorted(incomplete_reasons),
    }


def _gate_flow_measurement(measurement, observations, evidence, component_id):
    """Mark the existing TCP/UDP metric baseline-usable only with matching evidence."""
    errors = set(measurement["incomplete_reasons"])
    errors.discard("no parsed TCP/UDP packet records are available to measure")
    errors.discard(
        "PktMon capture completeness is unknown; rates cover captured records only"
    )
    if (
        not isinstance(evidence, dict)
        or evidence.get("reconciled") is not True
        or evidence.get("status") != "reconciled"
    ):
        errors.add("generic PktMon evidence is missing or unreconciled")
        evidence = {}

    scope = evidence.get("scope")
    if (
        not isinstance(scope, dict)
        or scope.get("component_ids") != [component_id]
        or not isinstance(scope.get("edge_ids"), list)
        or not scope.get("edge_ids")
        or any(isinstance(edge, bool) or not isinstance(edge, int) or edge < 1
               for edge in scope.get("edge_ids", ()))
        or len(set(scope.get("edge_ids", ()))) != len(scope.get("edge_ids", ()))
    ):
        errors.add("PktMon evidence component or edge scope does not match the window")

    for field in ("events_lost", "buffers_lost"):
        value = evidence.get(field)
        if isinstance(value, bool) or value != 0:
            errors.add(f"PktMon evidence {field} is missing, invalid, or nonzero")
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
                or not _pktmon_reconciliation_row_valid(row)
            ):
                errors.add("PktMon flow_reconciliation is missing, mismatched, or outside the window scope")
                continue
            flow_dimensions.add((row["edge_id"], row["direction"]))
    scope_edges = scope.get("edge_ids", ()) if isinstance(scope, dict) else ()
    expected_flow_dimensions = (
        {(edge, direction) for edge in scope_edges for direction in ("RX", "TX")}
        if isinstance(scope_edges, list)
        and all(isinstance(edge, int) and not isinstance(edge, bool) for edge in scope_edges)
        else set()
    )
    if (
        not expected_flow_dimensions
        or flow_dimensions != expected_flow_dimensions
        or not isinstance(flow_rows, list)
        or len(flow_rows) != len(expected_flow_dimensions)
    ):
        errors.add("PktMon Flow Counter dimensions do not match the declared edge scope")

    drop_rows = evidence.get("drop_reconciliation")
    drop_directions = set()
    if isinstance(drop_rows, list):
        for row in drop_rows:
            if (
                not isinstance(row, dict)
                or row.get("component_id") != component_id
                or row.get("matches") is not True
                or row.get("direction") not in ("RX", "TX")
                or not _pktmon_reconciliation_row_valid(row)
            ):
                errors.add("PktMon drop_reconciliation is missing, mismatched, or outside the window scope")
                continue
            drop_directions.add(row["direction"])
    if (
        drop_directions != {"RX", "TX"}
        or not isinstance(drop_rows, list)
        or len(drop_rows) != 2
    ):
        errors.add("PktMon Drop Counter dimensions are incomplete")

    mismatch_count = evidence.get("configured_esp32_source_ip_mismatch_count")
    if isinstance(mismatch_count, bool) or not isinstance(mismatch_count, int) or mismatch_count != 0:
        errors.add("configured ESP32 identity/IP mismatch was observed")

    generic_keys = set()
    generic_events = evidence.get("packet_events")
    if not isinstance(generic_events, list):
        errors.add("generic packet event records are missing")
        generic_events = []
    for event in generic_events:
        if not isinstance(event, dict) or event.get("component_id") != component_id:
            continue
        if event.get("network_protocol") not in ("TCP", "UDP"):
            continue
        key = _flow_evidence_identity(event)
        if key is None:
            errors.add("generic TCP/UDP event lacks packet identity, size, direction, or edge")
            continue
        generic_keys.add(key)

    observation_keys = set()
    for observation in observations:
        key = _flow_evidence_identity(observation, protocol_field="transport")
        if key is None:
            errors.add("TCP/UDP observation lacks packet identity, size, direction, or edge")
            continue
        observation_keys.add(key)
    if generic_keys != observation_keys:
        errors.add("TCP/UDP observation identities do not match generic packet evidence")

    if not isinstance(scope, dict):
        edge_ids = []
    else:
        edge_ids = sorted(set(scope.get("edge_ids", ())))
    measurement.update({
        "status": "reconciled" if not errors else "incomplete",
        "capture_completeness": (
            "reconciled_component_scope" if not errors else "unknown_or_mismatched"
        ),
        "is_lower_bound": True,
        "baseline_eligible": not errors,
        "component_id": component_id,
        "edge_ids": edge_ids,
        "incomplete_reasons": sorted(errors),
    })
    return measurement


def _flow_evidence_identity(record, protocol_field="network_protocol"):
    protocol = record.get(protocol_field)
    group_id = record.get("pkt_group_id")
    packet_number = record.get("pkt_number")
    component_id = record.get("component_id")
    edge = record.get("edge")
    direction = record.get("direction")
    original_size = record.get("original_size")
    if (
        protocol not in ("TCP", "UDP")
        or isinstance(group_id, bool) or not isinstance(group_id, int)
        or isinstance(packet_number, bool) or not isinstance(packet_number, int)
        or isinstance(component_id, bool) or not isinstance(component_id, int)
        or isinstance(edge, bool) or not isinstance(edge, int)
        or direction not in ("Rx", "Tx")
        or isinstance(original_size, bool) or not isinstance(original_size, int)
        or original_size < 0
    ):
        return None
    return (group_id, packet_number, component_id, edge, direction, protocol, original_size)


def _pktmon_reconciliation_row_valid(row):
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


def _is_configured_esp32_receiver_flow(observation, inventory=None):
    """Return true only for a verified match to the configured receiver rule."""
    classification = observation.get("classification")
    if not isinstance(classification, dict):
        return False
    source_identity = classification.get("source_identity")
    destination_identity = classification.get("destination_identity")
    return (
        classification.get("classification") == EXPECTED
        and classification.get("matched_rule") == "esp32-to-laptop-receiver"
        and isinstance(source_identity, dict)
        and source_identity.get("status") == "verified"
        and source_identity.get("device_id") == ESP32_DEVICE_ID
        and inventory is not None
        and observation.get("source_ip") == inventory.confirmed_esp32_ip
        and isinstance(destination_identity, dict)
        and destination_identity.get("status") == "verified"
        and destination_identity.get("device_id") == LAPTOP_DEVICE_ID
        and _normalized_observation_mac(observation.get("source_mac"))
        == ESP32_MAC.lower().replace("-", ":")
        and observation.get("destination_ip") == LAPTOP_IP
        and _normalized_observation_mac(observation.get("destination_mac"))
        == LAPTOP_MAC.lower().replace("-", ":")
        and observation.get("transport") == "TCP"
        and observation.get("destination_port") == 5000
    )


def _normalized_observation_mac(value):
    if not isinstance(value, str):
        return None
    return value.strip().lower().replace("-", ":")


def observe_scapy_window(
    capture_service,
    event_cursor,
    *,
    stop_event,
    run_id,
    window_index,
    window_seconds=5.0,
    monotonic=time.monotonic,
    sleep=time.sleep,
    timestamp_factory=None,
    policy=None,
):
    """Observe one window from the already-running Scapy/Npcap service."""
    if timestamp_factory is None:
        timestamp_factory = _utc_timestamp
    capture_window = capture_service.collect_window(
        event_cursor,
        window_seconds,
        stop_event=stop_event,
        monotonic=monotonic,
        sleep=sleep,
    )
    capture_id = f"{run_id}-window-{window_index}"
    result = build_scapy_measurement_window(
        capture_window,
        timestamp_utc=timestamp_factory(),
        policy=policy or TrafficPolicy(),
        capture_id=capture_id,
        window_index=window_index,
    )
    result["_detector_input_records"] = deepcopy(result["observations"])
    result[_CONNECTION_ATTEMPT_TIMESTAMP_SOURCES] = [
        "scapy" for _ in result["observations"]
    ]
    result["window_seconds"] = window_seconds
    return result, capture_window.get("to_event_id", event_cursor)


def observe_ethernet2(
    component_id,
    duration_seconds=60,
    interval_seconds=10,
    *,
    pktmon_path=None,
    runner=subprocess.run,
    sleep=time.sleep,
    monotonic=time.monotonic,
    timestamp_factory=None,
    counter_reader=None,
    baseline_loader=None,
    flow_baseline_loader=None,
    run_id=None,
    window_index_start=0,
    include_detector_records=False,
):
    """Capture successive windows from one pre-verified configured component.

    Component IDs come from ``pktmon list`` and are volatile. The caller must
    select the NIC component associated with the configured capture adapter,
    not Wi-Fi or an intermediate networking component.
    """
    component_id, duration_seconds, interval_seconds = validate_capture_options(
        component_id,
        duration_seconds,
        interval_seconds,
    )
    if run_id is None:
        run_id = uuid.uuid4().hex
    elif not isinstance(run_id, str) or not run_id.strip():
        raise ValueError("run_id must be a non-empty string")
    if (
        isinstance(window_index_start, bool)
        or not isinstance(window_index_start, int)
        or window_index_start < 0
    ):
        raise ValueError("window_index_start must be a non-negative integer")
    if not isinstance(include_detector_records, bool):
        raise ValueError("include_detector_records must be a boolean")
    executable = pktmon_path or shutil.which("pktmon.exe") or shutil.which("pktmon")
    if not executable:
        raise PktMonUnavailableError("pktmon.exe was not found on PATH")
    if timestamp_factory is None:
        timestamp_factory = _utc_timestamp
    if counter_reader is None:
        counter_reader = read_ethernet2_counters
    if baseline_loader is None:
        baseline_loader = load_baseline_thresholds
    if flow_baseline_loader is None:
        flow_baseline_loader = load_flow_baseline_thresholds

    policy = TrafficPolicy()
    _ensure_pktmon_idle(executable, runner)
    baseline_error = None
    try:
        thresholds = baseline_loader()
        if not isinstance(thresholds, BaselineThresholds):
            raise BaselineError("baseline loader returned invalid thresholds")
    except (BaselineError, OSError, ValueError) as error:
        thresholds = None
        baseline_error = str(error)

    flow_baseline_error = None
    try:
        flow_thresholds = flow_baseline_loader()
        if not isinstance(flow_thresholds, FlowBaselineThresholds):
            raise BaselineError("flow baseline loader returned invalid thresholds")
    except (BaselineError, OSError, ValueError) as error:
        flow_thresholds = None
        flow_baseline_error = str(error)

    scheduled_seconds = 0.0
    results = []
    while scheduled_seconds < duration_seconds:
        remaining = duration_seconds - scheduled_seconds
        requested_window = min(interval_seconds, remaining)
        window_index = window_index_start + len(results)
        capture_id = f"{run_id}-window-{window_index}"
        captured_window = _capture_window(
            executable,
            component_id,
            requested_window,
            runner=runner,
            sleep=sleep,
            monotonic=monotonic,
            timestamp_factory=timestamp_factory,
            policy=policy,
            counter_reader=counter_reader,
        )
        result = dict(captured_window)
        counter_start = result.pop(_COUNTER_START_READING, None)
        counter_end = result.pop(_COUNTER_END_READING, None)
        counter_start_error = result.pop(
            _COUNTER_START_ERROR,
            "counter reading was not collected for this capture window",
        )
        counter_end_error = result.pop(
            _COUNTER_END_ERROR,
            "counter reading was not collected for this capture window",
        )
        measurement = _measure_counter_window(
            counter_start,
            counter_end,
            counter_start_error,
            counter_end_error,
        )
        traffic_rules = _evaluate_window_traffic_rules(
            measurement,
            thresholds,
            baseline_error,
        )
        result["traffic_measurement"] = measurement
        result["traffic_rule_analysis"] = {
            "status": (
                "evaluated"
                if all(rule["measured_value"] is not None for rule in traffic_rules)
                else "unevaluated"
            ),
            "baseline_status": "available" if thresholds is not None else "unavailable",
            "baseline_error": baseline_error,
            "thresholds": _thresholds_as_dict(thresholds),
            "results": traffic_rules,
        }
        flow_measurement = result.get("flow_traffic_measurement")
        pktmon_evidence = result.get("pktmon_event_evidence")
        flow_rules = _evaluate_window_flow_rules(
            flow_measurement,
            flow_thresholds,
            flow_baseline_error,
            pktmon_evidence,
        )
        result["flow_traffic_rule_analysis"] = {
            "status": (
                "evaluated"
                if all(rule["measured_value"] is not None for rule in flow_rules)
                else "unevaluated"
            ),
            "baseline_status": "available" if flow_thresholds is not None else "unavailable",
            "baseline_error": flow_baseline_error,
            "evidence_status": (
                pktmon_evidence.get("status")
                if isinstance(pktmon_evidence, dict)
                else "missing"
            ),
            "evidence_scope": (
                deepcopy(pktmon_evidence.get("scope"))
                if isinstance(pktmon_evidence, dict)
                else None
            ),
            "measurement_status": (
                flow_measurement.get("status")
                if isinstance(flow_measurement, dict)
                else "missing"
            ),
            "thresholds": _flow_thresholds_as_dict(flow_thresholds),
            "results": flow_rules,
        }
        result["capture_id"] = capture_id
        result["window_index"] = window_index
        results.append(result)
        scheduled_seconds += requested_window
    observations = []
    observations_by_window = []
    detector_records_by_window = []
    for window in results:
        capture_id = window["capture_id"]
        timestamp_sources = window.get(
            _CONNECTION_ATTEMPT_TIMESTAMP_SOURCES,
            (),
        )
        window_observations = []
        window_detector_records = []
        for observation_index, observation in enumerate(window["observations"]):
            output_record = dict(observation)
            output_record["capture_id"] = capture_id
            window_observations.append(output_record)
            detector_record = deepcopy(output_record)
            timestamp_source = (
                timestamp_sources[observation_index]
                if observation_index < len(timestamp_sources)
                else None
            )
            detector_record["timestamp_source"] = (
                timestamp_source
                if timestamp_source in ("pktmon", "fallback")
                else "fallback"
            )
            observations.append(detector_record)
            window_detector_records.append(detector_record)
        observations_by_window.append(window_observations)
        detector_records_by_window.append(window_detector_records)

    scan_report = detect_port_scans(observations, return_report=True)
    connection_attempt_report = detect_connection_attempts(
        observations,
        return_report=True,
        observation_complete=True,
    )
    risk_report = assess_risk(
        _aggregate_window_flow_analysis(results),
        scan_report,
        connection_attempt_report,
    )
    risk_report["assessment_scope"] = "observation_run"
    risk_report["run_id"] = run_id
    risk_report["window_count"] = len(results)

    output_results = []
    for result_index, window in enumerate(results):
        output_window = {
            key: value
            for key, value in window.items()
            if key not in (
                _CONNECTION_ATTEMPT_TIMESTAMP_SOURCES,
            )
        }
        output_window["observations"] = observations_by_window[result_index]
        output_window["port_scan_analysis"] = {
            "findings": [dict(finding) for finding in scan_report["findings"]],
            "skipped_record_count": scan_report["skipped_record_count"],
            "skipped_reasons": dict(scan_report["skipped_reasons"]),
            "deduplicated_record_count": scan_report["deduplicated_record_count"],
        }
        output_window["connection_attempt_analysis"] = deepcopy(
            connection_attempt_report
        )
        output_window["risk_assessment"] = deepcopy(risk_report)
        if include_detector_records:
            output_window["_detector_input_records"] = deepcopy(
                detector_records_by_window[result_index]
            )
        output_results.append(output_window)
    return output_results


def _capture_window(
    executable,
    component_id,
    requested_seconds,
    *,
    runner,
    sleep,
    monotonic,
    timestamp_factory,
    policy,
    counter_reader,
):
    directory = tempfile.mkdtemp(prefix="ethernet2-pktmon-")
    preserve_directory = False
    start_result = None
    stop_result = None
    counter_start = None
    counter_end = None
    counter_start_error = "configured counter reading was not attempted"
    counter_end_error = "configured counter reading was not attempted"
    try:
        capture_path = Path(directory) / "capture.etl"
        text_path = Path(directory) / "capture.txt"
        _ensure_pktmon_idle(executable, runner)

        preserve_directory = True
        start_result = _run_command(
            runner,
            [
                executable,
                "start",
                "--capture",
                "--comp",
                str(component_id),
                "--type",
                "all",
                "--pkt-size",
                "128",
                "--file-name",
                capture_path.name,
                "--log-mode",
                "memory",
                "--flags",
                "0x032",
            ],
            "start PktMon capture",
            cwd=directory,
        )
        capture_started = monotonic()
        counter_start, counter_start_error = _safe_counter_read(counter_reader)
        try:
            sleep(requested_seconds)
        except BaseException:
            _run_command(
                runner,
                [executable, "stop"],
                "stop PktMon capture",
                cwd=directory,
            )
            raise

        stop_result = _run_command(
            runner,
            [executable, "stop"],
            "stop PktMon capture",
            cwd=directory,
        )
        counter_end, counter_end_error = _safe_counter_read(counter_reader)
        reported_path = _pktmon_log_file_path(_output_text(stop_result), directory)
        capture_path = reported_path
        if not capture_path.is_file():
            raise PortObservationError(
                f"PktMon did not produce capture ETL file '{capture_path}'"
            )
        elapsed = monotonic() - capture_started
        if elapsed <= 0 or not math.isfinite(elapsed):
            raise PortObservationError("PktMon capture returned an invalid elapsed time")

        _run_command(
            runner,
            [
                executable,
                "etl2txt",
                str(capture_path),
                "--out",
                str(text_path),
                "--timestamp",
                "--verbose",
                "--metadata",
            ],
            "convert PktMon capture",
        )
        if not text_path.is_file():
            raise PortObservationError("PktMon did not produce converted text output")
        text = _decode_file(text_path)
        timestamp = timestamp_factory()
        event_evidence = parse_pktmon_event_evidence(
            text,
            component_id,
            esp32_ip=policy.inventory.confirmed_esp32_ip,
        )
        observations, timestamp_sources = _parse_pktmon_output_with_timestamp_sources(
            text,
            timestamp,
        )
        observations = _classify_observations(observations, policy)
        result = build_measurement_window(
            observations,
            timestamp_utc=timestamp,
            elapsed_seconds=elapsed,
            component_id=component_id,
            pktmon_event_evidence=event_evidence,
            policy=policy,
        )
        result["pktmon_event_evidence"] = event_evidence
        result[_CONNECTION_ATTEMPT_TIMESTAMP_SOURCES] = timestamp_sources
        result[_COUNTER_START_READING] = counter_start
        result[_COUNTER_END_READING] = counter_end
        result[_COUNTER_START_ERROR] = counter_start_error
        result[_COUNTER_END_ERROR] = counter_end_error
        preserve_directory = False
        return result
    except (PortObservationError, OSError, ValueError) as error:
        if not preserve_directory:
            raise
        failed_action = getattr(error, "_pktmon_action", None)
        failed_result = getattr(error, "_pktmon_result", None)
        if failed_action == "start PktMon capture" and start_result is None:
            start_result = failed_result
        if failed_action == "stop PktMon capture" and stop_result is None:
            stop_result = failed_result
        start_output = _capture_command_output(start_result, "not available")
        stop_output = (
            "not run because PktMon capture did not start"
            if failed_action == "start PktMon capture"
            else _capture_command_output(stop_result, "not available")
        )
        raise PortObservationError(
            f"{error}. Start command output: {start_output}. "
            f"Stop command output: {stop_output}. "
            f"Temporary directory preserved at '{directory}'."
        ) from error
    finally:
        if not preserve_directory:
            shutil.rmtree(directory)


def _safe_counter_read(counter_reader):
    try:
        return counter_reader(), None
    except (LinkStatsError, OSError) as error:
        return None, str(error)


def _measure_counter_window(start, end, start_error, end_error):
    errors = [error for error in (start_error, end_error) if error]
    if start is None or end is None:
        reason = "; ".join(errors) or "capture-adapter counters are unavailable"
        return _unavailable_counter_measurement(reason)
    try:
        measurement = measure_window([start, end])
    except WindowError as error:
        return _unavailable_counter_measurement(str(error))

    measurement.update(
        {
            "adapter": ADAPTER_NAME,
            "measurement_source": "windows_ethernet_counters",
            "status": "counter_reset" if measurement["counter_reset"] else "measured",
        }
    )
    if measurement["counter_reset"]:
        measurement["reason"] = "capture-adapter counters reset during this window."
    return measurement


def _unavailable_counter_measurement(reason):
    return {
        "adapter": ADAPTER_NAME,
        "measurement_source": "windows_ethernet_counters",
        "status": "unavailable",
        "counter_reset": None,
        "elapsed_seconds": None,
        "received_packets": None,
        "transmitted_packets": None,
        "total_packets": None,
        "received_bytes": None,
        "transmitted_bytes": None,
        "total_bytes": None,
        "received_packets_per_second": None,
        "transmitted_packets_per_second": None,
        "packets_per_second": None,
        "received_bytes_per_second": None,
        "transmitted_bytes_per_second": None,
        "bytes_per_second": None,
        "received_average_bytes_per_packet": None,
        "transmitted_average_bytes_per_packet": None,
        "average_bytes_per_packet": None,
        "reason": reason,
    }


def _evaluate_window_traffic_rules(measurement, thresholds, baseline_error):
    if thresholds is None:
        return _unavailable_rule_results(
            None,
            f"Quiet baseline is unavailable: {baseline_error or 'no baseline details'}",
        )
    if measurement["status"] == "unavailable":
        return _unavailable_rule_results(thresholds, measurement["reason"])
    try:
        return evaluate_traffic_rules(measurement, thresholds)
    except RuleInputError as error:
        return _unavailable_rule_results(
            thresholds,
            f"traffic rules for the configured adapter could not be evaluated: {error}",
        )


def _evaluate_window_flow_rules(measurement, thresholds, baseline_error, evidence):
    if thresholds is None:
        return _unavailable_flow_rule_results(
            None,
            f"Flow-aware quiet baseline is unavailable: {baseline_error or 'no baseline details'}",
        )
    try:
        return evaluate_flow_traffic_rules(measurement, thresholds, evidence)
    except RuleInputError as error:
        return _unavailable_flow_rule_results(
            thresholds,
            f"Flow-aware traffic rules could not be evaluated: {error}",
        )


def _evaluate_window_scapy_flow_rules(measurement, thresholds, baseline_error):
    if thresholds is None:
        return _unavailable_flow_rule_results(
            None,
            f"Scapy flow baseline is unavailable: {baseline_error or 'no baseline details'}",
        )
    try:
        return evaluate_scapy_flow_traffic_rules(measurement, thresholds)
    except RuleInputError as error:
        return _unavailable_flow_rule_results(
            thresholds,
            f"Scapy flow rules could not be evaluated: {error}",
        )


def _unavailable_flow_rule_results(thresholds, reason):
    return [
        {
            "suspicious": False,
            "rule_name": name,
            "measured_value": None,
            "threshold": threshold,
            "explanation": reason,
            "recommended_action": (
                "Obtain a valid flow-aware baseline and reconciled PktMon evidence; "
                "do not treat this signal as benign."
            ),
        }
        for name, threshold in (
            ("traffic_flood", thresholds.packet_rate_threshold if thresholds else None),
            ("traffic_volume_spike", thresholds.byte_rate_threshold if thresholds else None),
        )
    ]


def _flow_thresholds_as_dict(thresholds):
    if thresholds is None:
        return None
    return {
        "packet_rate_threshold": thresholds.packet_rate_threshold,
        "byte_rate_threshold": thresholds.byte_rate_threshold,
        "sample_count": thresholds.sample_count,
        "component_ids": list(thresholds.component_ids),
        "edge_ids": list(thresholds.edge_ids),
    }


def _aggregate_window_flow_analysis(windows):
    errors = []
    baseline_available = True
    analysis_windows = []
    for window in windows:
        rules = window.get("flow_traffic_rule_analysis")
        if not isinstance(rules, dict):
            baseline_available = False
            errors.append("flow-aware rule analysis is missing")
            rules = {"results": _unavailable_flow_rule_results(None, "flow-aware rule analysis is missing")}
        if rules.get("baseline_status") != "available":
            baseline_available = False
            if rules.get("baseline_error"):
                errors.append(str(rules["baseline_error"]))
        measurement = window.get("flow_traffic_measurement")
        evidence = window.get("pktmon_event_evidence")
        valid_flow_window = (
            isinstance(rules, dict)
            and rules.get("status") == "evaluated"
            and rules.get("baseline_status") == "available"
            and rules.get("evidence_status") == "reconciled"
            and rules.get("measurement_status") == "reconciled"
            and isinstance(measurement, dict)
            and measurement.get("status") == "reconciled"
            and measurement.get("baseline_eligible") is True
            and isinstance(evidence, dict)
            and evidence.get("reconciled") is True
            and evidence.get("status") == "reconciled"
            and type(evidence.get("events_lost")) is int
            and evidence.get("events_lost") == 0
            and type(evidence.get("buffers_lost")) is int
            and evidence.get("buffers_lost") == 0
        )
        # The risk parser expects a measured rate object. Preserve the original
        # reconciled status separately in this internal aggregate.
        risk_measurement = dict(measurement) if isinstance(measurement, dict) else {}
        risk_measurement["flow_measurement_status"] = risk_measurement.get("status")
        risk_measurement["status"] = (
            "measured" if valid_flow_window else "incomplete"
        )
        analysis_windows.append({
            "window_index": window.get("window_index"),
            "capture_id": window.get("capture_id"),
            "timestamp_utc": window.get("timestamp_utc"),
            "measurement": risk_measurement,
            "traffic_rule_results": rules.get("results", []),
        })
    return {
        "baseline_status": "available" if baseline_available else "unavailable",
        "baseline_error": "; ".join(dict.fromkeys(errors)) or None,
        "window_count": len(analysis_windows),
        "windows": analysis_windows,
    }


def _unavailable_rule_results(thresholds, reason):
    packet_threshold = (
        thresholds.packet_rate_threshold if thresholds is not None else None
    )
    byte_threshold = (
        thresholds.byte_rate_threshold if thresholds is not None else None
    )
    return [
        {
            "suspicious": False,
            "rule_name": "traffic_flood",
            "measured_value": None,
            "threshold": packet_threshold,
            "explanation": reason,
            "recommended_action": (
                "Obtain valid capture-adapter counters and quiet-baseline thresholds; "
                "do not treat this signal as benign."
            ),
        },
        {
            "suspicious": False,
            "rule_name": "traffic_volume_spike",
            "measured_value": None,
            "threshold": byte_threshold,
            "explanation": reason,
            "recommended_action": (
                "Obtain valid capture-adapter counters and quiet-baseline thresholds; "
                "do not treat this signal as benign."
            ),
        },
    ]


def _thresholds_as_dict(thresholds):
    if thresholds is None:
        return None
    return {
        "packet_rate_threshold": thresholds.packet_rate_threshold,
        "byte_rate_threshold": thresholds.byte_rate_threshold,
        "sample_count": thresholds.sample_count,
        "percentile": thresholds.percentile,
        "multiplier": thresholds.multiplier,
    }


def _classify_observations(observations, policy):
    """Attach structured policy results while leaving parsed records untouched."""
    classifications = (EXPECTED, KNOWN_BACKGROUND, IDENTITY_UNVERIFIED, UNKNOWN)
    required_fields = {
        "classification",
        "source_identity",
        "destination_identity",
        "matched_rule",
        "explanation",
    }
    classified = []
    for index, observation in enumerate(observations, start=1):
        try:
            result = policy.classify_packet(observation)
        except (KeyError, TypeError, ValueError) as error:
            if observation.get("capture_source") == "scapy_npcap_ethernet2":
                identities = policy.inventory.identify_packet(observation)
                result = {
                    "classification": IDENTITY_UNVERIFIED,
                    "source_identity": identities["source"],
                    "destination_identity": identities["destination"],
                    "matched_rule": None,
                    "explanation": (
                        "Scapy packet lacks fields required for policy matching: "
                        f"{error}"
                    ),
                }
            else:
                raise PortObservationError(
                    f"traffic policy failed for parsed packet {index}: {error}"
                ) from error
        if (
            not isinstance(result, dict)
            or result.get("classification") not in classifications
            or not required_fields.issubset(result)
            or not isinstance(result.get("source_identity"), dict)
            or not isinstance(result.get("destination_identity"), dict)
            or not isinstance(result.get("explanation"), str)
        ):
            raise PortObservationError(
                f"traffic policy returned an invalid result for parsed packet {index}"
            )
        classified.append({**observation, "classification": result})
    return classified


def _ensure_pktmon_idle(executable, runner):
    result = _run_command(runner, [executable, "status"], "query PktMon status")
    output = _output_text(result).strip().lower()
    if "not running" in output or "stopped" in output:
        return
    normalized_output = " ".join(output.split())
    idle_session_markers = (
        "collected data: counters",
        "capture type: all packets",
        "monitored components: none",
        "packet filters: none",
    )
    if (
        all(marker in normalized_output for marker in idle_session_markers)
        and "logger parameters:" not in normalized_output
    ):
        return
    active_session_markers = (
        "collected data:",
        "packet counters, packet capture",
        "capture type:",
        "monitored components:",
        "logger parameters:",
        "logger name: pktmon",
        "logging mode:",
    )
    if all(marker in output for marker in active_session_markers):
        raise PortObservationError(
            "PktMon already has an active session; it was left untouched"
        )
    if "running" in output or "started" in output or "active" in output:
        raise PortObservationError(
            "PktMon already has an active session; it was left untouched"
        )
    raise PortObservationError("PktMon status was unrecognized; capture was not started")


def _run_command(runner, command, action, *, cwd=None):
    try:
        kwargs = {"capture_output": True, "timeout": 60}
        if cwd is not None:
            kwargs["cwd"] = cwd
        result = runner(command, **kwargs)
    except FileNotFoundError as error:
        raise PktMonUnavailableError("pktmon.exe is unavailable") from error
    except PermissionError as error:
        raise PktMonPermissionError(
            "PktMon permission denied; run from an elevated Administrator terminal"
        ) from error
    except subprocess.TimeoutExpired as error:
        raise PktMonUnavailableError(f"timed out while attempting to {action}") from error
    except OSError as error:
        if getattr(error, "winerror", None) == 5:
            raise PktMonPermissionError(
                "PktMon permission denied; run from an elevated Administrator terminal"
            ) from error
        raise PktMonUnavailableError(f"could not {action}: {error}") from error

    if result.returncode != 0:
        output = _output_text(result).strip()
        if "access is denied" in output.lower() or "elevation" in output.lower():
            error = PktMonPermissionError(
                f"PktMon permission denied while attempting to {action}; "
                "run from an elevated Administrator terminal"
            )
        else:
            error = PktMonUnavailableError(
                f"could not {action}"
                + (f": {output}" if output else f" (exit code {result.returncode})")
            )
        error._pktmon_action = action
        error._pktmon_result = result
        raise error
    return result


def _capture_command_output(result, unavailable):
    if result is None:
        return unavailable
    return _output_text(result).strip() or "(no output)"


def _pktmon_log_file_path(output, working_directory):
    match = _PKTMON_LOG_FILE.search(output)
    if match is None:
        raise PortObservationError("PktMon stop output did not report an ETL log file path")
    path = Path(match.group("path").strip().strip('"'))
    if not path.is_absolute():
        path = Path(working_directory) / path
    return path


def _parse_endpoint(match):
    raw_address = match.group("ip")
    is_bracketed = raw_address.startswith("[") and raw_address.endswith("]")
    address = raw_address.strip("[]")
    if ":" in address and not is_bracketed and match.group("separator") != ".":
        raise PortObservationError(
            "unbracketed IPv6 endpoints must use a dot-separated port"
        )
    try:
        ipaddress.ip_address(address)
        port = int(match.group("port"))
    except ValueError as error:
        raise PortObservationError("PktMon output contains an invalid IP endpoint") from error
    if port < 1 or port > 65535:
        raise PortObservationError("PktMon output contains a port outside 1..65535")
    return address, port


def _parse_endpoint_pair(text):
    endpoint_pairs = []
    for separator in re.finditer(">", text):
        left, right = text[:separator.start()], text[separator.end():]
        source_matches = list(_ENDPOINT.finditer(left))
        destination_matches = list(_ENDPOINT.finditer(right))
        if source_matches and destination_matches:
            endpoint_pairs.append((source_matches[-1], destination_matches[0]))
    if not endpoint_pairs:
        return None
    if len(endpoint_pairs) > 1:
        raise PortObservationError("PktMon output contains ambiguous endpoint separators")
    source_match, destination_match = endpoint_pairs[0]
    return _parse_endpoint(source_match), _parse_endpoint(destination_match)


def _decode_file(path):
    raw = path.read_bytes()
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace")
    return raw.decode("utf-8-sig", errors="replace")


def _output_text(result):
    stdout = getattr(result, "stdout", b"") or b""
    stderr = getattr(result, "stderr", b"") or b""
    if isinstance(stdout, bytes):
        stdout = stdout.decode("utf-8", errors="replace")
    if isinstance(stderr, bytes):
        stderr = stderr.decode("utf-8", errors="replace")
    return "\n".join(part for part in (stdout, stderr) if part)


def _utc_timestamp():
    return datetime.now(timezone.utc).isoformat()


def main(argv=None):
    del argv
    print(
        "Standalone PktMon observation is disabled. Start the gateway and use "
        "its Scapy/Npcap capture-adapter monitoring API.",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    sys.exit(main())
