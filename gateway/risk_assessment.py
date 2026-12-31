"""Heuristic risk scoring for flow-rate rules and packet-detector results."""

from copy import deepcopy
import ipaddress
import math

from gateway.traffic_policy import IDENTITY_UNVERIFIED


TRAFFIC_RULE_POINTS = 10
TRAFFIC_FAMILY_MAX_POINTS = 20
PORT_SCAN_POINTS = 30
CONNECTION_ATTEMPT_POINTS = 30
CORROBORATION_POINTS_PER_CAPTURE = 5
MAX_CORROBORATION_POINTS = 10
MAX_SCORE = 100

_TRAFFIC_RULES = {"traffic_flood", "traffic_volume_spike"}
_PORT_SCAN = "POSSIBLE_PORT_SCAN"
_CONNECTION_ATTEMPTS = "POSSIBLE_REPEATED_CONNECTION_ATTEMPTS"
_PACKET_TUPLE_FIELDS = (
    "source_ip",
    "source_mac",
    "source_port",
    "destination_ip",
    "destination_mac",
    "destination_port",
    "protocol",
)


class RiskAssessmentInputError(ValueError):
    """Risk assessment input does not match an existing gateway data structure."""


def risk_level_for_score(score):
    """Map a project-defined score to its risk level."""
    if (
        isinstance(score, bool)
        or not isinstance(score, (int, float))
        or score < 0
        or score > MAX_SCORE
        or not _is_finite_number(score)
    ):
        raise ValueError("score must be a finite number from 0 to 100")
    if score == 0:
        return "NORMAL"
    if score < 20:
        return "LOW"
    if score < 50:
        return "SUSPICIOUS"
    return "HIGH_RISK"


def assess_risk(
    traffic_rule_results,
    port_scan_analysis,
    connection_attempt_analysis,
    *,
    include_port_scan=True,
):
    """Combine flow-aware rate rules and detector outputs without mitigation.

    The supplied rate-rule report must use the reconciled TCP/UDP flow metric;
    adapter-counter measurements remain diagnostics and are not scored here.
    That metric does not cover ARP or every protocol visible to PktMon.
    Packet evidence is correlated across Scapy findings using the capture
    service's monotonic event IDs, timestamp, and packet tuple. Capture IDs
    remain provenance, not packet identity. Legacy PktMon references are still
    understood by the parser for stored historical reports, not live capture.
    A repeated packet event contributes scoring evidence only once. The result
    is a heuristic indicator, not an attack determination.
    """
    if not isinstance(include_port_scan, bool):
        raise ValueError("include_port_scan must be a boolean")
    traffic_rules, traffic_state, reasons = _parse_traffic_rules(
        traffic_rule_results
    )
    if include_port_scan:
        scan_findings, scan_state, scan_diagnostics = _parse_detector_analysis(
            port_scan_analysis,
            _PORT_SCAN,
            "port_scan_analysis",
        )
    else:
        scan_findings, observed_scan_state, _scan_diagnostics = (
            _parse_detector_analysis(
                port_scan_analysis,
                _PORT_SCAN,
                "port_scan_analysis",
            )
        )
        scan_findings = []
        scan_state = {
            "evaluated": True,
            "complete": True,
            "diagnostics": {
                **observed_scan_state["diagnostics"],
                "assessment_enabled": False,
            },
        }
        scan_diagnostics = {"reasons": []}
    attempt_findings, attempt_state, attempt_diagnostics = _parse_detector_analysis(
        connection_attempt_analysis,
        _CONNECTION_ATTEMPTS,
        "connection_attempt_analysis",
    )
    reasons.extend(scan_diagnostics["reasons"])
    reasons.extend(attempt_diagnostics["reasons"])
    unevaluated_signals = []
    analyzed_signals = [
        ("flow_traffic_anomaly_family", traffic_state, traffic_state["reasons"]),
        (
            "possible_repeated_connection_attempts",
            attempt_state,
            attempt_diagnostics["reasons"],
        ),
    ]
    if include_port_scan:
        analyzed_signals.insert(
            1,
            ("possible_port_scan", scan_state, scan_diagnostics["reasons"]),
        )
    for name, state, signal_reasons in analyzed_signals:
        if not state["complete"]:
            unevaluated_signals.append(
                {
                    "signal": name,
                    "status": (
                        "partially_evaluated"
                        if state["evaluated"]
                        else "unevaluated"
                    ),
                    "reasons": _unique_reasons(signal_reasons),
                }
            )

    evaluated_sources = sum(
        state["evaluated"]
        for state in (
            [traffic_state, attempt_state]
            + ([scan_state] if include_port_scan else [])
        )
    )
    active_rules = [
        rule for rule in traffic_rules if rule["suspicious"]
    ]
    signals = []
    score = 0
    if active_rules:
        traffic_points = min(
            TRAFFIC_FAMILY_MAX_POINTS,
            TRAFFIC_RULE_POINTS * len(active_rules),
        )
        score += traffic_points
        signals.append(
            {
                "signal": "flow_traffic_anomaly_family",
                "detection_names": [rule["rule_name"] for rule in active_rules],
                "assigned_points": traffic_points,
                "maximum_points": TRAFFIC_FAMILY_MAX_POINTS,
                "scope": "monitored_component",
                "component_ids": sorted({
                    window.get("measurement", {}).get("component_id")
                    for rule in active_rules
                    for window in rule.get("window_results", [])
                    if isinstance(window.get("measurement"), dict)
                    and isinstance(window["measurement"].get("component_id"), int)
                    and not isinstance(window["measurement"].get("component_id"), bool)
                }),
                "edge_ids": sorted({
                    edge
                    for rule in active_rules
                    for window in rule.get("window_results", [])
                    if isinstance(window.get("measurement"), dict)
                    for edge in window["measurement"].get("edge_ids", [])
                    if isinstance(edge, int) and not isinstance(edge, bool)
                }),
                "source_ip": None,
                "source_mac": None,
                "source_device_id": None,
                "source_identity_status": "UNATTRIBUTED",
                "destination_ip": None,
                "destination_mac": None,
                "destination_device_id": None,
                "destination_identity_status": "UNATTRIBUTED",
                "detections": [
                    {
                        "rule_name": rule["rule_name"],
                        "measured_value": rule["measured_value"],
                        "threshold": rule["threshold"],
                        "explanation": rule.get("explanation"),
                        "window_results": deepcopy(rule.get("window_results", [])),
                        "capture_ids": list(rule.get("capture_ids", [])),
                    }
                    for rule in active_rules
                ],
                "evidence_references": [],
                "capture_ids": _sorted_values(
                    capture_id
                    for rule in active_rules
                    for capture_id in rule.get("capture_ids", [])
                ),
                "scoring_note": (
                    "One flow-aware family award: 10 points per active rule, capped "
                    "at 20. Rates cover reconciled TCP/UDP records for the monitored "
                    "component and do not cover ARP or every protocol."
                ),
            }
        )

    correlated_references = {}
    unkeyed_references = []
    detector_rows = []
    seen_event_keys = set()
    uncertain_overlap = False
    packet_reference_count = 0

    detector_families = [
        (
            _CONNECTION_ATTEMPTS,
            attempt_findings,
            CONNECTION_ATTEMPT_POINTS,
        ),
    ]
    if include_port_scan:
        detector_families.insert(
            0,
            (_PORT_SCAN, scan_findings, PORT_SCAN_POINTS),
        )
    for detection_name, findings, points in detector_families:
        if not findings:
            continue
        signal_findings = []
        signal_points = 0
        for finding in findings:
            references_key = (
                "supporting_packet_references"
                if detection_name == _PORT_SCAN
                else "supporting_evidence"
            )
            references = finding.get(references_key, [])
            packet_reference_count += len(references)
            event_keys = set()
            unkeyed = []
            for reference in references:
                event_key, key_reason = _event_key(reference)
                if event_key is None:
                    unkeyed.append((reference, key_reason))
                    reasons.append(
                        f"{detection_name}: {key_reason}"
                    )
                else:
                    event_keys.add(event_key)

            finding_uncertainty_reasons = _finding_uncertainty_reasons(
                finding,
                references,
            )
            finding_uncertain = bool(finding_uncertainty_reasons or unkeyed)
            if finding_uncertain:
                reasons.extend(
                    f"{detection_name}: {reason}"
                    for reason in finding_uncertainty_reasons
                )
            scoring_weight = points // 2 if finding_uncertain else points
            assigned, scoring_note, overlap = _finding_points(
                scoring_weight,
                event_keys,
                unkeyed,
                seen_event_keys,
                bool(detector_rows),
            )
            if finding_uncertain:
                scoring_note += (
                    " Uncertain or incomplete evidence receives half weight."
                )
            signal_points += assigned
            uncertain_overlap = uncertain_overlap or overlap
            seen_event_keys.update(event_keys)
            _merge_evidence_references(
                correlated_references,
                unkeyed_references,
                detection_name,
                references,
            )
            finding_details = deepcopy(finding)
            finding_details.update(_finding_attribution(finding, reasons))
            signal_findings.append(
                {
                    "detection_name": detection_name,
                    "assigned_points": assigned,
                    "finding": finding_details,
                    "capture_ids": _finding_capture_ids(finding),
                    "evidence_references": [
                        deepcopy(reference) for reference in references
                    ],
                    "scoring_note": scoring_note,
                }
            )
            detector_rows.append(
                {
                    "detection_name": detection_name,
                    "event_keys": event_keys,
                    "unkeyed_count": len(unkeyed),
                }
            )
        score += signal_points
        signals.append(
            {
                "signal": (
                    "possible_port_scan"
                    if detection_name == _PORT_SCAN
                    else "possible_repeated_connection_attempts"
                ),
                "detection_names": [detection_name],
                "assigned_points": signal_points,
                "maximum_points_per_finding": points,
                "scope": "source_to_destination",
                "findings": signal_findings,
                "scoring_note": (
                    "Possible indicators only. Points are reduced when packet "
                    "references overlap with earlier detector findings."
                ),
            }
        )

    evidence_keys = set(correlated_references)
    evidence_capture_ids = {
        reference["capture_id"]
        for reference in correlated_references.values()
        if reference.get("capture_id") is not None
    }
    complete_detector_evidence = (
        bool(evidence_keys)
        and not unkeyed_references
        and not uncertain_overlap
    )
    corroboration_points = 0
    if complete_detector_evidence and len(evidence_capture_ids) > 1:
        corroboration_points = min(
            MAX_CORROBORATION_POINTS,
            (len(evidence_capture_ids) - 1)
            * CORROBORATION_POINTS_PER_CAPTURE,
        )
        score += corroboration_points
        signals.append(
            {
                "signal": "independent_capture_corroboration",
                "detection_names": [],
                "assigned_points": corroboration_points,
                "maximum_points": MAX_CORROBORATION_POINTS,
                "scope": "capture",
                "capture_ids": _sorted_values(evidence_capture_ids),
                "evidence_references": [],
                "scoring_note": (
                    "Bounded repeat-observation bonus from distinct captures "
                    "with fully identifiable packet evidence."
                ),
            }
        )
    elif evidence_keys and len(evidence_capture_ids) > 1 and not complete_detector_evidence:
        reasons.append(
            "Capture corroboration points were withheld because evidence overlap "
            "or packet identifiers are uncertain."
        )

    overlap_keys = set()
    scan_keys = set().union(
        *(
            row["event_keys"]
            for row in detector_rows
            if row["detection_name"] == _PORT_SCAN
        )
    ) if any(row["detection_name"] == _PORT_SCAN for row in detector_rows) else set()
    attempt_keys = set().union(
        *(
            row["event_keys"]
            for row in detector_rows
            if row["detection_name"] == _CONNECTION_ATTEMPTS
        )
    ) if any(
        row["detection_name"] == _CONNECTION_ATTEMPTS
        for row in detector_rows
    ) else set()
    overlap_keys = scan_keys.intersection(attempt_keys)

    if overlap_keys:
        overlap_status = "overlap"
        reasons.append(
            f"{len(overlap_keys)} packet event(s) appear in both detector families; "
            "overlapping evidence was not awarded twice."
        )
    elif scan_findings and attempt_findings:
        if unkeyed_references:
            overlap_status = "uncertain"
            uncertain_overlap = True
            reasons.append(
                "Cross-detector overlap is uncertain because some packet references "
                "lack a complete correlation key."
            )
        else:
            overlap_status = "disjoint"
    else:
        overlap_status = "not_applicable"

    if uncertain_overlap and scan_findings and attempt_findings:
        overlap_status = "uncertain"

    score = min(MAX_SCORE, int(round(score)))
    required_inputs_complete = (
        traffic_state["complete"]
        and attempt_state["complete"]
        and (scan_state["complete"] if include_port_scan else True)
    )
    if evaluated_sources == 0 or (score == 0 and not required_inputs_complete):
        assessment_status = "unevaluated"
        overall_score = None
        risk_level = None
        explanation = (
            "No overall risk score was assigned because no indicators "
            "contributed points and one or more required inputs were incomplete."
        )
    else:
        overall_score = score
        risk_level = risk_level_for_score(score)
        assessment_status = "complete" if not reasons else "partial"
        if score == 0:
            explanation = (
                "No evaluated detector indicators contributed points."
                if assessment_status == "complete"
                else "No evaluated detector indicators contributed points, but "
                "some inputs or evidence were incomplete."
            )
        else:
            explanation = (
                "Score is the capped sum of active rule-family and possible "
                "detector indicators, with duplicate packet evidence counted once. "
                "Weights are engineering priorities, not attack probabilities."
            )

    evidence_references = _merged_references(
        correlated_references,
        unkeyed_references,
    )
    capture_ids = _sorted_values(
        set(
            capture_id
            for finding in scan_findings + attempt_findings
            for capture_id in _finding_capture_ids(finding)
        )
        | {
            capture_id
            for rule in traffic_rules
            for capture_id in rule.get("capture_ids", [])
        }
        | evidence_capture_ids
    )
    signals.sort(key=lambda item: item["signal"])
    return {
        "assessment_status": assessment_status,
        "overall_score": overall_score,
        "risk_level": risk_level,
        "signals": signals,
        "unevaluated_signals": unevaluated_signals,
        "evidence_references": evidence_references,
        "capture_ids": capture_ids,
        "evidence_correlation": {
            "unique_packet_event_count": len(evidence_keys),
            "uncertain_reference_count": len(unkeyed_references),
            "cross_detector_overlap_count": len(overlap_keys),
            "cross_detector_overlap_status": overlap_status,
            "deduplicated_reference_count": max(
                0,
                packet_reference_count - len(evidence_references),
            ),
        },
        "detector_diagnostics": {
            "port_scan": scan_state["diagnostics"],
            "connection_attempts": attempt_state["diagnostics"],
        },
        "missing_or_uncertain_evidence": _unique_reasons(reasons),
        "score_explanation": explanation,
        "recommended_action": (
            "Human review: validate the measurements, packet evidence, and device "
            "identity. These are heuristic indicators, not confirmed attacks. "
            "This module takes no isolation, blocking, relay, or hardware action."
        ),
    }


def assess_current_window_risk(
    traffic_rule_results,
    port_scan_analysis,
    connection_attempt_analysis,
):
    """Score current-window rules and connection attempts, excluding scans.

    The scan argument remains accepted for compatibility, but port-scan
    findings and uncertainty do not participate in current-window assessment.
    """
    return assess_risk(
        traffic_rule_results,
        port_scan_analysis,
        connection_attempt_analysis,
        include_port_scan=False,
    )


def _parse_traffic_rules(value):
    reasons = []
    if value is None:
        reasons.append("Traffic-rule results were not supplied.")
        return [], {
            "evaluated": False,
            "complete": False,
            "reasons": list(reasons),
        }, reasons

    window_contexts = []
    baseline_status = "available"
    if isinstance(value, dict):
        windows = value.get("windows")
        if not isinstance(windows, list):
            raise RiskAssessmentInputError(
                "traffic_rule_analysis.windows must be a list"
            )
        window_count = _count(value.get("window_count"), "traffic_rule_analysis")
        if window_count != len(windows):
            raise RiskAssessmentInputError(
                "traffic_rule_analysis.window_count must match its windows"
            )
        baseline_status = value.get("baseline_status")
        if baseline_status not in ("available", "unavailable"):
            raise RiskAssessmentInputError(
                "traffic_rule_analysis.baseline_status must be available or unavailable"
            )
        if baseline_status == "unavailable":
            baseline_error = value.get("baseline_error")
            reasons.append(
                "Quiet baseline is unavailable: "
                + (
                    baseline_error
                    if isinstance(baseline_error, str) and baseline_error
                    else "no baseline detail was provided"
                )
            )

        flattened_results = []
        seen_window_indices = set()
        for position, window in enumerate(windows):
            if not isinstance(window, dict):
                raise RiskAssessmentInputError(
                    f"traffic_rule_analysis.windows[{position}] must be an object"
                )
            window_index = _count(
                window.get("window_index"),
                f"traffic_rule_analysis.windows[{position}].window_index",
            )
            if window_index in seen_window_indices:
                raise RiskAssessmentInputError(
                    "traffic_rule_analysis contains duplicate window_index values"
                )
            seen_window_indices.add(window_index)
            capture_id = window.get("capture_id")
            timestamp_utc = window.get("timestamp_utc")
            measurement = window.get("measurement")
            if not isinstance(capture_id, str) or not capture_id.strip():
                reasons.append(
                    f"Traffic measurement window {window_index} has no capture ID."
                )
                capture_id = None
            if not isinstance(timestamp_utc, str) or not timestamp_utc.strip():
                reasons.append(
                    f"Traffic measurement window {window_index} has no timestamp."
                )
                timestamp_utc = None
            if not isinstance(measurement, dict):
                reasons.append(
                    f"Traffic measurement window {window_index} is unavailable."
                )
                measurement = None
            elif measurement.get("status") != "measured":
                reason = measurement.get("reason")
                if measurement.get("counter_reset"):
                    reason = "capture-adapter counters reset during this window."
                reasons.append(
                    f"Traffic measurement window {window_index} is unevaluated: "
                    + (
                        reason
                        if isinstance(reason, str) and reason
                        else "capture-adapter rates are unavailable"
                    )
                )
            window_results = window.get("traffic_rule_results")
            if not isinstance(window_results, list):
                raise RiskAssessmentInputError(
                    f"traffic_rule_analysis.windows[{position}]."
                    "traffic_rule_results must be a list"
                )
            names_in_window = set()
            for result_index, result in enumerate(window_results):
                if not isinstance(result, dict):
                    raise RiskAssessmentInputError(
                        f"traffic rule result {result_index} in window "
                        f"{window_index} must be an object"
                    )
                row = dict(result)
                name = row.get("rule_name")
                if name in names_in_window:
                    raise RiskAssessmentInputError(
                        f"traffic rule {name!r} is duplicated in window {window_index}"
                    )
                names_in_window.add(name)
                row["_window_context"] = {
                    "window_index": window_index,
                    "capture_id": capture_id,
                    "timestamp_utc": timestamp_utc,
                    "measurement": deepcopy(measurement),
                }
                flattened_results.append(row)
            for missing_name in sorted(_TRAFFIC_RULES - names_in_window):
                reasons.append(
                    f"Traffic rule {missing_name!r} is missing from window "
                    f"{window_index}."
                )
            window_contexts.append(
                {
                    "window_index": window_index,
                    "capture_id": capture_id,
                    "timestamp_utc": timestamp_utc,
                    "measurement": measurement,
                }
            )
        if not windows:
            reasons.append("Traffic measurement report contains no windows.")
    elif isinstance(value, (list, tuple)):
        flattened_results = list(value)
    else:
        raise RiskAssessmentInputError(
            "traffic_rule_results must be rule results or a per-window traffic report"
        )

    parsed = {}
    grouped = {name: [] for name in _TRAFFIC_RULES}
    seen_rule_windows = set()
    evaluated = 0
    for index, result in enumerate(flattened_results):
        if not isinstance(result, dict):
            raise RiskAssessmentInputError(
                f"traffic_rule_results[{index}] must be an object"
            )
        name = result.get("rule_name")
        if name not in _TRAFFIC_RULES:
            raise RiskAssessmentInputError(
                f"traffic_rule_results[{index}] has unsupported rule_name {name!r}"
            )
        context = result.get("_window_context")
        identity = (
            (name, context["window_index"])
            if isinstance(context, dict)
            else name
        )
        if identity in seen_rule_windows:
            raise RiskAssessmentInputError(
                f"traffic_rule_results contains duplicate rule {name!r}"
            )
        seen_rule_windows.add(identity)
        suspicious = result.get("suspicious")
        if not isinstance(suspicious, bool):
            raise RiskAssessmentInputError(
                f"traffic rule {name!r} suspicious must be a boolean"
            )
        measured_value = result.get("measured_value")
        threshold = result.get("threshold")
        if measured_value is not None:
            _validate_nonnegative_number(
                measured_value,
                f"traffic rule {name!r} measured_value",
            )
            evaluated += 1
        if threshold is not None:
            _validate_nonnegative_number(threshold, f"traffic rule {name!r} threshold")
        elif measured_value is not None:
            raise RiskAssessmentInputError(
                f"evaluated traffic rule {name!r} needs a threshold"
            )
        if suspicious and measured_value is None:
            raise RiskAssessmentInputError(
                f"suspicious traffic rule {name!r} cannot have a missing measurement"
            )
        row = dict(result)
        row["threshold"] = threshold
        grouped[name].append(row)
        if measured_value is None:
            suffix = (
                f" in window {context['window_index']}"
                if isinstance(context, dict)
                else ""
            )
            reasons.append(
                f"Traffic rule {name!r}{suffix} was unevaluated: "
                f"{result.get('explanation') or 'measured_value is missing'}"
            )

    for name in sorted(grouped):
        rows = grouped[name]
        if not rows:
            reasons.append(f"Traffic rule {name!r} was not supplied.")
            continue
        thresholds = {row["threshold"] for row in rows}
        if len(thresholds) > 1:
            raise RiskAssessmentInputError(
                f"traffic rule {name!r} has inconsistent thresholds across windows"
            )
        measurements = [
            row["measured_value"]
            for row in rows
            if row["measured_value"] is not None
        ]
        window_results = []
        capture_ids = []
        for row in rows:
            context = row.get("_window_context")
            if not isinstance(context, dict):
                continue
            capture_id = context["capture_id"]
            if capture_id is not None:
                capture_ids.append(capture_id)
            window_results.append(
                {
                    "window_index": context["window_index"],
                    "capture_id": capture_id,
                    "timestamp_utc": context["timestamp_utc"],
                    "measurement": deepcopy(context["measurement"]),
                    "suspicious": row["suspicious"],
                    "measured_value": row["measured_value"],
                    "threshold": row["threshold"],
                    "explanation": row.get("explanation"),
                }
            )
        active_rows = [row for row in rows if row["suspicious"]]
        parsed[name] = {
            "rule_name": name,
            "suspicious": bool(active_rows),
            "measured_value": max(measurements) if measurements else None,
            "threshold": next(iter(thresholds)),
            "explanation": (
                "; ".join(
                    dict.fromkeys(
                        row["explanation"]
                        for row in active_rows
                        if isinstance(row.get("explanation"), str)
                    )
                )
                if active_rows
                else rows[-1].get("explanation")
            ),
            "recommended_action": next(
                (
                    row.get("recommended_action")
                    for row in active_rows
                    if row.get("recommended_action")
                ),
                rows[-1].get("recommended_action"),
            ),
            "window_results": window_results,
            "capture_ids": _sorted_values(capture_ids),
        }
    if window_contexts:
        expected_result_count = len(window_contexts) * len(_TRAFFIC_RULES)
        actual_result_count = len(flattened_results)
        if actual_result_count != expected_result_count:
            reasons.append(
                "Traffic rule results do not cover every rule in every window."
            )
        complete = (
            baseline_status == "available"
            and actual_result_count == expected_result_count
            and all(
                row["measured_value"] is not None
                for rows in grouped.values()
                for row in rows
            )
            and all(
                isinstance(context["measurement"], dict)
                and context["measurement"].get("status") == "measured"
                for context in window_contexts
            )
            and all(context["capture_id"] is not None for context in window_contexts)
        )
    else:
        complete = (
            set(parsed) == _TRAFFIC_RULES
            and evaluated == len(_TRAFFIC_RULES)
        )
    return (
        list(parsed.values()),
        {
            "evaluated": evaluated > 0,
            "complete": complete,
            "reasons": list(reasons),
        },
        reasons,
    )


def _parse_detector_analysis(value, expected_classification, field):
    if value is None:
        return [], {
            "evaluated": False,
            "complete": False,
            "diagnostics": {
                "skipped_record_count": 0,
                "skipped_reasons": {},
                "ignored_record_count": 0,
                "ignored_reasons": {},
                "deduplicated_record_count": 0,
                "deduplication_uncertain_record_count": 0,
                "uncertain_record_count": 0,
                "uncertain_connection_count": 0,
                "handshake_incomplete_connection_count": 0,
                "observation_incomplete_connection_count": 0,
                "orphaned_handshake_packet_count": 0,
                "uncertainty_reasons": [],
                "observation_complete": None,
            },
        }, {
            "reasons": [f"{field} was not supplied."]
        }
    if isinstance(value, dict):
        findings = value.get("findings")
        if not isinstance(findings, list):
            raise RiskAssessmentInputError(f"{field}.findings must be a list")
        skipped_count = _count(value.get("skipped_record_count", 0), field)
        skipped_reasons = value.get("skipped_reasons", {})
        if not isinstance(skipped_reasons, dict):
            raise RiskAssessmentInputError(f"{field}.skipped_reasons must be an object")
        _validate_reason_counts(skipped_reasons, f"{field}.skipped_reasons")
        ignored_count = _count(value.get("ignored_record_count", 0), field)
        ignored_reasons = value.get("ignored_reasons", {})
        if not isinstance(ignored_reasons, dict):
            raise RiskAssessmentInputError(f"{field}.ignored_reasons must be an object")
        _validate_reason_counts(ignored_reasons, f"{field}.ignored_reasons")
        deduplicated_count = _count(
            value.get("deduplicated_record_count", 0),
            field,
        )
        uncertain_dedup_count = _count(
            value.get("deduplication_uncertain_record_count", 0),
            field,
        )
        uncertain_counts = {
            name: _count(value.get(name, 0), f"{field}.{name}")
            for name in (
                "uncertain_record_count",
                "uncertain_connection_count",
                "handshake_incomplete_connection_count",
                "observation_incomplete_connection_count",
                "orphaned_handshake_packet_count",
            )
        }
        observation_complete = value.get("observation_complete")
        if observation_complete is not None and not isinstance(
            observation_complete,
            bool,
        ):
            raise RiskAssessmentInputError(
                f"{field}.observation_complete must be a boolean"
            )
        raw_uncertainty_reasons = value.get("uncertainty_reasons", [])
        if isinstance(raw_uncertainty_reasons, dict):
            _validate_reason_counts(
                raw_uncertainty_reasons,
                f"{field}.uncertainty_reasons",
            )
            report_uncertainty_reasons = [
                f"{reason} ({count})"
                for reason, count in raw_uncertainty_reasons.items()
                if count
            ]
        elif isinstance(raw_uncertainty_reasons, (list, tuple)):
            if any(
                not isinstance(reason, str)
                for reason in raw_uncertainty_reasons
            ):
                raise RiskAssessmentInputError(
                    f"{field}.uncertainty_reasons must contain strings"
                )
            report_uncertainty_reasons = [
                reason for reason in raw_uncertainty_reasons if reason
            ]
        else:
            raise RiskAssessmentInputError(
                f"{field}.uncertainty_reasons must be a list or object"
            )
    elif isinstance(value, (list, tuple)):
        findings = list(value)
        skipped_count = 0
        skipped_reasons = {}
        ignored_count = 0
        ignored_reasons = {}
        deduplicated_count = 0
        uncertain_dedup_count = 0
        uncertain_counts = {
            "uncertain_record_count": 0,
            "uncertain_connection_count": 0,
            "handshake_incomplete_connection_count": 0,
            "observation_incomplete_connection_count": 0,
            "orphaned_handshake_packet_count": 0,
        }
        observation_complete = None
        report_uncertainty_reasons = []
    else:
        raise RiskAssessmentInputError(
            f"{field} must be a detector report or findings list"
        )

    reasons = []
    if skipped_count:
        reasons.append(
            f"{field} skipped {skipped_count} record(s): "
            + _reason_counts_text(skipped_reasons)
        )
    if uncertain_dedup_count:
        reasons.append(
            f"{field} reports uncertain deduplication for "
            f"{uncertain_dedup_count} record(s)."
        )
    for name, count in uncertain_counts.items():
        if count:
            reasons.append(f"{field} reports {count} {name.replace('_', ' ')}.")
    if observation_complete is False:
        reasons.append(f"{field} observation is incomplete.")
    reasons.extend(
        f"{field}: {reason}" for reason in report_uncertainty_reasons
    )
    report_uncertain = bool(
        skipped_count
        or uncertain_dedup_count
        or any(uncertain_counts.values())
        or observation_complete is False
        or report_uncertainty_reasons
    )
    parsed = []
    finding_uncertain = False
    for index, finding in enumerate(findings):
        if not isinstance(finding, dict):
            raise RiskAssessmentInputError(
                f"{field}.findings[{index}] must be an object"
            )
        if finding.get("classification") != expected_classification:
            raise RiskAssessmentInputError(
                f"{field}.findings[{index}] must have classification "
                f"{expected_classification!r}"
            )
        for boolean_field in ("outcome_uncertain", "deduplication_uncertain"):
            if (
                boolean_field in finding
                and not isinstance(finding[boolean_field], bool)
            ):
                raise RiskAssessmentInputError(
                    f"{field}.findings[{index}].{boolean_field} "
                    "must be a boolean"
                )
        for list_field in (
            "capture_ids",
            "evidence_incomplete_reasons",
            "uncertainty_reasons",
            "source_identity_reasons",
            "destination_identity_reasons",
            "deduplication_uncertainty_reasons",
        ):
            field_value = finding.get(list_field)
            if field_value is not None and not isinstance(field_value, (list, tuple)):
                raise RiskAssessmentInputError(
                    f"{field}.findings[{index}].{list_field} must be a list"
                )
            if list_field.endswith("_reasons"):
                reasons.extend(
                    f"{expected_classification}: {reason}"
                    for reason in (field_value or ())
                    if isinstance(reason, str) and reason
                )
        reference_field = (
            "supporting_packet_references"
            if expected_classification == _PORT_SCAN
            else "supporting_evidence"
        )
        references = finding.get(reference_field, [])
        if not isinstance(references, (list, tuple)):
            raise RiskAssessmentInputError(
                f"{field}.findings[{index}].{reference_field} must be a list"
            )
        uncertainty_reasons = _finding_uncertainty_reasons(finding, references)
        if uncertainty_reasons:
            finding_uncertain = True
            reasons.extend(
                f"{expected_classification}: {reason}"
                for reason in uncertainty_reasons
            )
        for reference in references:
            if isinstance(reference, dict):
                for boolean_field in (
                    "outcome_uncertain",
                    "deduplication_uncertain",
                ):
                    if (
                        boolean_field in reference
                        and not isinstance(reference[boolean_field], bool)
                    ):
                        raise RiskAssessmentInputError(
                            f"{field}.findings[{index}].{reference_field} "
                            f"{boolean_field} must be a boolean"
                        )
            _, key_reason = _event_key(reference)
            if key_reason:
                finding_uncertain = True
                reasons.append(f"{expected_classification}: {key_reason}")
        if not references:
            reasons.append(
                f"{expected_classification} has no packet evidence references."
            )
            finding_uncertain = True
        parsed.append(dict(finding))

    has_incomplete_evidence = report_uncertain or finding_uncertain
    evaluated = bool(findings) or not has_incomplete_evidence
    return parsed, {
        "evaluated": evaluated,
        "complete": not has_incomplete_evidence,
        "diagnostics": {
            "skipped_record_count": skipped_count,
            "skipped_reasons": dict(skipped_reasons),
            "ignored_record_count": ignored_count,
            "ignored_reasons": dict(ignored_reasons),
            "deduplicated_record_count": deduplicated_count,
            "deduplication_uncertain_record_count": uncertain_dedup_count,
            **uncertain_counts,
            "observation_complete": observation_complete,
            "uncertainty_reasons": report_uncertainty_reasons,
        },
    }, {"reasons": reasons}


def _finding_uncertainty_reasons(finding, references):
    reasons = []
    if not references:
        reasons.append("Finding has no packet evidence references.")
    if finding.get("outcome_uncertain") is True:
        reasons.append("Finding outcome is uncertain.")
    if finding.get("deduplication_uncertain") is True:
        reasons.append("Finding packet deduplication is uncertain.")
    for field in (
        "evidence_incomplete_reasons",
        "uncertainty_reasons",
        "deduplication_uncertainty_reasons",
    ):
        values = finding.get(field, ())
        if isinstance(values, (list, tuple)):
            reasons.extend(reason for reason in values if reason)
    for reference in references:
        if not isinstance(reference, dict):
            reasons.append("A packet evidence reference is not an object.")
            continue
        if reference.get("outcome_uncertain") is True:
            reasons.append("A packet evidence outcome is uncertain.")
        if reference.get("deduplication_uncertain") is True:
            reasons.append("A packet reference has uncertain deduplication.")
        for field in (
            "evidence_incomplete_reasons",
            "deduplication_uncertainty_reasons",
        ):
            values = reference.get(field, ())
            if isinstance(values, (list, tuple)):
                reasons.extend(reason for reason in values if reason)
    return _unique_reasons(reasons)


def _finding_points(weight, event_keys, unkeyed, seen_event_keys, prior_signal):
    if not event_keys and not unkeyed:
        if prior_signal:
            return (
                0,
                "Points withheld because this finding has no packet references "
                "to resolve possible overlap.",
                True,
            )
        return (
            weight,
            "Detector finding scored once; packet-level overlap cannot be checked.",
            True,
        )
    if not prior_signal:
        return (
            weight,
            "First packet-detector finding in this assessment.",
            bool(unkeyed),
        )

    if unkeyed:
        fresh = event_keys - seen_event_keys
        denominator = len(event_keys) + len(unkeyed)
        points = _proportional_points(weight, len(fresh), denominator)
        return (
            points,
            "Only uniquely identified packet evidence contributes points; "
            "unkeyed evidence may overlap and was not counted.",
            True,
        )

    fresh = event_keys - seen_event_keys
    points = _proportional_points(weight, len(fresh), len(event_keys))
    if len(fresh) == len(event_keys):
        note = "All packet events are distinct from earlier detector evidence."
        uncertain = False
    elif not fresh:
        note = "All packet events overlap earlier detector evidence; no points added."
        uncertain = False
    else:
        note = (
            "Points were prorated to packet events not already counted by an "
            "earlier detector finding."
        )
        uncertain = False
    return points, note, uncertain


def _proportional_points(weight, unique_count, total_count):
    if total_count <= 0 or unique_count <= 0:
        return 0
    return int(round(weight * unique_count / total_count))


def _event_key(reference):
    if not isinstance(reference, dict):
        return None, "A packet reference is not an object and cannot be correlated."
    capture_id = reference.get("capture_id")
    if isinstance(capture_id, str):
        capture_id = capture_id.strip() or None
    if capture_id is not None and (
        isinstance(capture_id, bool)
        or not isinstance(capture_id, (str, int))
    ):
        return None, "A packet reference has an invalid capture ID."
    capture_source = reference.get("capture_source", "pktmon")
    if capture_source == "scapy_npcap_ethernet2":
        event_id = _packet_id(reference.get("event_id"))
        if event_id is None:
            return None, "A Scapy packet reference is missing its event ID."
        identity = (capture_source, event_id)
    else:
        group_id = _packet_id(reference.get("pkt_group_id"))
        packet_number = _packet_id(reference.get("pkt_number"))
        if group_id is None or packet_number is None:
            return None, (
                "A packet reference is missing PktMon group ID or packet number; "
                "duplicate status is uncertain."
            )
        identity = (capture_source, group_id, packet_number)
    timestamp = reference.get("timestamp")
    if not isinstance(timestamp, str) or not timestamp.strip():
        return None, (
            "A packet reference is missing a timestamp; cross-capture "
            "correlation is uncertain."
        )
    packet_tuple = reference.get("packet_tuple")
    normalized_tuple = _normalize_packet_tuple(packet_tuple)
    if normalized_tuple is None:
        return None, (
            "A packet reference is missing or has an invalid packet tuple; "
            "cross-detector correlation is uncertain."
        )
    return (
        *identity,
        normalized_tuple,
        timestamp.strip(),
    ), None


def _normalize_packet_tuple(packet_tuple):
    if not isinstance(packet_tuple, dict):
        return None
    if not all(field in packet_tuple for field in _PACKET_TUPLE_FIELDS):
        return None
    try:
        source_ip = str(ipaddress.ip_address(packet_tuple["source_ip"]))
        destination_ip = str(ipaddress.ip_address(packet_tuple["destination_ip"]))
    except (TypeError, ValueError):
        return None
    source_mac = _normalize_mac(packet_tuple["source_mac"])
    destination_mac = _normalize_mac(packet_tuple["destination_mac"])
    if source_mac is _INVALID or destination_mac is _INVALID:
        return None
    source_port = _valid_port(packet_tuple["source_port"])
    destination_port = _valid_port(packet_tuple["destination_port"])
    protocol = packet_tuple["protocol"]
    if (
        source_port is None
        or destination_port is None
        or not isinstance(protocol, str)
        or protocol.upper() not in ("TCP", "UDP")
    ):
        return None
    return (
        source_ip,
        source_mac,
        source_port,
        destination_ip,
        destination_mac,
        destination_port,
        protocol.upper(),
    )


_INVALID = object()


def _normalize_mac(value):
    if value is None or (isinstance(value, str) and not value.strip()):
        return None
    if not isinstance(value, str):
        return _INVALID
    normalized = value.strip().replace("-", ":").lower()
    parts = normalized.split(":")
    if len(parts) != 6 or any(
        len(part) != 2 or any(character not in "0123456789abcdef" for character in part)
        for part in parts
    ):
        return _INVALID
    return normalized


def _packet_id(value):
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def _valid_port(value):
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        return None
    return value


def _merge_evidence_references(merged, unkeyed, detection_name, references):

    for reference in references:
        event_key, reason = _event_key(reference)
        if event_key is None:
            output_reference = deepcopy(reference)
            output_reference["detected_by"] = [detection_name]
            output_reference["correlation_status"] = "uncertain"
            output_reference["correlation_reason"] = reason
            unkeyed.append(output_reference)
            continue
        if event_key not in merged:
            output_reference = deepcopy(reference)
            output_reference["detected_by"] = [detection_name]
            output_reference["correlation_status"] = "identified"
            output_reference["observed_capture_ids"] = _sorted_values(
                [reference.get("capture_id")]
            )
            merged[event_key] = output_reference
        else:
            if detection_name not in merged[event_key]["detected_by"]:
                merged[event_key]["detected_by"].append(detection_name)
            merged[event_key]["observed_capture_ids"] = _sorted_values(
                merged[event_key].get("observed_capture_ids", [])
                + [reference.get("capture_id")]
            )


def _merged_references(merged, unkeyed):
    keyed = [
        value
        for _, value in sorted(merged.items(), key=lambda item: repr(item[0]))
    ]
    return keyed + list(unkeyed)


def _finding_attribution(finding, reasons):
    result = {
        "source_ip": finding.get("source_ip"),
        "source_mac": finding.get("source_mac"),
        "destination_ip": finding.get("destination_ip"),
        "destination_mac": finding.get("destination_mac"),
        "source_identity_status": finding.get(
            "source_identity_status",
            IDENTITY_UNVERIFIED,
        ),
        "destination_identity_status": finding.get(
            "destination_identity_status",
            IDENTITY_UNVERIFIED,
        ),
        "source_device_id": None,
        "destination_device_id": None,
        "identity_reasons": [],
    }
    for endpoint in ("source", "destination"):
        status = result[f"{endpoint}_identity_status"]
        device_id = finding.get(f"{endpoint}_device_id")
        address = finding.get(f"{endpoint}_ip")
        mac = finding.get(f"{endpoint}_mac")
        if (
            status == "verified"
            and isinstance(device_id, str)
            and device_id.strip()
            and isinstance(address, str)
            and address.strip()
            and isinstance(mac, str)
            and mac.strip()
        ):
            result[f"{endpoint}_device_id"] = device_id
        else:
            result[f"{endpoint}_identity_status"] = IDENTITY_UNVERIFIED
            identity_reasons = finding.get(f"{endpoint}_identity_reasons", ())
            valid_reasons = [
                reason
                for reason in identity_reasons
                if isinstance(reason, str) and reason
            ] if isinstance(identity_reasons, (list, tuple)) else []
            if not valid_reasons:
                valid_reasons = [
                    f"{endpoint} device identity is not verified by the finding"
                ]
            result["identity_reasons"].extend(valid_reasons)
    reasons.extend(
        f"{finding.get('classification')}: {reason}"
        for reason in result["identity_reasons"]
    )
    return result


def _finding_capture_ids(finding):
    values = []
    capture_ids = finding.get("capture_ids")
    if isinstance(capture_ids, (list, tuple)):
        values.extend(
            value
            for value in capture_ids
            if (
                isinstance(value, str)
                and value.strip()
                or isinstance(value, int)
                and not isinstance(value, bool)
            )
        )
    ref_field = (
        "supporting_packet_references"
        if finding.get("classification") == _PORT_SCAN
        else "supporting_evidence"
    )
    references = finding.get(ref_field, ())
    if isinstance(references, (list, tuple)):
        values.extend(
            reference.get("capture_id")
            for reference in references
            if isinstance(reference, dict)
            and (
                isinstance(reference.get("capture_id"), str)
                and reference["capture_id"].strip()
                or isinstance(reference.get("capture_id"), int)
                and not isinstance(reference.get("capture_id"), bool)
            )
        )
    return _sorted_values(values)


def _validate_nonnegative_number(value, name):
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or value < 0
        or not _is_finite_number(value)
    ):
        raise RiskAssessmentInputError(
            f"{name} must be a finite non-negative number"
        )


def _count(value, name):
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise RiskAssessmentInputError(f"{name} count must be a non-negative integer")
    return value


def _reason_counts_text(reasons):
    if not reasons:
        return "reason details unavailable"
    return ", ".join(
        f"{name}={count}"
        for name, count in sorted(reasons.items())
        if isinstance(name, str) and isinstance(count, int)
    ) or "reason details unavailable"


def _validate_reason_counts(reasons, name):
    for reason, count in reasons.items():
        if (
            not isinstance(reason, str)
            or isinstance(count, bool)
            or not isinstance(count, int)
            or count < 0
        ):
            raise RiskAssessmentInputError(
                f"{name} must map reason strings to non-negative integer counts"
            )


def _is_finite_number(value):
    try:
        return math.isfinite(value)
    except (OverflowError, TypeError):
        return False


def _sorted_values(values):
    unique = []
    seen = set()
    for value in values:
        if value is not None and value not in seen:
            unique.append(value)
            seen.add(value)
    return sorted(unique, key=str)


def _unique_reasons(reasons):
    return list(
        dict.fromkeys(
            reason
            for reason in reasons
            if isinstance(reason, str) and reason
        )
    )
