import unittest

from gateway.risk_assessment import (
    RiskAssessmentInputError,
    assess_current_window_risk,
    assess_risk,
    risk_level_for_score,
)


def _traffic_rules(active=()):
    return [
        {
            "suspicious": name in active,
            "rule_name": name,
            "measured_value": 120 if name in active else 10,
            "threshold": 100,
            "explanation": "test measurement",
            "recommended_action": "review",
        }
        for name in ("traffic_flood", "traffic_volume_spike")
    ]


def _packet_reference(
    capture_id="run-1-window-1",
    pkt_group_id=1,
    pkt_number=1,
    source_port=50000,
    destination_port=80,
    timestamp="12:00:00.000000000",
):
    return {
        "capture_id": capture_id,
        "pkt_group_id": pkt_group_id,
        "pkt_number": pkt_number,
        "timestamp": timestamp,
        "appearance": "in",
        "packet_tuple": {
            "source_ip": "192.0.2.10",
            "source_mac": "00:11:22:33:44:55",
            "source_port": source_port,
            "destination_ip": "192.0.2.20",
            "destination_mac": "00:11:22:33:44:66",
            "destination_port": destination_port,
            "protocol": "TCP",
        },
    }


def _port_scan(reference=None, *, identity_status="verified"):
    reference = reference or _packet_reference()
    return {
        "classification": "POSSIBLE_PORT_SCAN",
        "source_ip": "192.0.2.10",
        "source_mac": "00:11:22:33:44:55",
        "source_device_id": "esp32-1" if identity_status == "verified" else None,
        "source_identity_status": identity_status,
        "source_identity_reasons": [],
        "destination_ip": "192.0.2.20",
        "destination_mac": "00:11:22:33:44:66",
        "destination_device_id": "sensor-2",
        "destination_identity_status": "verified",
        "destination_identity_reasons": [],
        "capture_ids": [reference["capture_id"]],
        "time_window": {
            "start_timestamp": "12:00:00.000000000",
            "end_timestamp": "12:00:10.000000000",
        },
        "observed_ports": [reference["packet_tuple"]["destination_port"]],
        "supporting_packet_references": [reference],
    }


def _connection_attempt(reference=None, *, identity_status="verified"):
    reference = reference or _packet_reference(
        pkt_group_id=2,
        pkt_number=2,
        source_port=50001,
        destination_port=443,
    )
    return {
        "classification": "POSSIBLE_REPEATED_CONNECTION_ATTEMPTS",
        "source_ip": "192.0.2.10",
        "source_mac": "00:11:22:33:44:55",
        "source_device_id": "esp32-1" if identity_status == "verified" else None,
        "source_identity_status": identity_status,
        "source_identity_reasons": [],
        "destination_ip": "192.0.2.20",
        "destination_mac": "00:11:22:33:44:66",
        "destination_device_id": "sensor-2",
        "destination_identity_status": "verified",
        "destination_identity_reasons": [],
        "capture_ids": [reference["capture_id"]],
        "destination_port": reference["packet_tuple"]["destination_port"],
        "attempt_count": 11,
        "time_window": {
            "start_timestamp": "12:00:00.000000000",
            "end_timestamp": "12:00:10.000000000",
        },
        "supporting_evidence": [reference],
    }


def _scan_report(findings=(), **kwargs):
    return {
        "findings": list(findings),
        "skipped_record_count": 0,
        "skipped_reasons": {},
        "deduplicated_record_count": 0,
        "uncertain_record_count": 0,
        "orphaned_handshake_packet_count": 0,
        "uncertainty_reasons": {},
        **kwargs,
    }


def _attempt_report(findings=(), **kwargs):
    return {
        "findings": list(findings),
        "skipped_record_count": 0,
        "skipped_reasons": {},
        "deduplicated_record_count": 0,
        "deduplication_uncertain_record_count": 0,
        "uncertain_connection_count": 0,
        "handshake_incomplete_connection_count": 0,
        "observation_incomplete_connection_count": 0,
        "orphaned_handshake_packet_count": 0,
        "uncertainty_reasons": [],
        "observation_complete": True,
        **kwargs,
    }


class RiskAssessmentTests(unittest.TestCase):
    def assess(self, rules=None, scans=(), attempts=()):
        return assess_risk(
            _traffic_rules() if rules is None else rules,
            _scan_report(scans),
            _attempt_report(attempts),
        )

    def test_no_findings_is_normal_with_zero_score(self):
        result = self.assess()
        self.assertEqual(result["assessment_status"], "complete")
        self.assertEqual(result["overall_score"], 0)
        self.assertEqual(result["risk_level"], "NORMAL")

    def test_single_volume_rule_is_weak_low_evidence(self):
        result = self.assess(_traffic_rules({"traffic_flood"}))
        self.assertEqual(result["overall_score"], 10)
        self.assertEqual(result["risk_level"], "LOW")
        self.assertEqual(result["signals"][0]["signal"], "flow_traffic_anomaly_family")

    def test_current_window_normal_traffic_ignores_port_scan_uncertainty(self):
        result = assess_current_window_risk(
            _traffic_rules(),
            _scan_report(
                uncertain_record_count=16,
                uncertainty_reasons={
                    "ACK has no matching initial SYN in the observed evidence": 16,
                },
            ),
            _attempt_report(),
        )

        self.assertEqual(result["assessment_status"], "complete")
        self.assertEqual(result["overall_score"], 0)
        self.assertEqual(result["risk_level"], "NORMAL")
        self.assertEqual(result["unevaluated_signals"], [])
        self.assertNotIn("possible_port_scan", {
            signal["signal"] for signal in result["signals"]
        })
        self.assertIs(
            result["detector_diagnostics"]["port_scan"]["assessment_enabled"],
            False,
        )

    def test_current_window_udp_rules_keep_their_existing_scores(self):
        for rule_name in ("traffic_flood", "traffic_volume_spike"):
            with self.subTest(rule_name=rule_name):
                result = assess_current_window_risk(
                    _traffic_rules({rule_name}),
                    _scan_report(uncertain_record_count=16),
                    _attempt_report(),
                )
                self.assertEqual(result["overall_score"], 10)
                self.assertEqual(result["risk_level"], "LOW")
                self.assertEqual(
                    result["signals"][0]["detection_names"],
                    [rule_name],
                )

        combined = assess_current_window_risk(
            _traffic_rules({"traffic_flood", "traffic_volume_spike"}),
            _scan_report(uncertain_record_count=16),
            _attempt_report(),
        )
        self.assertEqual(combined["overall_score"], 20)
        self.assertEqual(combined["risk_level"], "SUSPICIOUS")

    def test_current_window_keeps_connection_attempt_detection(self):
        result = assess_current_window_risk(
            _traffic_rules(),
            _scan_report(uncertain_record_count=16),
            _attempt_report([_connection_attempt()]),
        )

        self.assertEqual(result["overall_score"], 30)
        self.assertEqual(result["risk_level"], "SUSPICIOUS")
        self.assertIn(
            "possible_repeated_connection_attempts",
            [signal["signal"] for signal in result["signals"]],
        )
        self.assertNotIn(
            "possible_port_scan",
            [signal["signal"] for signal in result["signals"]],
        )

    def test_current_window_still_rejects_incomplete_used_evidence(self):
        incomplete_rules = _traffic_rules()
        incomplete_rules[0]["measured_value"] = None
        result = assess_current_window_risk(
            incomplete_rules,
            _scan_report(uncertain_record_count=16),
            _attempt_report(
                observation_complete=False,
                uncertain_connection_count=3,
                observation_incomplete_connection_count=3,
                uncertainty_reasons=["Connection-attempt evidence was truncated."],
            ),
        )

        self.assertEqual(result["assessment_status"], "unevaluated")
        self.assertIsNone(result["overall_score"])
        self.assertIsNone(result["risk_level"])
        self.assertEqual(
            {signal["signal"] for signal in result["unevaluated_signals"]},
            {
                "flow_traffic_anomaly_family",
                "possible_repeated_connection_attempts",
            },
        )

    def test_possible_port_scan_is_suspicious(self):
        result = self.assess(scans=[_port_scan()])
        self.assertEqual(result["overall_score"], 30)
        self.assertEqual(result["risk_level"], "SUSPICIOUS")
        scan_signal = next(
            signal for signal in result["signals"]
            if signal["signal"] == "possible_port_scan"
        )
        attribution = scan_signal["findings"][0]["finding"]
        self.assertEqual(attribution["source_device_id"], "esp32-1")
        self.assertEqual(attribution["destination_device_id"], "sensor-2")

    def test_uncertain_port_scan_receives_half_points_and_keeps_evidence(self):
        finding = _port_scan()
        finding.update(
            {
                "outcome_uncertain": True,
                "evidence_incomplete_reasons": ["SYN response was not observed"],
            }
        )

        result = self.assess(scans=[finding])
        signal = next(
            item for item in result["signals"]
            if item["signal"] == "possible_port_scan"
        )

        self.assertEqual(result["overall_score"], 15)
        self.assertEqual(result["assessment_status"], "partial")
        self.assertEqual(signal["findings"][0]["assigned_points"], 15)
        self.assertTrue(signal["findings"][0]["finding"]["outcome_uncertain"])
        self.assertEqual(
            signal["findings"][0]["finding"]["evidence_incomplete_reasons"],
            ["SYN response was not observed"],
        )
        self.assertEqual(len(result["evidence_references"]), 1)

    def test_uncertain_connection_attempt_receives_half_points(self):
        finding = _connection_attempt()
        finding.update(
            {
                "outcome_uncertain": True,
                "uncertainty_reasons": [
                    "Missing handshake response does not confirm failure"
                ],
            }
        )

        result = self.assess(attempts=[finding])
        signal = next(
            item for item in result["signals"]
            if item["signal"] == "possible_repeated_connection_attempts"
        )

        self.assertEqual(result["overall_score"], 15)
        self.assertEqual(result["assessment_status"], "partial")
        self.assertEqual(signal["findings"][0]["assigned_points"], 15)
        self.assertTrue(signal["findings"][0]["finding"]["outcome_uncertain"])
        self.assertEqual(
            signal["findings"][0]["finding"]["uncertainty_reasons"],
            ["Missing handshake response does not confirm failure"],
        )
        self.assertEqual(len(result["evidence_references"]), 1)

    def test_findings_without_packet_references_receive_half_points(self):
        finding = _port_scan()
        finding["supporting_packet_references"] = []

        result = self.assess(scans=[finding])
        signal = next(
            item for item in result["signals"]
            if item["signal"] == "possible_port_scan"
        )

        self.assertEqual(result["overall_score"], 15)
        self.assertEqual(signal["findings"][0]["assigned_points"], 15)
        self.assertEqual(result["evidence_references"], [])

    def test_disjoint_scan_and_attempt_evidence_scores_sixty(self):
        scan = _port_scan(_packet_reference(pkt_group_id=1, pkt_number=1))
        attempts = _connection_attempt(
            _packet_reference(pkt_group_id=2, pkt_number=2, destination_port=443)
        )
        result = self.assess(scans=[scan], attempts=[attempts])
        self.assertEqual(result["overall_score"], 60)
        self.assertEqual(result["risk_level"], "HIGH_RISK")
        self.assertEqual(
            result["evidence_correlation"]["cross_detector_overlap_status"],
            "disjoint",
        )

    def test_two_traffic_rules_and_scan_score_fifty(self):
        result = self.assess(
            _traffic_rules({"traffic_flood", "traffic_volume_spike"}),
            scans=[_port_scan()],
        )
        self.assertEqual(result["overall_score"], 50)
        self.assertEqual(result["risk_level"], "HIGH_RISK")

    def test_two_volume_rules_are_one_capped_family_award(self):
        result = self.assess(
            _traffic_rules({"traffic_flood", "traffic_volume_spike"})
        )
        self.assertEqual(result["overall_score"], 20)
        traffic = next(
            signal for signal in result["signals"]
            if signal["signal"] == "flow_traffic_anomaly_family"
        )
        self.assertEqual(traffic["assigned_points"], 20)
        self.assertEqual(traffic["maximum_points"], 20)

    def test_same_packet_in_both_detector_reports_is_counted_once(self):
        reference = _packet_reference(pkt_group_id=5, pkt_number=9)
        result = self.assess(
            scans=[_port_scan(reference)],
            attempts=[_connection_attempt(reference)],
        )
        self.assertEqual(result["overall_score"], 30)
        self.assertEqual(result["evidence_correlation"]["unique_packet_event_count"], 1)
        self.assertEqual(result["evidence_correlation"]["cross_detector_overlap_count"], 1)
        self.assertEqual(len(result["evidence_references"]), 1)
        self.assertCountEqual(
            result["evidence_references"][0]["detected_by"],
            [
                "POSSIBLE_PORT_SCAN",
                "POSSIBLE_REPEATED_CONNECTION_ATTEMPTS",
            ],
        )

    def test_partial_overlap_only_scores_new_packet_evidence(self):
        shared = _packet_reference(pkt_group_id=5, pkt_number=9)
        scan = _port_scan(shared)
        attempts = _connection_attempt(shared)
        attempts["supporting_evidence"].append(
            _packet_reference(pkt_group_id=5, pkt_number=10, destination_port=443)
        )
        result = self.assess(scans=[scan], attempts=[attempts])
        self.assertGreater(result["overall_score"], 30)
        self.assertLess(result["overall_score"], 60)
        self.assertEqual(result["evidence_correlation"]["cross_detector_overlap_count"], 1)

    def test_cross_capture_corroboration_is_bounded(self):
        scans = [
            _port_scan(
                _packet_reference(
                    capture_id=f"run-window-{index}",
                    pkt_group_id=index,
                    pkt_number=index,
                )
            )
            for index in range(1, 8)
        ]
        result = self.assess(scans=scans)
        corroboration = next(
            signal for signal in result["signals"]
            if signal["signal"] == "independent_capture_corroboration"
        )
        self.assertEqual(corroboration["assigned_points"], 10)
        self.assertLessEqual(result["overall_score"], 100)

    def test_same_packet_under_different_capture_ids_is_not_corroboration(self):
        reference = _packet_reference(
            capture_id="run-window-1",
            pkt_group_id=8,
            pkt_number=12,
        )
        repeated_reference = {
            **reference,
            "capture_id": "run-window-2",
        }

        result = self.assess(
            scans=[
                _port_scan(reference),
                _port_scan(repeated_reference),
            ]
        )

        self.assertEqual(result["overall_score"], 30)
        self.assertEqual(result["capture_ids"], ["run-window-1", "run-window-2"])
        self.assertEqual(result["evidence_correlation"]["unique_packet_event_count"], 1)
        self.assertEqual(len(result["evidence_references"]), 1)
        self.assertEqual(
            result["evidence_references"][0]["observed_capture_ids"],
            ["run-window-1", "run-window-2"],
        )
        self.assertNotIn(
            "independent_capture_corroboration",
            {signal["signal"] for signal in result["signals"]},
        )

    def test_scores_are_capped_at_one_hundred(self):
        scans = [
            _port_scan(
                _packet_reference(
                    capture_id=f"run-window-{index}",
                    pkt_group_id=index,
                    pkt_number=index,
                )
            )
            for index in range(1, 5)
        ]
        result = self.assess(
            _traffic_rules({"traffic_flood", "traffic_volume_spike"}),
            scans=scans,
            attempts=[
                _connection_attempt(
                    _packet_reference(
                        capture_id=f"attempt-window-{index}",
                        pkt_group_id=100 + index,
                        pkt_number=100 + index,
                        destination_port=443,
                    )
                )
                for index in range(1, 4)
            ],
        )
        self.assertEqual(result["overall_score"], 100)
        self.assertEqual(result["risk_level"], "HIGH_RISK")

    def test_all_risk_level_boundaries(self):
        expected = {
            0: "NORMAL",
            1: "LOW",
            19: "LOW",
            20: "SUSPICIOUS",
            49: "SUSPICIOUS",
            50: "HIGH_RISK",
            100: "HIGH_RISK",
        }
        for score, level in expected.items():
            with self.subTest(score=score):
                self.assertEqual(risk_level_for_score(score), level)

    def test_unverified_identity_never_receives_device_attribution_or_points(self):
        verified = self.assess(scans=[_port_scan(identity_status="verified")])
        unverified = self.assess(
            scans=[_port_scan(identity_status="IDENTITY_UNVERIFIED")]
        )
        self.assertEqual(verified["overall_score"], unverified["overall_score"])
        attribution = next(
            signal for signal in unverified["signals"]
            if signal["signal"] == "possible_port_scan"
        )["findings"][0]["finding"]
        self.assertIsNone(attribution["source_device_id"])
        self.assertEqual(
            attribution["source_identity_status"],
            "IDENTITY_UNVERIFIED",
        )

    def test_verified_status_without_device_id_is_not_attributed(self):
        finding = _port_scan()
        finding["source_device_id"] = None
        result = self.assess(scans=[finding])
        attribution = next(
            signal for signal in result["signals"]
            if signal["signal"] == "possible_port_scan"
        )["findings"][0]["finding"]
        self.assertIsNone(attribution["source_device_id"])
        self.assertEqual(
            attribution["source_identity_status"],
            "IDENTITY_UNVERIFIED",
        )

    def test_verified_status_without_mac_is_not_attributed(self):
        finding = _port_scan()
        finding["source_mac"] = None
        result = self.assess(scans=[finding])
        attribution = next(
            signal for signal in result["signals"]
            if signal["signal"] == "possible_port_scan"
        )["findings"][0]["finding"]
        self.assertIsNone(attribution["source_device_id"])
        self.assertEqual(
            attribution["source_identity_status"],
            "IDENTITY_UNVERIFIED",
        )

    def test_rate_anomaly_has_monitored_component_scope_without_device_attribution(self):
        result = self.assess(_traffic_rules({"traffic_flood"}))
        signal = next(
            item for item in result["signals"]
            if item["signal"] == "flow_traffic_anomaly_family"
        )
        self.assertIsNone(signal["source_device_id"])
        self.assertIsNone(signal["source_mac"])
        self.assertEqual(signal["source_identity_status"], "UNATTRIBUTED")
        self.assertEqual(signal["scope"], "monitored_component")

    def test_missing_packet_ids_are_reported_and_do_not_claim_independence(self):
        scan_ref = _packet_reference()
        attempt_ref = _packet_reference(destination_port=443)
        del scan_ref["pkt_number"]
        del attempt_ref["pkt_group_id"]
        result = self.assess(
            scans=[_port_scan(scan_ref)],
            attempts=[_connection_attempt(attempt_ref)],
        )
        self.assertEqual(result["overall_score"], 15)
        self.assertEqual(
            result["evidence_correlation"]["cross_detector_overlap_status"],
            "uncertain",
        )
        self.assertGreater(result["evidence_correlation"]["uncertain_reference_count"], 0)
        self.assertTrue(result["missing_or_uncertain_evidence"])

    def test_skipped_and_unevaluated_inputs_are_visible(self):
        result = assess_risk(
            [
                {
                    "suspicious": False,
                    "rule_name": "traffic_flood",
                    "measured_value": None,
                    "threshold": 100,
                    "explanation": "counter reset",
                }
            ],
            _scan_report([], skipped_record_count=2, skipped_reasons={"invalid_timestamp": 2}),
            _attempt_report(),
        )
        self.assertEqual(result["assessment_status"], "unevaluated")
        self.assertIn("traffic_volume_spike", " ".join(result["missing_or_uncertain_evidence"]))
        self.assertIn("invalid_timestamp", " ".join(result["missing_or_uncertain_evidence"]))
        self.assertEqual(
            result["detector_diagnostics"]["port_scan"]["skipped_record_count"],
            2,
        )

    def test_detector_dedup_uncertainty_is_reported(self):
        result = assess_risk(
            _traffic_rules(),
            _scan_report(),
            _attempt_report(deduplication_uncertain_record_count=3),
        )
        self.assertEqual(
            result["detector_diagnostics"]["connection_attempts"][
                "deduplication_uncertain_record_count"
            ],
            3,
        )
        self.assertIn(
            "uncertain deduplication",
            " ".join(result["missing_or_uncertain_evidence"]),
        )

    def test_uncertainty_only_detector_report_is_not_normal(self):
        result = assess_risk(
            _traffic_rules(),
            _scan_report(
                uncertain_record_count=4,
                uncertainty_reasons={"TCP flags missing": 4},
            ),
            _attempt_report(),
        )

        self.assertEqual(result["assessment_status"], "unevaluated")
        self.assertIsNone(result["overall_score"])
        self.assertIsNone(result["risk_level"])
        scan_signal = next(
            signal for signal in result["unevaluated_signals"]
            if signal["signal"] == "possible_port_scan"
        )
        self.assertEqual(scan_signal["status"], "unevaluated")
        self.assertIn(
            "TCP flags missing",
            " ".join(scan_signal["reasons"]),
        )
        self.assertIn("required inputs were incomplete", result["score_explanation"])

    def test_incomplete_observation_is_unevaluated(self):
        result = assess_risk(
            _traffic_rules(),
            _scan_report(),
            _attempt_report(
                observation_complete=False,
                uncertain_connection_count=3,
                observation_incomplete_connection_count=3,
                uncertainty_reasons=[
                    "Evidence retention removed earlier records"
                ],
            ),
        )

        self.assertEqual(result["assessment_status"], "unevaluated")
        self.assertIsNone(result["overall_score"])
        attempt_signal = next(
            signal for signal in result["unevaluated_signals"]
            if signal["signal"] == "possible_repeated_connection_attempts"
        )
        self.assertEqual(attempt_signal["status"], "unevaluated")
        self.assertIn(
            "observation is incomplete",
            " ".join(attempt_signal["reasons"]),
        )

    def test_all_inputs_unavailable_are_unevaluated_not_normal(self):
        result = assess_risk(None, None, None)
        self.assertEqual(result["assessment_status"], "unevaluated")
        self.assertIsNone(result["overall_score"])
        self.assertIsNone(result["risk_level"])

    def test_invalid_inputs_raise_instead_of_returning_normal(self):
        with self.assertRaises(RiskAssessmentInputError):
            assess_risk({}, _scan_report(), _attempt_report())
        with self.assertRaises(RiskAssessmentInputError):
            assess_risk(
                _traffic_rules(),
                _scan_report([{"classification": "UNKNOWN"}]),
                _attempt_report(),
            )
        with self.assertRaises(ValueError):
            risk_level_for_score(101)

    def test_detector_reports_preserve_capture_ids_and_packet_evidence(self):
        reference = _packet_reference(capture_id="run-7-window-3")
        result = self.assess(
            scans=[_port_scan(reference)],
            attempts=[
                _connection_attempt(
                    _packet_reference(
                        capture_id="run-7-window-4",
                        pkt_group_id=7,
                        pkt_number=4,
                        destination_port=443,
                    )
                )
            ],
        )
        self.assertEqual(result["capture_ids"], ["run-7-window-3", "run-7-window-4"])
        self.assertEqual(len(result["evidence_references"]), 2)
        self.assertTrue(
            all(item["correlation_status"] == "identified"
                for item in result["evidence_references"])
        )


if __name__ == "__main__":
    unittest.main()
