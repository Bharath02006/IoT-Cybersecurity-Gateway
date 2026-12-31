"""Tests for passive repeated TCP connection-attempt indicators."""

from datetime import datetime, timedelta, timezone
import unittest

from gateway.connection_attempts import detect_connection_attempts
from gateway.traffic_policy import IDENTITY_UNVERIFIED


START = datetime(2026, 11, 12, tzinfo=timezone.utc)
ESP32_MAC = "02:45:53:50:31:01"


def packet(index, **overrides):
    record = {
        "timestamp": (START + timedelta(milliseconds=index)).isoformat(),
        "transport": "TCP",
        "source_ip": "192.0.2.10",
        "source_mac": "02:00:00:00:00:10",
        "source_port": 50000 + index,
        "destination_ip": "198.51.100.20",
        "destination_port": 443,
        "tcp_flags": ["SYN"],
        "pkt_group_id": index + 1,
        "pkt_number": index + 1,
        "appearance": 0,
        "component_id": 1,
        "edge": 1,
    }
    record.update(overrides)
    return record


def verified_packet(index, **overrides):
    record = packet(
        index,
        source_ip="192.0.2.112",
        source_mac=ESP32_MAC,
    )
    record["classification"] = {
        "source_identity": {
            "status": "verified",
            "device_id": "ESP32-1",
            "mac_address": ESP32_MAC,
        }
    }
    record.update(overrides)
    return record


class ConnectionAttemptDetectionTests(unittest.TestCase):
    def test_deduplicates_scapy_event_id_without_pktmon_packet_ids(self):
        record = packet(
            1,
            pkt_group_id=None,
            pkt_number=None,
            event_id=41,
            capture_source="scapy_npcap_ethernet2",
            timestamp_source="scapy",
            capture_id="run-window-0",
        )

        report = detect_connection_attempts([record, dict(record)], return_report=True)

        self.assertEqual(report["deduplicated_record_count"], 1)
        self.assertEqual(report["deduplication_uncertain_record_count"], 0)

    def test_only_initial_syn_packets_are_counted(self):
        records = [packet(index) for index in range(11)]
        records.extend(
            (
                packet(11, tcp_flags=["SYN", "ACK"]),
                packet(12, tcp_flags=["RST"]),
                packet(13, transport="UDP", tcp_flags=None),
            )
        )

        report = detect_connection_attempts(records, return_report=True)

        self.assertEqual(len(report["findings"]), 1)
        self.assertEqual(report["findings"][0]["attempt_count"], 11)
        self.assertEqual(report["ignored_record_count"], 2)
        self.assertEqual(
            report["ignored_reasons"],
            {"non_tcp_record": 1, "reset_packet": 1},
        )

    def test_repeated_pktmon_appearances_are_deduplicated_by_ids_and_tuple(self):
        records = [packet(index) for index in range(10)]
        repeated_appearance = packet(
            10,
            pkt_group_id=1,
            pkt_number=1,
            source_port=50000,
            appearance=1,
            component_id=2,
            edge=3,
        )
        records.append(repeated_appearance)

        report = detect_connection_attempts(
            records,
            attempt_threshold=10,
            return_report=True,
        )

        self.assertEqual(report["deduplicated_record_count"], 1)
        self.assertEqual(report["findings"], [])

    def test_genuine_retries_with_distinct_identifiers_are_counted(self):
        records = [
            packet(index, source_port=50000 + index)
            for index in range(11)
        ]

        finding = detect_connection_attempts(records)[0]

        self.assertEqual(finding["attempt_count"], 11)
        self.assertEqual(
            {item["source_port"] for item in finding["supporting_evidence"]},
            set(range(50000, 50011)),
        )
        self.assertEqual(
            {item["pkt_group_id"] for item in finding["supporting_evidence"]},
            set(range(1, 12)),
        )

    def test_completed_tcp_handshake_is_not_an_unanswered_attempt(self):
        records = [
            packet(0, source_port=51000, tcp_flags=["SYN"]),
            packet(
                1,
                source_ip="198.51.100.20",
                source_mac="02:00:00:00:00:20",
                source_port=443,
                destination_ip="192.0.2.10",
                destination_mac="02:00:00:00:00:10",
                destination_port=51000,
                tcp_flags=["SYN", "ACK"],
            ),
            packet(2, source_port=51000, tcp_flags=["ACK"]),
        ]

        report = detect_connection_attempts(records, return_report=True)

        self.assertEqual(report["findings"], [])
        self.assertEqual(report["successful_connection_count"], 1)
        self.assertEqual(report["unanswered_connection_count"], 0)
        self.assertEqual(report["uncertain_connection_count"], 0)

    def test_successful_repeated_esp32_telemetry_connections_are_not_flagged(self):
        records = []
        for index in range(11):
            source_port = 40000 + index
            syn_index = index * 3
            records.extend(
                (
                    packet(
                        syn_index,
                        source_ip="192.0.2.112",
                        source_mac=ESP32_MAC,
                        source_port=source_port,
                        destination_ip="192.0.2.1",
                        destination_port=5000,
                        tcp_flags=["SYN"],
                    ),
                    packet(
                        syn_index + 1,
                        source_ip="192.0.2.1",
                        source_mac="02:00:00:00:00:01",
                        source_port=5000,
                        destination_ip="192.0.2.112",
                        destination_mac=ESP32_MAC,
                        destination_port=source_port,
                        tcp_flags=["SYN", "ACK"],
                    ),
                    packet(
                        syn_index + 2,
                        source_ip="192.0.2.112",
                        source_mac=ESP32_MAC,
                        source_port=source_port,
                        destination_ip="192.0.2.1",
                        destination_port=5000,
                        tcp_flags=["ACK"],
                    ),
                )
            )

        report = detect_connection_attempts(records, return_report=True)

        self.assertEqual(report["findings"], [])
        self.assertEqual(report["successful_connection_count"], 11)

    def test_retransmitted_syn_for_one_connection_counts_once(self):
        records = [
            packet(
                index,
                source_port=51000,
                pkt_group_id=index + 1,
                pkt_number=index + 1,
            )
            for index in range(11)
        ]

        report = detect_connection_attempts(records, return_report=True)

        self.assertEqual(report["findings"], [])
        self.assertEqual(report["unanswered_connection_count"], 1)
        self.assertEqual(report["uncertain_connection_count"], 1)

    def test_same_tuple_syn_after_detection_window_is_still_one_connection(self):
        records = [
            packet(0, source_port=51000),
            packet(
                1,
                source_port=51000,
                timestamp=(START + timedelta(seconds=90)).isoformat(),
            ),
        ]

        report = detect_connection_attempts(records, return_report=True)

        self.assertEqual(report["unanswered_connection_count"], 1)
        self.assertEqual(report["findings"], [])
        self.assertTrue(
            any("source-port reuse" in reason
                for reason in report["uncertainty_reasons"])
        )

    def test_more_than_ten_distinct_unanswered_connections_are_reported(self):
        records = [
            packet(index, source_port=51000 + index)
            for index in range(11)
        ]

        report = detect_connection_attempts(records, return_report=True)
        finding = report["findings"][0]

        self.assertEqual(finding["attempt_count"], 11)
        self.assertEqual(finding["unanswered_attempt_count"], 11)
        self.assertEqual(finding["failed_connection_confirmed"], False)
        self.assertTrue(finding["outcome_uncertain"])
        self.assertEqual(
            finding["retransmitted_syn_observation_count"],
            0,
        )

    def test_syn_without_syn_ack_is_reported_as_uncertain_not_confirmed_failure(self):
        report = detect_connection_attempts(
            [packet(0, source_port=51000)],
            return_report=True,
        )

        self.assertEqual(report["unanswered_connection_count"], 1)
        self.assertEqual(report["uncertain_connection_count"], 1)
        self.assertTrue(
            any("failure is not confirmed" in reason
                for reason in report["uncertainty_reasons"])
        )

    def test_syn_ack_without_final_ack_is_incomplete_not_unanswered(self):
        records = [
            packet(0, source_port=51000, tcp_flags=["SYN"]),
            packet(
                1,
                source_ip="198.51.100.20",
                source_port=443,
                destination_ip="192.0.2.10",
                destination_port=51000,
                tcp_flags=["SYN", "ACK"],
            ),
        ]

        report = detect_connection_attempts(records, return_report=True)

        self.assertEqual(report["unanswered_connection_count"], 0)
        self.assertEqual(report["handshake_incomplete_connection_count"], 1)
        self.assertEqual(report["findings"], [])
        self.assertTrue(
            any("final ACK" in reason for reason in report["uncertainty_reasons"])
        )

    def test_ack_without_syn_ack_is_reported_as_incomplete(self):
        records = [
            packet(0, source_port=51000, tcp_flags=["SYN"]),
            packet(1, source_port=51000, tcp_flags=["ACK"]),
        ]

        report = detect_connection_attempts(records, return_report=True)

        self.assertEqual(report["unanswered_connection_count"], 0)
        self.assertEqual(report["handshake_incomplete_connection_count"], 1)
        self.assertTrue(
            any("no matching SYN-ACK" in reason
                for reason in report["uncertainty_reasons"])
        )

    def test_incomplete_observation_window_does_not_count_pending_connections(self):
        records = [
            packet(index, source_port=51000 + index)
            for index in range(11)
        ]

        report = detect_connection_attempts(
            records,
            observation_complete=False,
            return_report=True,
        )

        self.assertEqual(report["findings"], [])
        self.assertEqual(report["observation_incomplete_connection_count"], 11)
        self.assertEqual(report["uncertain_connection_count"], 11)
        self.assertFalse(report["observation_complete"])

    def test_missing_packet_identifiers_are_counted_and_marked_uncertain(self):
        records = [
            packet(index, pkt_group_id=None, pkt_number=None)
            for index in range(11)
        ]

        report = detect_connection_attempts(records, return_report=True)

        self.assertEqual(report["deduplication_uncertain_record_count"], 11)
        finding = report["findings"][0]
        self.assertEqual(finding["attempt_count"], 11)
        self.assertTrue(finding["deduplication_uncertain"])
        self.assertEqual(finding["deduplication_uncertain_record_count"], 11)
        self.assertTrue(
            all(item["deduplication_uncertain"] for item in finding["supporting_evidence"])
        )

    def test_same_identifiers_in_different_capture_scopes_are_not_deduplicated(self):
        records = [
            packet(0, pkt_group_id=7, pkt_number=3, capture_id="capture-a"),
            packet(1, pkt_group_id=7, pkt_number=3, capture_id="capture-b"),
        ]

        report = detect_connection_attempts(
            records,
            attempt_threshold=1,
            return_report=True,
        )

        self.assertEqual(report["deduplicated_record_count"], 0)
        self.assertEqual(report["findings"][0]["attempt_count"], 2)

    def test_findings_include_all_capture_ids_and_timestamp_boundaries(self):
        records = [
            packet(
                0,
                capture_id="capture-a",
                pkt_group_id=7,
                pkt_number=3,
            ),
            packet(
                1,
                capture_id="capture-b",
                pkt_group_id=7,
                pkt_number=3,
                source_port=50001,
            ),
        ]

        finding = detect_connection_attempts(
            records,
            attempt_threshold=1,
        )[0]

        self.assertEqual(finding["capture_ids"], ["capture-a", "capture-b"])
        self.assertEqual(
            finding["time_window"]["start_timestamp"],
            records[0]["timestamp"],
        )
        self.assertEqual(
            finding["time_window"]["end_timestamp"],
            records[1]["timestamp"],
        )
        self.assertEqual(
            [item["capture_id"] for item in finding["supporting_evidence"]],
            ["capture-a", "capture-b"],
        )

    def test_destination_identity_is_attributed_only_when_mac_matches(self):
        destination_mac = "02:00:00:00:00:01"
        verified_destination = {
            "destination_identity": {
                "status": "verified",
                "device_id": "laptop-ethernet",
                "mac_address": "02-00-00-00-00-01",
            }
        }
        verified_records = [
            packet(
                index,
                destination_mac=destination_mac,
                classification=verified_destination,
            )
            for index in range(11)
        ]
        verified = detect_connection_attempts(verified_records)[0]
        self.assertEqual(verified["destination_mac"], destination_mac)
        self.assertEqual(verified["destination_identity_status"], "verified")
        self.assertEqual(verified["destination_device_id"], "laptop-ethernet")

        conflicting_records = [
            packet(
                index,
                destination_mac="02:00:00:00:00:99",
                classification=verified_destination,
            )
            for index in range(11)
        ]
        conflicting = detect_connection_attempts(conflicting_records)[0]
        self.assertEqual(
            conflicting["destination_identity_status"],
            IDENTITY_UNVERIFIED,
        )
        self.assertIsNone(conflicting["destination_device_id"])
        self.assertTrue(
            any("conflicts" in reason for reason in conflicting["destination_identity_reasons"])
        )

    def test_missing_mac_and_packet_ids_are_explicitly_uncertain(self):
        records = [
            packet(
                index,
                source_mac=None,
                destination_mac=None,
                pkt_group_id=None,
                pkt_number=None,
            )
            for index in range(11)
        ]

        finding = detect_connection_attempts(records)[0]

        self.assertIsNone(finding["source_mac"])
        self.assertIsNone(finding["destination_mac"])
        self.assertEqual(finding["source_identity_status"], IDENTITY_UNVERIFIED)
        self.assertEqual(finding["destination_identity_status"], IDENTITY_UNVERIFIED)
        self.assertTrue(finding["deduplication_uncertain"])
        self.assertTrue(finding["deduplication_uncertainty_reasons"])
        self.assertTrue(
            any(
                "MAC address is missing" in reason
                for reason in finding["evidence_incomplete_reasons"]
            )
        )
        self.assertTrue(
            all(
                item["pkt_group_id"] is None
                and item["pkt_number"] is None
                for item in finding["supporting_evidence"]
            )
        )

    def test_reused_identifiers_with_conflicting_tuple_are_not_deduplicated(self):
        records = [
            packet(
                0,
                pkt_group_id=1,
                pkt_number=1,
            ),
            packet(
                1,
                pkt_group_id=1,
                pkt_number=1,
                source_port=50001,
            ),
        ]

        report = detect_connection_attempts(
            records,
            attempt_threshold=1,
            return_report=True,
        )

        self.assertEqual(report["deduplicated_record_count"], 0)
        self.assertEqual(report["findings"][0]["attempt_count"], 2)
        self.assertTrue(
            any(
                "different packet tuple" in reason
                for reason in report["findings"][0]["deduplication_uncertainty_reasons"]
            )
        )

    def test_source_mac_destination_ip_and_destination_port_define_groups(self):
        records = []
        records.extend(
            packet(index, source_mac="02:00:00:00:00:10")
            for index in range(6)
        )
        records.extend(
            packet(
                index + 6,
                source_mac="02:00:00:00:00:11",
            )
            for index in range(6)
        )
        records.extend(
            packet(
                index + 12,
                destination_port=8443,
            )
            for index in range(6)
        )
        records.extend(
            packet(
                index + 18,
                destination_ip="198.51.100.21",
            )
            for index in range(6)
        )
        records.extend(
            packet(
                index + 24,
                source_ip="192.0.2.11",
            )
            for index in range(6)
        )

        report = detect_connection_attempts(
            records,
            attempt_threshold=10,
            return_report=True,
        )

        self.assertEqual(report["findings"], [])

    def test_more_than_ten_attempts_triggers_default_indicator(self):
        records = [packet(index) for index in range(10)]
        self.assertEqual(detect_connection_attempts(records), [])

        finding = detect_connection_attempts(records + [packet(10)])[0]

        self.assertEqual(
            finding["classification"],
            "POSSIBLE_REPEATED_CONNECTION_ATTEMPTS",
        )
        self.assertEqual(finding["attempt_count"], 11)
        self.assertIn("not a confirmed attack", finding["explanation"])

    def test_configurable_threshold_is_strictly_exceeded(self):
        records = [packet(index) for index in range(3)]

        self.assertEqual(
            detect_connection_attempts(records, attempt_threshold=3),
            [],
        )
        self.assertEqual(
            detect_connection_attempts(records, attempt_threshold=2)[0][
                "attempt_count"
            ],
            3,
        )

    def test_exact_window_boundary_is_included_and_later_attempt_expires_oldest(self):
        at_boundary = [
            packet(index, timestamp=(START + timedelta(seconds=index * 6)).isoformat())
            for index in range(11)
        ]
        after_boundary = list(at_boundary)
        after_boundary[-1] = packet(
            10,
            timestamp=(START + timedelta(seconds=60, microseconds=1)).isoformat(),
        )

        boundary_report = detect_connection_attempts(
            at_boundary,
            return_report=True,
        )
        expired_report = detect_connection_attempts(
            after_boundary,
            return_report=True,
        )

        self.assertEqual(boundary_report["findings"][0]["attempt_count"], 11)
        self.assertEqual(expired_report["findings"], [])

    def test_fractional_pktmon_times_roll_over_midnight(self):
        timestamps = (
            "23:59:59.500000000",
            "23:59:59.600000000",
            "23:59:59.700000000",
            "23:59:59.800000000",
            "23:59:59.900000000",
            "00:00:00.000000000",
            "00:00:00.100000000",
            "00:00:00.200000000",
            "00:00:00.300000000",
            "00:00:00.400000000",
            "00:00:00.500000000",
        )
        records = [
            packet(index, timestamp=timestamp)
            for index, timestamp in enumerate(timestamps)
        ]

        report = detect_connection_attempts(
            records,
            time_window_seconds=1,
            return_report=True,
        )

        finding = report["findings"][0]
        self.assertEqual(finding["attempt_count"], 11)
        self.assertEqual(
            finding["supporting_evidence"][0]["timestamp"],
            "23:59:59.500000000",
        )
        self.assertAlmostEqual(
            finding["time_window"]["end_elapsed_seconds"],
            1.0,
        )

    def test_invalid_timestamps_are_reported_and_do_not_contribute(self):
        records = [packet(index) for index in range(11)]
        records.append(packet(11, timestamp="not-a-timestamp"))

        report = detect_connection_attempts(records, return_report=True)

        self.assertEqual(report["skipped_record_count"], 1)
        self.assertEqual(report["skipped_reasons"], {"invalid_timestamp": 1})
        self.assertEqual(report["findings"][0]["attempt_count"], 11)

    def test_fallback_timestamps_are_skipped_without_discarding_pktmon_times(self):
        records = [
            packet(
                index,
                timestamp=f"12:00:00.{index:09d}",
                timestamp_source="pktmon",
            )
            for index in range(11)
        ]
        records.append(
            packet(
                11,
                timestamp="2026-11-12T12:00:01+00:00",
                timestamp_source="fallback",
            )
        )

        report = detect_connection_attempts(records, return_report=True)

        self.assertEqual(report["skipped_record_count"], 1)
        self.assertEqual(report["skipped_reasons"], {"fallback_timestamp": 1})
        self.assertEqual(report["findings"][0]["attempt_count"], 11)

    def test_mixed_native_timestamp_bases_are_reported_not_combined(self):
        records = [
            packet(
                index,
                timestamp=f"12:00:00.{index:09d}",
                timestamp_source="pktmon",
            )
            for index in range(10)
        ]
        records.append(
            packet(
                10,
                timestamp="2026-11-12T12:00:00+00:00",
                timestamp_source="pktmon",
            )
        )

        report = detect_connection_attempts(records, return_report=True)

        self.assertEqual(report["skipped_record_count"], 11)
        self.assertEqual(
            report["skipped_reasons"],
            {"mixed_timestamp_basis": 11},
        )
        self.assertEqual(report["findings"], [])

    def test_malformed_records_are_reported(self):
        report = detect_connection_attempts(
            [
                packet(0, source_ip="not-an-ip"),
                packet(1, source_mac="not-a-mac"),
                None,
            ],
            return_report=True,
        )

        self.assertEqual(report["skipped_record_count"], 3)
        self.assertEqual(
            report["skipped_reasons"],
            {
                "malformed_record": 1,
                "malformed_source_ip": 1,
                "malformed_source_mac": 1,
            },
        )
        self.assertEqual(report["findings"], [])

    def test_only_consistent_verified_source_identity_is_attributed(self):
        verified = [
            verified_packet(index)
            for index in range(11)
        ]
        finding = detect_connection_attempts(verified)[0]
        self.assertEqual(finding["source_identity_status"], "verified")
        self.assertEqual(finding["source_device_id"], "ESP32-1")
        self.assertEqual(finding["source_mac"], ESP32_MAC)

        unverified = list(verified)
        unverified[-1] = packet(
            10,
            source_ip="192.0.2.112",
            source_mac=ESP32_MAC,
        )
        unverified_finding = detect_connection_attempts(unverified)[0]
        self.assertEqual(
            unverified_finding["source_identity_status"],
            IDENTITY_UNVERIFIED,
        )
        self.assertIsNone(unverified_finding["source_device_id"])

    def test_verified_identity_must_match_packet_source_mac(self):
        records = [
            verified_packet(
                index,
                classification={
                    "source_identity": {
                        "status": "verified",
                        "device_id": "ESP32-1",
                        "mac_address": "02:00:00:00:00:99",
                    }
                },
            )
            for index in range(11)
        ]

        finding = detect_connection_attempts(records)[0]

        self.assertEqual(finding["source_identity_status"], IDENTITY_UNVERIFIED)
        self.assertIsNone(finding["source_device_id"])

    def test_finding_contains_time_window_and_attempt_evidence(self):
        finding = detect_connection_attempts(
            [packet(index) for index in range(11)]
        )[0]

        self.assertEqual(finding["source_ip"], "192.0.2.10")
        self.assertEqual(finding["source_mac"], "02:00:00:00:00:10")
        self.assertEqual(finding["destination_ip"], "198.51.100.20")
        self.assertEqual(finding["destination_port"], 443)
        self.assertEqual(finding["protocol"], "TCP")
        self.assertEqual(finding["time_window"]["duration_seconds"], 60.0)
        self.assertEqual(
            finding["time_window"]["start_timestamp"],
            packet(0)["timestamp"],
        )
        self.assertEqual(
            finding["time_window"]["end_timestamp"],
            packet(10)["timestamp"],
        )
        self.assertEqual(len(finding["supporting_evidence"]), 11)
        self.assertEqual(
            finding["supporting_evidence"][0]["tcp_flags"],
            ["SYN"],
        )
        self.assertEqual(
            finding["supporting_evidence"][0]["packet_tuple"]["destination_port"],
            443,
        )
        self.assertIn("capture_id", finding["supporting_evidence"][0])


if __name__ == "__main__":
    unittest.main()
