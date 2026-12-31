"""Tests for port-scan indicators using observed packet records only."""

from datetime import datetime, timedelta, timezone
import unittest

from gateway.port_scan import detect_port_scans
from gateway.traffic_policy import IDENTITY_UNVERIFIED


START = datetime(2026, 11, 12, tzinfo=timezone.utc)


def packet(
    second,
    destination_port,
    *,
    source_ip="192.0.2.10",
    destination_ip="198.51.100.20",
    transport="TCP",
    **extra,
):
    record = {
        "timestamp": (START + timedelta(seconds=second)).isoformat(),
        "transport": transport,
        "source_ip": source_ip,
        "source_port": 50000,
        "destination_ip": destination_ip,
        "destination_port": destination_port,
    }
    if transport.upper() == "TCP":
        record["tcp_flags"] = ["SYN"]
    record.update(extra)
    return record


def tcp_handshake(index, destination_port):
    source_ip = "192.0.2.10"
    destination_ip = "198.51.100.20"
    source_port = 51000 + index
    packet_id = index * 3
    timestamp = index * 0.1
    return [
        packet(
            timestamp,
            destination_port,
            source_port=source_port,
            pkt_group_id=packet_id,
            pkt_number=packet_id,
            capture_id="capture-1",
            tcp_flags=["SYN"],
        ),
        packet(
            timestamp + 0.01,
            source_port,
            source_ip=destination_ip,
            destination_ip=source_ip,
            source_port=destination_port,
            pkt_group_id=packet_id + 1,
            pkt_number=packet_id + 1,
            capture_id="capture-1",
            tcp_flags=["SYN", "ACK"],
        ),
        packet(
            timestamp + 0.02,
            destination_port,
            source_port=source_port,
            pkt_group_id=packet_id + 2,
            pkt_number=packet_id + 2,
            capture_id="capture-1",
            tcp_flags=["ACK"],
        ),
    ]


class PortScanDetectionTests(unittest.TestCase):
    def test_deduplicates_scapy_event_id_without_pktmon_packet_ids(self):
        record = packet(
            0,
            443,
            capture_source="scapy_npcap_ethernet2",
            event_id=71,
            timestamp_source="scapy",
            capture_id="run-window-0",
        )

        report = detect_port_scans([record, dict(record)], return_report=True)

        self.assertEqual(report["deduplicated_record_count"], 1)

    def test_normal_traffic_to_one_port_is_not_a_scan(self):
        records = [packet(second, 443) for second in range(5)]

        self.assertEqual(
            detect_port_scans(
                records,
                time_window_seconds=10,
                unique_port_threshold=1,
            ),
            [],
        )

    def test_repeated_packets_to_same_port_are_not_a_scan(self):
        records = [packet(second, 22) for second in range(6)]

        self.assertEqual(
            detect_port_scans(
                records,
                time_window_seconds=10,
                unique_port_threshold=2,
            ),
            [],
        )

    def test_multiple_unique_ports_from_one_source_report_structured_finding(self):
        records = [packet(second, port) for second, port in enumerate((22, 80, 443))]

        findings = detect_port_scans(
            records,
            time_window_seconds=10,
            unique_port_threshold=2,
        )

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["classification"], "POSSIBLE_PORT_SCAN")
        self.assertEqual(findings[0]["source_ip"], "192.0.2.10")
        self.assertEqual(findings[0]["source_mac"], None)
        self.assertEqual(findings[0]["destination_ip"], "198.51.100.20")
        self.assertEqual(findings[0]["destination_identity_status"], IDENTITY_UNVERIFIED)
        self.assertEqual(findings[0]["unique_port_count"], 3)
        self.assertEqual(findings[0]["observed_ports"], [22, 80, 443])
        self.assertEqual(findings[0]["source_identity_status"], IDENTITY_UNVERIFIED)
        self.assertIsNone(findings[0]["source_device_id"])
        self.assertIn("possible port scan", findings[0]["explanation"])
        self.assertEqual(len(findings[0]["supporting_packet_references"]), 3)

    def test_port_counts_are_kept_separate_for_source_ips(self):
        records = [
            packet(0, 80, source_ip="192.0.2.10"),
            packet(1, 443, source_ip="192.0.2.10"),
            packet(2, 53, source_ip="192.0.2.11"),
        ]

        findings = detect_port_scans(
            records,
            time_window_seconds=10,
            unique_port_threshold=1,
        )

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["source_ip"], "192.0.2.10")
        self.assertEqual(findings[0]["observed_ports"], [80, 443])

    def test_expired_ports_do_not_contribute_to_the_sliding_window(self):
        records = [
            packet(0, 80),
            packet(11, 443),
            packet(12, 8080),
        ]

        findings = detect_port_scans(
            records,
            time_window_seconds=10,
            unique_port_threshold=1,
        )

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["observed_ports"], [443, 8080])

    def test_tcp_and_udp_records_are_counted_separately(self):
        records = [
            packet(0, 80, transport="TCP"),
            packet(1, 53, transport="udp"),
            packet(2, 443, transport="TCP"),
        ]

        self.assertEqual(
            detect_port_scans(
                records,
                time_window_seconds=10,
                unique_port_threshold=2,
            ),
            [],
        )

    def test_successful_multi_port_tcp_connections_are_excluded(self):
        records = [
            record
            for index, port in enumerate(range(20000, 20011))
            for record in tcp_handshake(index, port)
        ]

        self.assertEqual(detect_port_scans(records), [])

    def test_unanswered_syn_attempts_are_possible_not_confirmed_scans(self):
        records = [
            packet(
                index,
                20000 + index,
                source_port=51000 + index,
                pkt_group_id=index,
                pkt_number=index,
                capture_id="capture-1",
            )
            for index in range(11)
        ]

        findings = detect_port_scans(records)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["unique_port_count"], 11)
        self.assertTrue(findings[0]["outcome_uncertain"])
        self.assertEqual(
            {
                ref["connection_outcome"]
                for ref in findings[0]["supporting_packet_references"]
            },
            {"unanswered_syn"},
        )
        self.assertTrue(
            any(
                "does not confirm connection failure" in reason
                for reason in findings[0]["evidence_incomplete_reasons"]
            )
        )
        self.assertNotIn("failed_connection_confirmed", findings[0])

    def test_refused_connections_are_possible_scan_indicators(self):
        records = []
        for index, destination_port in enumerate(range(20000, 20011)):
            source_port = 51000 + index
            packet_id = index * 2
            records.extend(
                [
                    packet(
                        index * 0.1,
                        destination_port,
                        source_port=source_port,
                        pkt_group_id=packet_id,
                        pkt_number=packet_id,
                        capture_id="capture-1",
                        tcp_flags=["SYN"],
                    ),
                    packet(
                        index * 0.1 + 0.01,
                        source_port,
                        source_ip="198.51.100.20",
                        destination_ip="192.0.2.10",
                        source_port=destination_port,
                        pkt_group_id=packet_id + 1,
                        pkt_number=packet_id + 1,
                        capture_id="capture-1",
                        tcp_flags=["RST", "ACK"],
                    ),
                ]
            )

        findings = detect_port_scans(records)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["unique_port_count"], 11)
        self.assertFalse(findings[0]["outcome_uncertain"])
        self.assertEqual(
            {
                ref["connection_outcome"]
                for ref in findings[0]["supporting_packet_references"]
            },
            {"refused_connection"},
        )
        self.assertEqual(len(findings[0]["outcome_evidence_references"]), 11)
        self.assertIn("possible port scan", findings[0]["explanation"])

    def test_duplicate_snapshot_deduplication_preserves_distinct_connections(self):
        records = [
            packet(
                index * 0.1,
                20000 + index,
                source_port=51000 + index,
                pkt_group_id=index,
                pkt_number=index,
                capture_id="capture-1",
            )
            for index in range(11)
        ]
        duplicate = {
            **records[0],
            "capture_id": "capture-2",
            "appearance": 1,
        }
        records.insert(1, duplicate)

        report = detect_port_scans(records, return_report=True)

        self.assertEqual(report["deduplicated_record_count"], 1)
        self.assertEqual(len(report["findings"]), 1)
        self.assertEqual(report["findings"][0]["unique_port_count"], 11)
        self.assertEqual(
            len(report["findings"][0]["supporting_packet_references"]),
            11,
        )

    def test_missing_tcp_flags_are_reported_uncertain_and_not_counted(self):
        records = [
            packet(
                index,
                20000 + index,
                source_port=51000 + index,
                tcp_flags=None if index < 10 else [],
                pkt_group_id=index,
                pkt_number=index,
                capture_id="capture-1",
            )
            for index in range(11)
        ]

        report = detect_port_scans(records, return_report=True)

        self.assertEqual(report["findings"], [])
        self.assertEqual(report["uncertain_record_count"], 11)
        self.assertEqual(
            report["uncertainty_reasons"][
                "TCP flags are missing; connection outcome is uncertain"
            ],
            10,
        )
        self.assertEqual(
            report["uncertainty_reasons"][
                "TCP flags are empty; connection outcome is uncertain"
            ],
            1,
        )
        with self.assertWarnsRegex(RuntimeWarning, "are uncertain"):
            self.assertEqual(detect_port_scans(records), [])

    def test_syn_ack_without_final_ack_is_uncertain_not_confirmed_failure(self):
        records = [
            record
            for index, port in enumerate(range(20000, 20011))
            for record in tcp_handshake(index, port)[:2]
        ]

        findings = detect_port_scans(records)

        self.assertEqual(len(findings), 1)
        self.assertTrue(findings[0]["outcome_uncertain"])
        self.assertEqual(
            {
                ref["connection_outcome"]
                for ref in findings[0]["supporting_packet_references"]
            },
            {"incomplete_handshake"},
        )
        self.assertTrue(
            any(
                "handshake outcome is uncertain" in reason
                for reason in findings[0]["evidence_incomplete_reasons"]
            )
        )

    def test_udp_multi_port_scan_is_detected_without_tcp_handshake_analysis(self):
        records = [
            packet(index, 20000 + index, transport="UDP")
            for index in range(11)
        ]

        findings = detect_port_scans(records)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["protocol"], "UDP")
        self.assertEqual(findings[0]["unique_port_count"], 11)

    def test_malformed_records_are_reported_and_ignored(self):
        records = [
            packet(0, 80),
            packet(1, 443),
            None,
            {},
            {**packet(2, 22), "timestamp": "not-a-timestamp"},
            {**packet(2, 22), "source_ip": "not-an-ip"},
            {**packet(2, 22), "source_port": "not-a-port"},
            {**packet(2, 22), "destination_port": 70000},
            {**packet(2, 22), "transport": "ICMP"},
        ]

        with self.assertWarnsRegex(RuntimeWarning, "skipped 7 record\\(s\\)"):
            findings = detect_port_scans(
                records,
                time_window_seconds=10,
                unique_port_threshold=1,
            )

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["observed_ports"], [80, 443])

    def test_invalid_and_missing_timestamps_are_reported(self):
        records = [
            packet(0, 80),
            packet(1, 443),
            {**packet(2, 22), "timestamp": "not-a-timestamp"},
            {**packet(3, 22), "timestamp": None},
        ]

        report = detect_port_scans(
            records,
            time_window_seconds=10,
            unique_port_threshold=1,
            return_report=True,
        )

        self.assertEqual(report["skipped_record_count"], 2)
        self.assertEqual(
            report["skipped_reasons"],
            {"invalid_timestamp": 1, "missing_timestamp": 1},
        )
        self.assertEqual(report["findings"][0]["observed_ports"], [80, 443])

    def test_fallback_timestamp_is_skipped_without_mixing_native_pktmon_times(self):
        records = [
            {
                **packet(
                    index,
                    10000 + index,
                    timestamp=f"12:00:00.{index:09d}",
                    timestamp_source="pktmon",
                )
            }
            for index in range(11)
        ]
        records.append(
            packet(
                11,
                10011,
                timestamp="2026-11-12T12:00:01+00:00",
                timestamp_source="fallback",
            )
        )

        report = detect_port_scans(
            records,
            unique_port_threshold=10,
            return_report=True,
        )

        self.assertEqual(report["skipped_record_count"], 1)
        self.assertEqual(report["skipped_reasons"], {"fallback_timestamp": 1})
        self.assertEqual(len(report["findings"]), 1)
        self.assertEqual(report["findings"][0]["observed_ports"], list(range(10000, 10011)))

    def test_unknown_timestamp_source_is_reported_as_skipped(self):
        report = detect_port_scans(
            [
                packet(
                    0,
                    443,
                    timestamp_source="other",
                )
            ],
            return_report=True,
        )

        self.assertEqual(report["skipped_record_count"], 1)
        self.assertEqual(
            report["skipped_reasons"],
            {"invalid_timestamp_source": 1},
        )

    def test_pktmon_time_of_day_and_fractional_nanoseconds_are_supported(self):
        records = [
            {**packet(0, 80), "timestamp": "23:54:28.346352600"},
            {**packet(0, 443), "timestamp": "23:54:28.346352700"},
        ]

        findings = detect_port_scans(
            records,
            time_window_seconds=0.0000002,
            unique_port_threshold=1,
        )

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["observed_ports"], [80, 443])
        self.assertEqual(records[0]["timestamp"], "23:54:28.346352600")

    def test_fractional_precision_expires_ports_at_sub_microsecond_boundary(self):
        records = [
            {**packet(0, 80), "timestamp": "23:54:28.346352600"},
            {**packet(0, 443), "timestamp": "23:54:28.346352900"},
        ]

        findings = detect_port_scans(
            records,
            time_window_seconds=0.0000002,
            unique_port_threshold=1,
        )

        self.assertEqual(findings, [])

    def test_pktmon_time_of_day_rolls_over_midnight(self):
        records = [
            {**packet(0, 80), "timestamp": "23:59:59.900000000"},
            {**packet(0, 443), "timestamp": "00:00:00.100000000"},
        ]

        findings = detect_port_scans(
            records,
            time_window_seconds=0.3,
            unique_port_threshold=1,
        )

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["observed_ports"], [80, 443])
        report = detect_port_scans(
            records,
            time_window_seconds=0.3,
            unique_port_threshold=1,
            return_report=True,
        )
        self.assertEqual(report["skipped_record_count"], 0)

    def test_finding_attributes_only_consistent_verified_source_identity(self):
        verified = {
            "source_identity": {
                "status": "verified",
                "device_id": "ESP32-1",
            }
        }
        records = [
            {
                **packet(second, port),
                "source_mac": "02:a1:b2:c3:d4:e5",
                "classification": {
                    **verified,
                    "source_identity": {
                        **verified["source_identity"],
                        "mac_address": "02:A1:B2:C3:D4:E5",
                    },
                },
            }
            for second, port in enumerate((22, 80, 443))
        ]

        finding = detect_port_scans(
            records,
            time_window_seconds=10,
            unique_port_threshold=2,
        )[0]

        self.assertEqual(finding["source_identity_status"], "verified")
        self.assertEqual(finding["source_device_id"], "ESP32-1")
        self.assertEqual(finding["source_mac"], "02:a1:b2:c3:d4:e5")

    def test_findings_include_packet_references_capture_ids_and_detection_times(self):
        records = [
            packet(
                second,
                port,
                capture_id=f"capture-{second % 2}",
                pkt_group_id=10 + second,
                pkt_number=20 + second,
                appearance=second % 2,
            )
            for second, port in enumerate((22, 80, 443))
        ]

        finding = detect_port_scans(
            records,
            time_window_seconds=10,
            unique_port_threshold=2,
        )[0]

        self.assertEqual(finding["capture_ids"], ["capture-0", "capture-1"])
        self.assertEqual(finding["time_window"]["start_timestamp"], records[0]["timestamp"])
        self.assertEqual(finding["time_window"]["end_timestamp"], records[-1]["timestamp"])
        references = finding["supporting_packet_references"]
        self.assertEqual([item["pkt_group_id"] for item in references], [10, 11, 12])
        self.assertEqual([item["pkt_number"] for item in references], [20, 21, 22])
        self.assertEqual(references[1]["appearance"], 1)
        self.assertEqual(
            references[0]["packet_tuple"],
            {
                "source_ip": "192.0.2.10",
                "source_mac": None,
                "source_port": 50000,
                "destination_ip": "198.51.100.20",
                "destination_mac": None,
                "destination_port": 22,
                "protocol": "TCP",
            },
        )

    def test_duplicate_pktmon_appearance_is_deduplicated_but_distinct_ids_are_kept(self):
        first = packet(
            0,
            22,
            capture_id="capture-a",
            pkt_group_id=1,
            pkt_number=1,
            appearance=0,
        )
        duplicate = {
            **first,
            "timestamp": (START + timedelta(seconds=1)).isoformat(),
            "appearance": 1,
        }
        records = [
            first,
            duplicate,
            packet(
                2,
                22,
                capture_id="capture-a",
                pkt_group_id=2,
                pkt_number=2,
            ),
            packet(
                3,
                80,
                capture_id="capture-b",
                pkt_group_id=1,
                pkt_number=1,
            ),
            packet(
                4,
                443,
                capture_id="capture-b",
                pkt_group_id=2,
                pkt_number=2,
            ),
        ]

        report = detect_port_scans(
            records,
            time_window_seconds=10,
            unique_port_threshold=2,
            return_report=True,
        )

        self.assertEqual(report["deduplicated_record_count"], 1)
        self.assertEqual(len(report["findings"][0]["supporting_packet_references"]), 4)
        self.assertEqual(report["findings"][0]["capture_ids"], ["capture-a", "capture-b"])

    def test_missing_and_conflicting_macs_leave_identity_unverified_with_reasons(self):
        classifications = (
            {
                "source_identity": {
                    "status": "verified",
                    "device_id": "ESP32-1",
                    "mac_address": "02:a1:b2:c3:d4:e5",
                },
                "destination_identity": {
                    "status": "verified",
                    "device_id": "laptop-ethernet",
                    "mac_address": "02:00:00:00:00:01",
                },
            },
        )
        missing = [
            packet(
                second,
                port,
                classification=classifications[0],
                destination_mac="02:00:00:00:00:01",
            )
            for second, port in enumerate((22, 80, 443))
        ]
        conflicting = [
            packet(
                second,
                port,
                source_mac="02:00:00:00:00:99",
                destination_mac="02:00:00:00:00:01",
                classification=classifications[0],
            )
            for second, port in enumerate((22, 80, 443))
        ]

        missing_finding = detect_port_scans(
            missing,
            time_window_seconds=10,
            unique_port_threshold=2,
        )[0]
        conflicting_finding = detect_port_scans(
            conflicting,
            time_window_seconds=10,
            unique_port_threshold=2,
        )[0]

        self.assertEqual(missing_finding["source_identity_status"], IDENTITY_UNVERIFIED)
        self.assertIsNone(missing_finding["source_device_id"])
        self.assertTrue(missing_finding["source_identity_reasons"])
        self.assertEqual(
            missing_finding["destination_identity_status"],
            "verified",
        )
        self.assertEqual(
            missing_finding["destination_device_id"],
            "laptop-ethernet",
        )
        self.assertEqual(
            conflicting_finding["source_identity_status"],
            IDENTITY_UNVERIFIED,
        )
        self.assertIsNone(conflicting_finding["source_device_id"])
        self.assertTrue(
            any("conflicts" in reason for reason in conflicting_finding["source_identity_reasons"])
        )
        self.assertIn(
            "source packet MAC is missing",
            missing_finding["evidence_incomplete_reasons"],
        )

    def test_unverified_or_conflicting_source_identities_are_not_attributed(self):
        verified_esp = {
            "source_identity": {
                "status": "verified",
                "device_id": "ESP32-1",
            }
        }
        verified_laptop = {
            "source_identity": {
                "status": "verified",
                "device_id": "laptop-ethernet",
            }
        }
        unverified = {
            "source_identity": {
                "status": "unverified",
                "device_id": None,
            }
        }
        cases = (
            (
                [verified_esp, verified_esp, unverified],
                IDENTITY_UNVERIFIED,
            ),
            (
                [verified_esp, verified_laptop, verified_esp],
                IDENTITY_UNVERIFIED,
            ),
        )
        for identities, expected_status in cases:
            with self.subTest(identities=identities):
                records = [
                    {
                        **packet(second, port),
                        "classification": identity,
                    }
                    for second, (port, identity) in enumerate(
                        zip((22, 80, 443), identities)
                    )
                ]

                finding = detect_port_scans(
                    records,
                    time_window_seconds=10,
                    unique_port_threshold=2,
                )[0]

                self.assertEqual(
                    finding["source_identity_status"],
                    expected_status,
                )
                self.assertIsNone(finding["source_device_id"])

    def test_detection_threshold_is_configurable_and_strictly_exceeded(self):
        records = [packet(second, port) for second, port in enumerate((22, 80, 443))]

        self.assertEqual(
            detect_port_scans(
                records,
                time_window_seconds=10,
                unique_port_threshold=3,
            ),
            [],
        )
        findings = detect_port_scans(
            records,
            time_window_seconds=10,
            unique_port_threshold=2,
        )
        self.assertEqual(findings[0]["unique_port_count"], 3)


if __name__ == "__main__":
    unittest.main()
