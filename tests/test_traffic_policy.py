"""Tests for passive expected/background traffic classification."""

import unittest

from gateway.device_inventory import (
    DeviceInventory,
    ESP32_DEVICE_ID,
    ESP32_IP,
    LAPTOP_DEVICE_ID,
    LAPTOP_IP,
)
from gateway.traffic_policy import (
    EXPECTED,
    IDENTITY_UNVERIFIED,
    KNOWN_BACKGROUND,
    UNKNOWN,
    TrafficPolicy,
)


ESP32_MAC = "02:45:53:50:31:01"
LAPTOP_MAC = "02:00:00:00:00:01"


def verified_inventory():
    inventory = DeviceInventory()
    inventory.observe_esp32_telemetry_window(ESP32_IP, [1], "window-1")
    inventory.observe_esp32_telemetry_window(ESP32_IP, [2], "window-2")
    return inventory


def expected_packet(**overrides):
    packet = {
        "timestamp": "2026-11-12T12:00:00+00:00",
        "transport": "TCP",
        "source_ip": ESP32_IP,
        "source_port": 51000,
        "destination_ip": LAPTOP_IP,
        "destination_port": 5000,
        "source_mac": ESP32_MAC,
        "destination_mac": LAPTOP_MAC,
        "direction": "Rx",
    }
    packet.update(overrides)
    return packet


def reverse_expected_packet(**overrides):
    packet = {
        "timestamp": "2026-11-12T12:00:00+00:00",
        "transport": "TCP",
        "source_ip": LAPTOP_IP,
        "source_port": 5000,
        "destination_ip": ESP32_IP,
        "destination_port": 51000,
        "source_mac": LAPTOP_MAC,
        "destination_mac": ESP32_MAC,
        "direction": "Tx",
    }
    packet.update(overrides)
    return packet


class TrafficPolicyTests(unittest.TestCase):
    def test_verified_esp32_tcp_5000_flow_is_expected(self):
        result = TrafficPolicy(verified_inventory()).classify_packet(expected_packet())

        self.assertEqual(result["classification"], EXPECTED)
        self.assertEqual(result["matched_rule"], "esp32-to-laptop-receiver")
        self.assertEqual(result["source_identity"]["device_id"], ESP32_DEVICE_ID)
        self.assertEqual(
            result["destination_identity"]["device_id"],
            LAPTOP_DEVICE_ID,
        )

    def test_verified_laptop_response_from_receiver_port_is_expected(self):
        result = TrafficPolicy(verified_inventory()).classify_packet(
            reverse_expected_packet()
        )

        self.assertEqual(result["classification"], EXPECTED)
        self.assertEqual(
            result["matched_rule"],
            "laptop-to-esp32-receiver-response",
        )
        self.assertEqual(result["source_identity"]["device_id"], LAPTOP_DEVICE_ID)
        self.assertEqual(result["destination_identity"]["device_id"], ESP32_DEVICE_ID)

    def test_reverse_flow_wrong_source_port_or_direction_is_not_expected(self):
        policy = TrafficPolicy(verified_inventory())
        for packet in (
            reverse_expected_packet(source_port=5001),
            reverse_expected_packet(direction="Rx"),
        ):
            with self.subTest(packet=packet):
                self.assertNotEqual(
                    policy.classify_packet(packet)["classification"],
                    EXPECTED,
                )

    def test_reverse_flow_wrong_destination_or_unverified_identity_is_not_expected(self):
        policy = TrafficPolicy(verified_inventory())
        for packet in (
            reverse_expected_packet(destination_ip="203.0.113.8"),
            reverse_expected_packet(destination_mac=LAPTOP_MAC),
            reverse_expected_packet(source_mac=None),
            reverse_expected_packet(destination_mac=None),
        ):
            with self.subTest(packet=packet):
                self.assertNotEqual(
                    policy.classify_packet(packet)["classification"],
                    EXPECTED,
                )

    def test_wrong_destination_port_or_protocol_is_unknown_not_an_attack(self):
        policy = TrafficPolicy(verified_inventory())
        for packet in (
            expected_packet(destination_port=80),
            expected_packet(transport="UDP"),
        ):
            with self.subTest(packet=packet):
                result = policy.classify_packet(packet)
                self.assertEqual(result["classification"], UNKNOWN)
                self.assertIsNone(result["matched_rule"])
                self.assertIn("not an attack", result["explanation"])

    def test_direction_is_checked_when_present_but_not_required_when_absent(self):
        policy = TrafficPolicy(verified_inventory())

        wrong_direction = policy.classify_packet(expected_packet(direction="Tx"))
        missing_direction = policy.classify_packet(
            expected_packet(direction=None)
        )

        self.assertEqual(wrong_direction["classification"], UNKNOWN)
        self.assertEqual(missing_direction["classification"], EXPECTED)

    def test_source_ip_without_verified_mac_is_not_esp32_identity(self):
        packet = expected_packet(source_mac=None)

        result = TrafficPolicy().classify_packet(packet)

        self.assertEqual(result["classification"], IDENTITY_UNVERIFIED)
        self.assertEqual(result["source_identity"]["device_id"], ESP32_DEVICE_ID)
        self.assertEqual(result["source_identity"]["status"], "unverified")
        self.assertNotEqual(result["classification"], EXPECTED)

    def test_unknown_source_ip_is_identity_unverified(self):
        result = TrafficPolicy(verified_inventory()).classify_packet(
            expected_packet(
                source_ip="203.0.113.8",
                source_mac="02:00:00:00:00:99",
            )
        )

        self.assertEqual(result["classification"], IDENTITY_UNVERIFIED)
        self.assertEqual(result["source_identity"]["status"], "unverified")

    def test_mac_ip_mismatch_is_identity_unverified(self):
        policy = TrafficPolicy(verified_inventory())
        for packet in (
            expected_packet(source_mac=LAPTOP_MAC),
            expected_packet(destination_mac=ESP32_MAC),
        ):
            with self.subTest(packet=packet):
                result = policy.classify_packet(packet)
                self.assertEqual(result["classification"], IDENTITY_UNVERIFIED)
                self.assertIn(
                    "different devices",
                    result["source_identity"]["reason"]
                    if packet["source_mac"] == LAPTOP_MAC
                    else result["destination_identity"]["reason"],
                )

    def test_missing_laptop_mac_does_not_match_expected_flow(self):
        result = TrafficPolicy(verified_inventory()).classify_packet(
            expected_packet(destination_mac=None)
        )

        self.assertEqual(result["classification"], IDENTITY_UNVERIFIED)
        self.assertEqual(result["destination_identity"]["status"], "unverified")

    def test_laptop_originated_mdns_is_background_not_esp32_traffic(self):
        packet = {
            "transport": "UDP",
            "source_ip": "192.0.2.1",
            "source_port": 5353,
            "destination_ip": "224.0.0.251",
            "destination_port": 5353,
            "source_mac": LAPTOP_MAC,
            "destination_mac": "01:00:5e:00:00:fb",
            "direction": "Tx",
        }

        result = TrafficPolicy(verified_inventory()).classify_packet(packet)

        self.assertEqual(result["classification"], KNOWN_BACKGROUND)
        self.assertEqual(result["matched_rule"], "laptop-mdns-ipv4")
        self.assertEqual(result["source_identity"]["device_id"], LAPTOP_DEVICE_ID)
        self.assertNotEqual(result["source_identity"]["device_id"], ESP32_DEVICE_ID)

    def test_ipv6_laptop_mdns_matches_background_rule_by_verified_mac(self):
        packet = {
            "transport": "UDP",
            "source_ip": "fe80::1",
            "source_port": 5353,
            "destination_ip": "ff02::fb",
            "destination_port": 5353,
            "source_mac": LAPTOP_MAC,
            "direction": "Tx",
        }

        result = TrafficPolicy(verified_inventory()).classify_packet(packet)

        self.assertEqual(result["classification"], KNOWN_BACKGROUND)
        self.assertEqual(result["matched_rule"], "laptop-mdns-ipv6")

    def test_missing_or_malformed_packet_fields_are_unverified_without_raising(self):
        policy = TrafficPolicy(verified_inventory())
        for packet in (
            None,
            {},
            expected_packet(source_ip="not-an-ip"),
            expected_packet(destination_port="5000"),
            expected_packet(source_port=None),
            expected_packet(transport="ICMP"),
            expected_packet(direction="inbound"),
            expected_packet(source_mac="not-a-mac"),
        ):
            with self.subTest(packet=packet):
                result = policy.classify_packet(packet)
                self.assertEqual(result["classification"], IDENTITY_UNVERIFIED)
                self.assertIn("explanation", result)

    def test_expected_communication_rules_are_configurable(self):
        policy = TrafficPolicy(
            verified_inventory(),
            expected_rules=(
                {
                    "rule_id": "custom-esp32-service",
                    "source_device": ESP32_DEVICE_ID,
                    "destination_device": LAPTOP_DEVICE_ID,
                    "protocol": "TCP",
                    "destination_port": 8443,
                },
            ),
            background_rules=(),
        )

        result = policy.classify_packet(
            expected_packet(destination_port=8443)
        )

        self.assertEqual(result["classification"], EXPECTED)
        self.assertEqual(result["matched_rule"], "custom-esp32-service")


if __name__ == "__main__":
    unittest.main()
