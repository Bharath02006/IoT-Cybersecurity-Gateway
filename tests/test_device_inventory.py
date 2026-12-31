"""Tests for packet endpoint identity using configured inventory only."""

import ipaddress
import unittest
from unittest.mock import patch

from gateway.device_inventory import (
    DeviceInventory,
    ESP32_DEVICE_ID,
    ESP32_IP,
    LAPTOP_DEVICE_ID,
    LAPTOP_IP,
)


ESP32_MAC = "02-45-53-50-31-01"
LAPTOP_MAC = "02-00-00-00-00-01"


class DeviceInventoryTests(unittest.TestCase):
    def test_registers_observed_devices_and_mac_mappings(self):
        inventory = DeviceInventory()

        devices = {device["device_id"]: device for device in inventory.devices}

        self.assertEqual(devices[ESP32_DEVICE_ID]["ip_addresses"], [ESP32_IP])
        self.assertEqual(
            devices[ESP32_DEVICE_ID]["mac_addresses"],
            ["02:45:53:50:31:01"],
        )
        self.assertEqual(devices[LAPTOP_DEVICE_ID]["ip_addresses"], [LAPTOP_IP])
        self.assertEqual(devices[LAPTOP_DEVICE_ID]["name"], "Laptop Ethernet")
        self.assertEqual(
            devices[LAPTOP_DEVICE_ID]["mac_addresses"],
            ["02:00:00:00:00:01"],
        )

    def test_ip_alone_does_not_verify_physical_device_identity(self):
        identity = DeviceInventory().identify_endpoint(ESP32_IP)

        self.assertEqual(identity["device_id"], ESP32_DEVICE_ID)
        self.assertEqual(identity["status"], "unverified")
        self.assertIn("no verified MAC", identity["reason"])

    def test_previous_esp32_ip_is_not_in_configured_inventory(self):
        identity = DeviceInventory().identify_endpoint("192.0.2.51")

        self.assertIsNone(identity["device_id"])
        self.assertEqual(identity["status"], "unverified")

    def test_verified_esp32_ip_and_mac_mapping(self):
        inventory = DeviceInventory()
        inventory.register_device(ESP32_DEVICE_ID, ip_addresses=(ESP32_IP,))
        identity = inventory.identify_endpoint(
            "192.0.2.10",
            "02-45-53-50-31-01",
        )

        self.assertEqual(identity["device_id"], ESP32_DEVICE_ID)
        self.assertEqual(identity["ip_address"], "192.0.2.10")
        self.assertEqual(identity["mac_address"], "02:45:53:50:31:01")
        self.assertEqual(identity["status"], "verified")

    def test_observed_devices_requires_unique_verified_captured_endpoints(self):
        inventory = DeviceInventory()
        captured = [
            {
                "source_ip": ESP32_IP,
                "source_mac": ESP32_MAC,
                "destination_ip": LAPTOP_IP,
                "destination_mac": LAPTOP_MAC,
            },
            {
                "source_ip": "192.0.2.99",
                "source_mac": "02-00-00-00-00-99",
                "destination_ip": ESP32_IP,
                "destination_mac": ESP32_MAC,
            },
            {
                "source_ip": LAPTOP_IP,
                "source_mac": "02-00-00-00-00-99",
                "destination_ip": None,
                "destination_mac": None,
            },
        ]

        devices = inventory.observed_devices(captured)

        self.assertEqual(
            [device["device_id"] for device in devices],
            [ESP32_DEVICE_ID, LAPTOP_DEVICE_ID],
        )
        self.assertEqual(devices[0]["ip_addresses"], [ESP32_IP])
        self.assertEqual(devices[1]["ip_addresses"], [LAPTOP_IP])
        self.assertEqual(len(devices), 2)
        self.assertEqual(inventory.observed_devices([]), [])

    def test_explicit_mac_mapping_verifies_matching_ip_and_mac(self):
        inventory = DeviceInventory()
        inventory.register_device(ESP32_DEVICE_ID, ip_addresses=(ESP32_IP,))
        inventory.register_mac(ESP32_DEVICE_ID, ESP32_MAC)

        identity = inventory.identify_endpoint(ESP32_IP, ESP32_MAC.lower())

        self.assertEqual(identity["device_id"], ESP32_DEVICE_ID)
        self.assertEqual(identity["name"], ESP32_DEVICE_ID)
        self.assertEqual(identity["status"], "verified")
        self.assertEqual(identity["mac_address"], "02:45:53:50:31:01")

    def test_unregistered_mac_does_not_verify_a_known_ip(self):
        identity = DeviceInventory().identify_endpoint(
            LAPTOP_IP,
            "02:00:00:00:00:99",
        )

        self.assertEqual(identity["device_id"], LAPTOP_DEVICE_ID)
        self.assertEqual(identity["status"], "unverified")
        self.assertIn("not present", identity["reason"])

    def test_mac_ip_mismatch_is_unverified_and_reports_both_candidates(self):
        inventory = DeviceInventory()
        inventory.register_device(ESP32_DEVICE_ID, ip_addresses=(ESP32_IP,))
        inventory.register_mac(LAPTOP_DEVICE_ID, LAPTOP_MAC)

        identity = inventory.identify_endpoint(ESP32_IP, LAPTOP_MAC)

        self.assertIsNone(identity["device_id"])
        self.assertEqual(identity["status"], "unverified")
        self.assertEqual(
            identity["candidate_device_ids"],
            [ESP32_DEVICE_ID, LAPTOP_DEVICE_ID],
        )
        self.assertIn("different devices", identity["reason"])

    def test_explicit_mac_can_identify_device_without_a_known_ip(self):
        inventory = DeviceInventory()
        inventory.register_mac(ESP32_DEVICE_ID, ESP32_MAC)

        identity = inventory.identify_endpoint("2001:db8::8", ESP32_MAC)

        self.assertEqual(identity["device_id"], ESP32_DEVICE_ID)
        self.assertEqual(identity["status"], "verified")

    def test_malformed_ip_or_mac_is_unverified_without_raising(self):
        inventory = DeviceInventory()
        for ip_address, mac_address in (
            ("not-an-ip", ESP32_MAC),
            (ESP32_IP, "not-a-mac"),
            ("not-an-ip", "not-a-mac"),
        ):
            with self.subTest(ip_address=ip_address, mac_address=mac_address):
                identity = inventory.identify_endpoint(ip_address, mac_address)
                self.assertEqual(identity["status"], "unverified")

    def test_supports_configured_ipv6_and_prevents_duplicate_mac_ownership(self):
        ipv6_sensor_mac = "02-00-00-00-00-10"
        inventory = DeviceInventory(
            devices=(
                {
                    "device_id": "ipv6-sensor",
                    "ip_addresses": ["2001:db8::10"],
                    "mac_addresses": [ipv6_sensor_mac],
                },
            )
        )

        identity = inventory.identify_endpoint("2001:0db8:0:0::10", ipv6_sensor_mac)

        self.assertEqual(identity["device_id"], "ipv6-sensor")
        self.assertEqual(identity["ip_address"], "2001:db8::10")
        self.assertEqual(identity["status"], "verified")
        with self.assertRaisesRegex(ValueError, "already assigned"):
            inventory.register_mac(LAPTOP_DEVICE_ID, ipv6_sensor_mac)

    def test_dynamic_ip_requires_distinct_validated_window_evidence_and_replaces_old_ip(self):
        inventory = DeviceInventory()
        self.assertFalse(inventory.observe_esp32_telemetry_window(
            "192.0.2.228", [10], "window-a",
        ))
        self.assertIsNone(inventory.confirmed_esp32_ip)
        self.assertFalse(inventory.observe_esp32_telemetry_window(
            "192.0.2.228", [10], "window-b",
        ))
        self.assertTrue(inventory.observe_esp32_telemetry_window(
            "192.0.2.228", [11], "window-c",
        ))
        self.assertEqual(inventory.confirmed_esp32_ip, "192.0.2.228")
        self.assertEqual(
            inventory.identify_endpoint(ESP32_IP)["device_id"], None,
        )
        self.assertEqual(
            inventory.identify_endpoint("192.0.2.228", "02:45:53:50:31:01")["status"],
            "verified",
        )

    def test_dynamic_ip_rejects_out_of_subnet_and_gateway(self):
        inventory = DeviceInventory()
        for address in ("192.0.2.1", "198.51.100.44", "192.0.2.255"):
            self.assertFalse(inventory.observe_esp32_telemetry_window(
                address, [1], "window-1",
            ))

    def test_dynamic_ip_uses_configured_subnet_and_laptop_address(self):
        with (
            patch("gateway.device_inventory.NETWORK", ipaddress.ip_network("10.20.30.0/24")),
            patch("gateway.device_inventory.LAPTOP_IP", "10.20.30.1"),
        ):
            inventory = DeviceInventory()
            self.assertFalse(inventory.observe_esp32_telemetry_window(
                "10.20.30.42", [1], "window-1",
            ))
            self.assertTrue(inventory.observe_esp32_telemetry_window(
                "10.20.30.42", [2], "window-2",
            ))
            self.assertFalse(inventory.observe_esp32_telemetry_window(
                "10.20.30.1", [3], "window-3",
            ))


if __name__ == "__main__":
    unittest.main()
