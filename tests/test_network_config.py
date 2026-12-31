"""Tests for environment-backed gateway network settings."""

import unittest

from gateway.network_config import load_network_config


class NetworkConfigTests(unittest.TestCase):
    def test_example_ip_esp32_mac_and_network_defaults(self):
        config = load_network_config({
            "GATEWAY_LAPTOP_MAC": "02:00:00:00:00:01",
            "GATEWAY_ADAPTER_NAME": "Test Ethernet Adapter",
            "GATEWAY_ADAPTER_DESCRIPTION": "Synthetic Ethernet Adapter",
            "GATEWAY_ADAPTER_INDEX": "42",
        })

        self.assertEqual(config.esp32_ip, "192.0.2.10")
        self.assertEqual(config.laptop_ip, "192.0.2.1")
        self.assertEqual(config.esp32_mac, "02:45:53:50:31:01")
        self.assertEqual(config.laptop_mac, "02:00:00:00:00:01")
        self.assertEqual(str(config.network), "192.0.2.0/24")
        self.assertEqual(config.adapter_name, "Test Ethernet Adapter")
        self.assertEqual(config.adapter_description, "Synthetic Ethernet Adapter")
        self.assertEqual(config.adapter_index, 42)

    def test_laptop_mac_must_be_supplied(self):
        with self.assertRaisesRegex(ValueError, "GATEWAY_LAPTOP_MAC is required"):
            load_network_config({})

    def test_adapter_identity_must_be_supplied(self):
        base = {
            "GATEWAY_LAPTOP_MAC": "02:00:00:00:00:01",
            "GATEWAY_ADAPTER_NAME": "Test Ethernet Adapter",
            "GATEWAY_ADAPTER_DESCRIPTION": "Synthetic Ethernet Adapter",
            "GATEWAY_ADAPTER_INDEX": "42",
        }
        for name in (
            "GATEWAY_ADAPTER_NAME",
            "GATEWAY_ADAPTER_DESCRIPTION",
            "GATEWAY_ADAPTER_INDEX",
        ):
            with self.subTest(name=name):
                settings = dict(base)
                del settings[name]
                with self.assertRaisesRegex(ValueError, name + " is required"):
                    load_network_config(settings)

    def test_environment_values_override_defaults_and_normalize_macs(self):
        config = load_network_config({
            "GATEWAY_ESP32_IP": "10.20.30.42",
            "GATEWAY_LAPTOP_IP": "10.20.30.1",
            "GATEWAY_ESP32_MAC": "02-00-00-00-00-42",
            "GATEWAY_LAPTOP_MAC": "02:00:00:00:00:01",
            "GATEWAY_NETWORK_CIDR": "10.20.30.0/24",
            "GATEWAY_ADAPTER_NAME": "Lab NIC",
            "GATEWAY_ADAPTER_DESCRIPTION": "Example Ethernet Device",
            "GATEWAY_ADAPTER_INDEX": "17",
        })

        self.assertEqual(config.esp32_ip, "10.20.30.42")
        self.assertEqual(config.laptop_ip, "10.20.30.1")
        self.assertEqual(config.esp32_mac, "02:00:00:00:00:42")
        self.assertEqual(config.laptop_mac, "02:00:00:00:00:01")
        self.assertEqual(str(config.network), "10.20.30.0/24")
        self.assertEqual(config.adapter_name, "Lab NIC")
        self.assertEqual(config.adapter_description, "Example Ethernet Device")
        self.assertEqual(config.adapter_index, 17)

    def test_rejects_malformed_or_inconsistent_environment_values(self):
        invalid_settings = (
            ("GATEWAY_ESP32_IP", "not-an-ip"),
            ("GATEWAY_LAPTOP_MAC", "not-a-mac"),
            ("GATEWAY_NETWORK_CIDR", "2001:db8::/64"),
            ("GATEWAY_ESP32_IP", "10.20.31.42"),
            ("GATEWAY_ADAPTER_INDEX", "0"),
            ("GATEWAY_ADAPTER_INDEX", "not-an-index"),
        )
        base = {
            "GATEWAY_ESP32_IP": "10.20.30.42",
            "GATEWAY_LAPTOP_IP": "10.20.30.1",
            "GATEWAY_ESP32_MAC": "02:00:00:00:00:42",
            "GATEWAY_LAPTOP_MAC": "02:00:00:00:00:01",
            "GATEWAY_NETWORK_CIDR": "10.20.30.0/24",
            "GATEWAY_ADAPTER_NAME": "Test Ethernet Adapter",
            "GATEWAY_ADAPTER_DESCRIPTION": "Synthetic Ethernet Adapter",
            "GATEWAY_ADAPTER_INDEX": "42",
        }

        for name, value in invalid_settings:
            with self.subTest(name=name, value=value):
                settings = dict(base)
                settings[name] = value
                with self.assertRaises(ValueError):
                    load_network_config(settings)


if __name__ == "__main__":
    unittest.main()
