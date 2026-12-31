"""Security environment configuration tests."""

import os
import unittest
from unittest.mock import patch

from gateway.security_config import configured_ipv4, configured_secret


class SecurityConfigurationTests(unittest.TestCase):
    def test_bind_hosts_default_to_loopback_and_allow_explicit_ipv4(self):
        with patch.dict(os.environ):
            os.environ.pop("GATEWAY_BIND_HOST", None)
            os.environ.pop("GATEWAY_BRIDGE_HOST", None)
            self.assertEqual(
                configured_ipv4("GATEWAY_BIND_HOST", "127.0.0.1"),
                "127.0.0.1",
            )
            self.assertEqual(
                configured_ipv4("GATEWAY_BRIDGE_HOST", "127.0.0.1"),
                "127.0.0.1",
            )

        with patch.dict(os.environ, {"GATEWAY_BIND_HOST": "0.0.0.0"}):
            self.assertEqual(
                configured_ipv4("GATEWAY_BIND_HOST", "127.0.0.1"),
                "0.0.0.0",
            )

    def test_bind_host_rejects_non_ipv4_values(self):
        with patch.dict(os.environ, {"GATEWAY_BIND_HOST": "localhost"}):
            with self.assertRaisesRegex(RuntimeError, "valid IPv4"):
                configured_ipv4("GATEWAY_BIND_HOST", "127.0.0.1")

    def test_secrets_must_be_long_enough_and_single_line(self):
        with patch.dict(os.environ, {"GATEWAY_TEST_TOKEN": "short"}):
            with self.assertRaisesRegex(RuntimeError, "at least 32 characters"):
                configured_secret("GATEWAY_TEST_TOKEN")

        with patch.dict(
            os.environ,
            {"GATEWAY_TEST_TOKEN": "a" * 32 + "\n"},
        ):
            with self.assertRaisesRegex(RuntimeError, "line breaks"):
                configured_secret("GATEWAY_TEST_TOKEN")
