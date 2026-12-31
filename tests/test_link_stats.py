"""Checks for gateway.link_stats.

Counter readings in this file are artificial test numbers.
They are not measurements from Test Ethernet Adapter.
"""

import unittest

from gateway.link_stats import (
    ADAPTER_NAME,
    STATISTICS_SCRIPT,
    LinkStatsError,
    RateResult,
    format_report,
    rates_from_readings,
    read_ethernet2_counters,
    reading_from_payload,
)


def reading(received_packets, transmitted_packets, received_bytes, transmitted_bytes, monotonic_seconds):
    payload = {
        "name": "Test Ethernet Adapter",
        "received_bytes": received_bytes,
        "transmitted_bytes": transmitted_bytes,
        "received_unicast_packets": received_packets,
        "received_non_unicast_packets": 0,
        "transmitted_unicast_packets": transmitted_packets,
        "transmitted_non_unicast_packets": 0,
    }
    return reading_from_payload(payload, monotonic_seconds)


class RateTests(unittest.TestCase):
    def test_rates_use_counter_differences_and_elapsed_time(self):
        previous = reading(100, 40, 1000, 500, 10.0)
        current = reading(160, 50, 3000, 700, 12.5)
        rate = rates_from_readings(previous, current)

        self.assertFalse(rate.counter_reset)
        self.assertEqual(rate.elapsed_seconds, 2.5)
        self.assertEqual(rate.received_packets_per_second, 24.0)
        self.assertEqual(rate.transmitted_packets_per_second, 4.0)
        self.assertEqual(rate.packets_per_second, 28.0)
        self.assertEqual(rate.received_bytes_per_second, 800.0)
        self.assertEqual(rate.transmitted_bytes_per_second, 80.0)
        self.assertEqual(rate.bytes_per_second, 880.0)

    def test_unchanged_counters_have_zero_rates(self):
        previous = reading(10, 5, 80, 20, 1.0)
        current = reading(10, 5, 80, 20, 3.0)
        rate = rates_from_readings(previous, current)
        self.assertEqual(rate.packets_per_second, 0.0)
        self.assertEqual(rate.bytes_per_second, 0.0)

    def test_zero_or_negative_elapsed_time_is_rejected(self):
        previous = reading(1, 1, 1, 1, 5.0)
        for stamp in (5.0, 4.0):
            with self.assertRaises(LinkStatsError):
                rates_from_readings(previous, reading(2, 2, 2, 2, stamp))

    def test_counter_reset_does_not_produce_a_negative_rate(self):
        previous = reading(500, 200, 8000, 4000, 1.0)
        current = reading(3, 200, 8000, 4000, 2.0)
        rate = rates_from_readings(previous, current)
        self.assertTrue(rate.counter_reset)
        self.assertIsNone(rate.packets_per_second)
        self.assertIsNone(rate.bytes_per_second)
        self.assertIsNone(rate.received_packets_per_second)
        self.assertIsNone(rate.transmitted_bytes_per_second)
        self.assertEqual(rate.elapsed_seconds, 1.0)


class PayloadTests(unittest.TestCase):
    def test_packet_counts_add_unicast_and_non_unicast(self):
        reading = reading_from_payload(
            {
                "name": "Test Ethernet Adapter",
                "received_bytes": 464814,
                "transmitted_bytes": 209856,
                "received_unicast_packets": 6146,
                "received_non_unicast_packets": 1312,
                "transmitted_unicast_packets": 2526,
                "transmitted_non_unicast_packets": 399,
            },
            8.0,
        )
        self.assertEqual(reading.received_packets, 7458)
        self.assertEqual(reading.transmitted_packets, 2925)
        self.assertEqual(reading.total_packets, 10383)
        self.assertEqual(reading.total_bytes, 674670)

    def test_missing_adapter_and_unavailable_counters(self):
        for payload, text in (
            ({"error": "missing_adapter"}, "not found"),
            ({"error": "counters_unavailable"}, "unavailable"),
            ({"name": "Test Ethernet Adapter", "received_bytes": 1}, "unavailable"),
            ({"name": "Test Ethernet Adapter", "received_bytes": "10", "transmitted_bytes": 1,
              "received_unicast_packets": 1, "received_non_unicast_packets": 1,
              "transmitted_unicast_packets": 1, "transmitted_non_unicast_packets": 1}, "unavailable"),
        ):
            with self.assertRaises(LinkStatsError) as caught:
                reading_from_payload(payload, 1.0)
            self.assertIn(text, str(caught.exception))

    def test_wifi_payload_is_rejected(self):
        payload = {
            "name": "Wi-Fi",
            "received_bytes": 99,
            "transmitted_bytes": 99,
            "received_unicast_packets": 99,
            "received_non_unicast_packets": 0,
            "transmitted_unicast_packets": 99,
            "transmitted_non_unicast_packets": 0,
        }
        with self.assertRaises(LinkStatsError):
            reading_from_payload(payload, 1.0)

    def test_query_uses_the_configured_adapter_name(self):
        self.assertEqual(ADAPTER_NAME, "Test Ethernet Adapter")
        self.assertIn("$env:GATEWAY_ADAPTER_NAME", STATISTICS_SCRIPT)
        self.assertNotIn("Wi-Fi", STATISTICS_SCRIPT)


class ReaderTests(unittest.TestCase):
    def test_reader_uses_a_supplied_result_and_clock(self):
        def runner(_script):
            return 0, '{"name":"Test Ethernet Adapter","received_bytes":10,"transmitted_bytes":4,"received_unicast_packets":3,"received_non_unicast_packets":1,"transmitted_unicast_packets":2,"transmitted_non_unicast_packets":0}', ""

        reading = read_ethernet2_counters(runner=runner, clock=lambda: 15.0)
        self.assertEqual(reading.received_packets, 4)
        self.assertEqual(reading.transmitted_packets, 2)
        self.assertEqual(reading.monotonic_seconds, 15.0)

    def test_reader_reports_a_missing_adapter(self):
        def runner(_script):
            return 2, '{"error":"missing_adapter"}', ""

        with self.assertRaises(LinkStatsError) as caught:
            read_ethernet2_counters(runner=runner, clock=lambda: 1.0)
        self.assertIn("not found", str(caught.exception))

    def test_reader_reports_unreadable_output(self):
        def runner(_script):
            return 1, "not json", ""

        with self.assertRaises(LinkStatsError):
            read_ethernet2_counters(runner=runner, clock=lambda: 1.0)


class ReportTests(unittest.TestCase):
    def test_report_names_adapter_counters_and_not_http_posts(self):
        previous = reading(0, 0, 0, 0, 0.0)
        current = reading(2, 1, 20, 10, 2.0)
        rate = rates_from_readings(previous, current)
        text = format_report(previous, current, rate)
        self.assertIn("Ethernet packet and byte counts, not HTTP POST counts", text)
        self.assertIn("Packets per second: 1.500", text)
        self.assertIn("Bytes per second: 15.000", text)
        self.assertIsInstance(rate, RateResult)


if __name__ == "__main__":
    unittest.main()
