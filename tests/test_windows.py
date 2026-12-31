"""Checks for gateway.windows.

The counter readings below are artificial numbers created for these tests.
They are not measurements from Test Ethernet Adapter.
"""

import inspect
import math
import unittest

import gateway.windows as windows
from gateway.link_stats import CounterReading
from gateway.windows import WindowError, measure_window


def reading(received_packets, transmitted_packets, received_bytes, transmitted_bytes, monotonic_seconds):
    return CounterReading(
        received_packets=received_packets,
        transmitted_packets=transmitted_packets,
        received_bytes=received_bytes,
        transmitted_bytes=transmitted_bytes,
        monotonic_seconds=monotonic_seconds,
    )


class WindowCalculationTests(unittest.TestCase):
    def test_two_readings_use_differences_and_elapsed_time(self):
        window = measure_window(
            [
                reading(100, 40, 1000, 500, 10.0),
                reading(160, 50, 3000, 700, 12.5),
            ]
        )
        self.assertFalse(window["counter_reset"])
        self.assertEqual(window["elapsed_seconds"], 2.5)
        self.assertEqual(window["received_packets"], 60)
        self.assertEqual(window["transmitted_packets"], 10)
        self.assertEqual(window["total_packets"], 70)
        self.assertEqual(window["received_bytes"], 2000)
        self.assertEqual(window["transmitted_bytes"], 200)
        self.assertEqual(window["total_bytes"], 2200)
        self.assertEqual(window["received_packets_per_second"], 24.0)
        self.assertEqual(window["transmitted_packets_per_second"], 4.0)
        self.assertEqual(window["packets_per_second"], 28.0)
        self.assertEqual(window["received_bytes_per_second"], 800.0)
        self.assertEqual(window["transmitted_bytes_per_second"], 80.0)
        self.assertEqual(window["bytes_per_second"], 880.0)
        self.assertAlmostEqual(window["received_average_bytes_per_packet"], 2000 / 60)
        self.assertEqual(window["transmitted_average_bytes_per_packet"], 20.0)
        self.assertAlmostEqual(window["average_bytes_per_packet"], 2200 / 70)

    def test_longer_window_uses_the_full_elapsed_time(self):
        window = measure_window(
            [
                reading(0, 0, 0, 0, 0.0),
                reading(10, 0, 100, 0, 1.0),
                reading(10, 0, 100, 0, 3.0),
            ]
        )
        self.assertEqual(window["elapsed_seconds"], 3.0)
        self.assertEqual(window["received_packets"], 10)
        self.assertEqual(window["transmitted_packets"], 0)
        self.assertAlmostEqual(window["received_packets_per_second"], 10 / 3)
        self.assertEqual(window["transmitted_packets_per_second"], 0.0)
        self.assertAlmostEqual(window["packets_per_second"], 10 / 3)
        self.assertAlmostEqual(window["received_bytes_per_second"], 100 / 3)
        self.assertEqual(window["received_average_bytes_per_packet"], 10.0)
        self.assertIsNone(window["transmitted_average_bytes_per_packet"])
        self.assertEqual(window["average_bytes_per_packet"], 10.0)

    def test_zero_packets_leave_the_average_empty(self):
        window = measure_window(
            [
                reading(5, 5, 50, 50, 1.0),
                reading(5, 5, 50, 50, 4.0),
            ]
        )
        self.assertEqual(window["total_packets"], 0)
        self.assertEqual(window["packets_per_second"], 0.0)
        self.assertEqual(window["bytes_per_second"], 0.0)
        self.assertIsNone(window["received_average_bytes_per_packet"])
        self.assertIsNone(window["transmitted_average_bytes_per_packet"])
        self.assertIsNone(window["average_bytes_per_packet"])


class SafetyTests(unittest.TestCase):
    def test_counter_reset_inside_the_window(self):
        window = measure_window(
            [
                reading(100, 40, 1000, 400, 1.0),
                reading(110, 45, 1200, 500, 2.0),
                reading(1, 45, 1200, 500, 3.5),
            ]
        )
        self.assertTrue(window["counter_reset"])
        self.assertEqual(window["elapsed_seconds"], 2.5)
        self.assertIsNone(window["received_packets"])
        self.assertIsNone(window["transmitted_packets"])
        self.assertIsNone(window["packets_per_second"])
        self.assertIsNone(window["bytes_per_second"])
        self.assertIsNone(window["average_bytes_per_packet"])

    def test_invalid_readings_are_rejected(self):
        valid = reading(1, 1, 1, 1, 1.0)
        later = reading(2, 2, 2, 2, 2.0)
        cases = (
            None,
            [],
            [valid],
            "Test Ethernet Adapter",
            [valid, "not a reading"],
            [reading(True, 0, 0, 0, 1.0), later],
            [reading(1, 1, 1, -1, 1.0), later],
            [reading(1, 1, 1, 1, math.nan), later],
            [later, valid],
        )
        for case in cases:
            with self.assertRaises(WindowError):
                measure_window(case)

    def test_module_does_not_query_an_adapter(self):
        source = inspect.getsource(windows)
        self.assertNotIn("read_ethernet2_counters", source)
        self.assertNotIn("subprocess", source)
        self.assertNotIn("Wi-Fi", source)


if __name__ == "__main__":
    unittest.main()
