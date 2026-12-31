"""Checks for gateway.features. Uses only the Python standard library."""

import math
import unittest

from gateway.features import FEATURE_NAMES, FeatureExtractionError, extract_features


ESP32_MESSAGE = {
    "device": "ESP32-1",
    "packet_size": 120,
    "port": 80,
    "frequency": 5,
}


class ValidTelemetryTests(unittest.TestCase):
    def test_current_esp32_message(self):
        self.assertEqual(extract_features(ESP32_MESSAGE), [120.0, 80.0, 5.0])

    def test_feature_order_is_stable(self):
        self.assertEqual(FEATURE_NAMES, ("packet_size", "port", "frequency"))

    def test_json_text(self):
        text = '{"device":"ESP32-1","packet_size":120,"port":80,"frequency":5}'
        self.assertEqual(extract_features(text), [120.0, 80.0, 5.0])

    def test_boundary_values(self):
        self.assertEqual(
            extract_features({"packet_size": 0.5, "port": 1, "frequency": 0}),
            [0.5, 1.0, 0.0],
        )
        self.assertEqual(
            extract_features({"packet_size": 1, "port": 65535, "frequency": 10.5}),
            [1.0, 65535.0, 10.5],
        )

    def test_whole_number_port_stored_as_float(self):
        row = extract_features({"packet_size": 120.0, "port": 80.0, "frequency": 5.0})
        self.assertEqual(row, [120.0, 80.0, 5.0])


class MissingFieldTests(unittest.TestCase):
    def test_each_missing_field(self):
        for name in FEATURE_NAMES:
            payload = dict(ESP32_MESSAGE)
            del payload[name]
            with self.assertRaises(FeatureExtractionError) as caught:
                extract_features(payload)
            self.assertIn(name, str(caught.exception))

    def test_empty_object(self):
        with self.assertRaises(FeatureExtractionError):
            extract_features({})


class InvalidValueTests(unittest.TestCase):
    def test_packet_size_must_be_positive(self):
        for bad in (0, -1, -0.1):
            with self.assertRaises(FeatureExtractionError):
                extract_features({"packet_size": bad, "port": 80, "frequency": 5})

    def test_port_out_of_range(self):
        for bad in (0, 65536, -1):
            with self.assertRaises(FeatureExtractionError):
                extract_features({"packet_size": 120, "port": bad, "frequency": 5})

    def test_port_must_be_a_whole_number(self):
        with self.assertRaises(FeatureExtractionError):
            extract_features({"packet_size": 120, "port": 80.5, "frequency": 5})

    def test_frequency_cannot_be_negative(self):
        with self.assertRaises(FeatureExtractionError):
            extract_features({"packet_size": 120, "port": 80, "frequency": -1})

    def test_non_numeric_and_boolean_values(self):
        bad_rows = (
            {"packet_size": "120", "port": 80, "frequency": 5},
            {"packet_size": True, "port": 80, "frequency": 5},
            {"packet_size": 120, "port": "80", "frequency": 5},
            {"packet_size": 120, "port": False, "frequency": 5},
            {"packet_size": 120, "port": 80, "frequency": "5"},
            {"packet_size": 120, "port": 80, "frequency": None},
        )
        for payload in bad_rows:
            with self.assertRaises(FeatureExtractionError):
                extract_features(payload)

    def test_non_finite_numbers(self):
        for name, bad in (
            ("packet_size", math.nan),
            ("packet_size", math.inf),
            ("frequency", math.inf),
            ("port", math.nan),
        ):
            payload = dict(ESP32_MESSAGE)
            payload[name] = bad
            with self.assertRaises(FeatureExtractionError):
                extract_features(payload)


class MalformedInputTests(unittest.TestCase):
    def test_invalid_json_text(self):
        for text in ("", "{", "not json", "{packet_size: 120}"):
            with self.assertRaises(FeatureExtractionError) as caught:
                extract_features(text)
            self.assertIn("malformed JSON", str(caught.exception))

    def test_json_that_is_not_an_object(self):
        for text in ("null", "[]", "120", '"ESP32-1"'):
            with self.assertRaises(FeatureExtractionError):
                extract_features(text)

    def test_python_values_that_are_not_objects(self):
        for value in (None, [], 120, 80.0):
            with self.assertRaises(FeatureExtractionError):
                extract_features(value)


if __name__ == "__main__":
    unittest.main()
