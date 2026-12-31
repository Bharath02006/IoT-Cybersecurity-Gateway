"""Checks for gateway.detector.

The rows below are small artificial numbers created for these tests.
They are not captured network traffic, and they do not train a saved model.
"""

import math
import unittest

from gateway.detector import AnomalyDetector, DetectorError
from gateway.features import FEATURE_NAMES


def artificial_normal_rows():
    """A tight cloud around packet size 120, port 80, and frequency 5.

    Port stays at 80 so this small test set has one normal region.
    These numbers exist only in this test.
    """
    rows = []
    for packet_size in range(110, 131, 2):
        for frequency in (4, 5, 6):
            rows.append([float(packet_size), 80.0, float(frequency)])
    return rows


class TrainingTests(unittest.TestCase):
    def test_feature_order_matches_feature_extraction(self):
        self.assertEqual(AnomalyDetector.feature_names, FEATURE_NAMES)
        self.assertEqual(FEATURE_NAMES, ("packet_size", "port", "frequency"))

    def test_fit_marks_the_detector_trained(self):
        detector = AnomalyDetector(random_state=42)
        self.assertFalse(detector.is_trained)
        returned = detector.fit(artificial_normal_rows())
        self.assertIs(returned, detector)
        self.assertTrue(detector.is_trained)

    def test_same_random_state_repeats_the_prediction(self):
        rows = artificial_normal_rows()
        samples = [[120.0, 80.0, 5.0], [9000.0, 65535.0, 500.0]]
        first = AnomalyDetector(random_state=42).fit(rows).predict(samples)
        second = AnomalyDetector(random_state=42).fit(rows).predict(samples)
        self.assertEqual(first, second)


class PredictionTests(unittest.TestCase):
    def setUp(self):
        self.detector = AnomalyDetector(random_state=42).fit(artificial_normal_rows())

    def test_labels_are_normal_or_anomaly(self):
        labels = self.detector.predict(
            [
                [120.0, 80.0, 5.0],
                [9000.0, 65535.0, 500.0],
            ]
        )
        self.assertEqual(labels, [1, -1])

    def test_decision_function_scores_the_outlier_lower(self):
        normal_score, anomaly_score = self.detector.decision_function(
            [
                [120.0, 80.0, 5.0],
                [9000.0, 65535.0, 500.0],
            ]
        )
        self.assertIsInstance(normal_score, float)
        self.assertIsInstance(anomaly_score, float)
        self.assertGreater(normal_score, anomaly_score)
        self.assertGreater(normal_score, 0)
        self.assertLess(anomaly_score, 0)


class InvalidTrainingTests(unittest.TestCase):
    def test_empty_training_data(self):
        for samples in ([], tuple()):
            with self.assertRaises(DetectorError) as caught:
                AnomalyDetector().fit(samples)
            self.assertIn("empty", str(caught.exception))

    def test_training_data_must_be_two_dimensional(self):
        for samples in (None, "120,80,5", [120.0, 80.0, 5.0], [[120.0, 80.0, 5.0], 5]):
            with self.assertRaises(DetectorError):
                AnomalyDetector().fit(samples)

    def test_training_rows_must_have_three_features(self):
        with self.assertRaises(DetectorError) as caught:
            AnomalyDetector().fit([[120.0, 80.0], [130.0, 443.0]])
        self.assertIn("packet_size, port, frequency", str(caught.exception))

    def test_training_values_must_be_finite_numbers(self):
        base = [120.0, 80.0, 5.0]
        for index, bad in enumerate(("120", True, None, math.nan, math.inf)):
            row = list(base)
            row[index % 3] = bad
            with self.assertRaises(DetectorError):
                AnomalyDetector().fit([row, [110.0, 80.0, 5.0]])

    def test_failed_training_does_not_mark_the_detector_trained(self):
        detector = AnomalyDetector()
        with self.assertRaises(DetectorError):
            detector.fit([])
        self.assertFalse(detector.is_trained)


class PredictionGuardTests(unittest.TestCase):
    def test_predict_before_training(self):
        detector = AnomalyDetector()
        with self.assertRaises(DetectorError) as caught:
            detector.predict([[120.0, 80.0, 5.0]])
        self.assertIn("before training", str(caught.exception))

    def test_score_before_training(self):
        detector = AnomalyDetector()
        with self.assertRaises(DetectorError):
            detector.decision_function([[120.0, 80.0, 5.0]])


if __name__ == "__main__":
    unittest.main()
