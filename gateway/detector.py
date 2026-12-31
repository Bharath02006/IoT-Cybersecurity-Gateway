"""Isolation Forest wrapper for the three telemetry features.

Column order matches gateway.features.FEATURE_NAMES:
packet_size, port, frequency.

This module does not load captured traffic and does not train itself.
The caller supplies the training rows.
"""

import math

from sklearn.ensemble import IsolationForest

from gateway.features import FEATURE_NAMES


class DetectorError(Exception):
    """Training data or a prediction request cannot be used."""


class AnomalyDetector:
    """Train on normal feature rows, then label later rows.

    predict() uses Scikit-learn's labels: 1 normal, -1 anomaly.
    decision_function() returns Scikit-learn's score. A higher score is
    more normal. A lower score, often below zero, is more anomalous.
    """

    feature_names = FEATURE_NAMES

    def __init__(self, random_state=42, contamination="auto", n_estimators=100):
        self.random_state = random_state
        self.contamination = contamination
        self.n_estimators = n_estimators
        self._model = None

    @property
    def is_trained(self):
        return self._model is not None

    def fit(self, samples):
        """Train on a two-dimensional array of normal feature rows."""
        rows = _rows(samples, "training data")
        model = IsolationForest(
            n_estimators=self.n_estimators,
            contamination=self.contamination,
            random_state=self.random_state,
        )
        try:
            model.fit(rows)
        except ValueError as error:
            raise DetectorError("Isolation Forest could not train on this data") from error
        self._model = model
        return self

    def predict(self, samples):
        """Return 1 for each normal row and -1 for each anomaly."""
        model = self._trained_model()
        rows = _rows(samples, "samples")
        return [int(label) for label in model.predict(rows)]

    def decision_function(self, samples):
        """Return one score per row. Higher means more normal."""
        model = self._trained_model()
        rows = _rows(samples, "samples")
        return [float(score) for score in model.decision_function(rows)]

    def _trained_model(self):
        if self._model is None:
            raise DetectorError("prediction requested before training")
        return self._model


def _rows(samples, kind):
    """Copy samples into a list of [packet_size, port, frequency] floats."""
    if isinstance(samples, (str, bytes)) or samples is None:
        raise DetectorError(f"{kind} must be a two-dimensional array")

    if hasattr(samples, "shape") and hasattr(samples, "tolist"):
        shape = tuple(samples.shape)
        if len(shape) != 2:
            raise DetectorError(f"{kind} must be a two-dimensional array")
        if shape[0] == 0:
            raise DetectorError(f"{kind} is empty")
        if shape[1] != len(FEATURE_NAMES):
            raise DetectorError(_column_message(kind))
        raw_rows = samples.tolist()
    elif isinstance(samples, (list, tuple)):
        if len(samples) == 0:
            raise DetectorError(f"{kind} is empty")
        raw_rows = []
        for row in samples:
            if isinstance(row, (str, bytes)) or not isinstance(row, (list, tuple)):
                raise DetectorError(f"{kind} must be a two-dimensional array")
            if len(row) != len(FEATURE_NAMES):
                raise DetectorError(_column_message(kind))
            raw_rows.append(row)
    else:
        raise DetectorError(f"{kind} must be a two-dimensional array")

    cleaned = []
    for row_number, row in enumerate(raw_rows, start=1):
        cleaned.append(
            [
                _finite_number(value, row_number, name)
                for value, name in zip(row, FEATURE_NAMES)
            ]
        )
    return cleaned


def _column_message(kind):
    order = ", ".join(FEATURE_NAMES)
    return f"{kind} must have {len(FEATURE_NAMES)} columns in this order: {order}"


def _finite_number(value, row_number, name):
    if isinstance(value, bool) or isinstance(value, (str, bytes)):
        raise DetectorError(f"row {row_number} {name} must be a finite number")
    try:
        number = float(value)
    except (TypeError, ValueError) as error:
        raise DetectorError(f"row {row_number} {name} must be a finite number") from error
    if not math.isfinite(number):
        raise DetectorError(f"row {row_number} {name} must be a finite number")
    return number
