"""Turn one ESP32 telemetry message into three numbers for the model.

The ESP32 reports these values in JSON. They are application readings,
not measurements taken from captured Ethernet frames.

Later, Isolation Forest will expect one row of numbers in this order:
packet_size, port, frequency.
"""

import json
import math

# Fixed column order for Scikit-learn. Do not reorder these.
FEATURE_NAMES = ("packet_size", "port", "frequency")


class FeatureExtractionError(Exception):
    """The message cannot be turned into the three model features."""


def extract_features(message):
    """Return [packet_size, port, frequency] as finite floats.

    `message` may be the dictionary the receiver already parsed, or the
    raw JSON text. Invalid input raises FeatureExtractionError.
    """
    payload = _as_object(message)

    packet_size = _finite_number(payload, "packet_size")
    port = _port_number(payload)
    frequency = _finite_number(payload, "frequency")

    if packet_size <= 0:
        raise FeatureExtractionError("packet_size must be a positive number")
    if frequency < 0:
        raise FeatureExtractionError("frequency must be a non-negative number")

    return [packet_size, float(port), frequency]


def _as_object(message):
    if isinstance(message, str):
        try:
            message = json.loads(message)
        except json.JSONDecodeError as error:
            raise FeatureExtractionError("malformed JSON") from error

    if not isinstance(message, dict):
        raise FeatureExtractionError("telemetry must be a JSON object")
    return message


def _finite_number(payload, name):
    if name not in payload:
        raise FeatureExtractionError(f"missing {name}")

    value = payload[name]
    # bool is a subclass of int, so reject it before the number check.
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise FeatureExtractionError(f"{name} must be a number")
    if isinstance(value, float) and not math.isfinite(value):
        raise FeatureExtractionError(f"{name} must be a finite number")
    return float(value)


def _port_number(payload):
    if "port" not in payload:
        raise FeatureExtractionError("missing port")

    value = payload["port"]
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise FeatureExtractionError("port must be an integer")
    if isinstance(value, float):
        if not math.isfinite(value) or not value.is_integer():
            raise FeatureExtractionError("port must be an integer")

    port = int(value)
    if port < 1 or port > 65535:
        raise FeatureExtractionError("port must be from 1 to 65535")
    return port
