"""Turn successive configured counter readings into one time window.

The readings come from gateway.link_stats.CounterReading. This module does
not query a network adapter. Counts are the difference from the first
reading to the last. Rates divide those counts by the measured elapsed time.
"""

import math

from gateway.link_stats import CounterReading, LinkStatsError, rates_from_readings


class WindowError(Exception):
    """The readings cannot form a time window."""


def measure_window(readings):
    """Measure the window from the first reading through the last.

    A counter that decreases inside the window is a reset. Counts and rates
    are left empty for that window. At least two readings are required.
    """
    rows = _reading_list(readings)
    if len(rows) < 2:
        raise WindowError("a time window needs at least two readings")

    checked = [_validate_reading(reading, index) for index, reading in enumerate(rows, start=1)]
    elapsed = checked[-1].monotonic_seconds - checked[0].monotonic_seconds

    for previous, current in zip(checked, checked[1:]):
        step = _step_rate(previous, current)
        if step.counter_reset:
            return _empty_measurement(elapsed)

    start = checked[0]
    end = checked[-1]
    rate = _step_rate(start, end)
    received_packets = end.received_packets - start.received_packets
    transmitted_packets = end.transmitted_packets - start.transmitted_packets
    received_bytes = end.received_bytes - start.received_bytes
    transmitted_bytes = end.transmitted_bytes - start.transmitted_bytes
    total_packets = received_packets + transmitted_packets
    total_bytes = received_bytes + transmitted_bytes
    return {
        "elapsed_seconds": rate.elapsed_seconds,
        "counter_reset": False,
        "received_packets": received_packets,
        "transmitted_packets": transmitted_packets,
        "total_packets": total_packets,
        "received_bytes": received_bytes,
        "transmitted_bytes": transmitted_bytes,
        "total_bytes": total_bytes,
        "received_packets_per_second": rate.received_packets_per_second,
        "transmitted_packets_per_second": rate.transmitted_packets_per_second,
        "packets_per_second": rate.packets_per_second,
        "received_bytes_per_second": rate.received_bytes_per_second,
        "transmitted_bytes_per_second": rate.transmitted_bytes_per_second,
        "bytes_per_second": rate.bytes_per_second,
        "received_average_bytes_per_packet": _average(received_bytes, received_packets),
        "transmitted_average_bytes_per_packet": _average(transmitted_bytes, transmitted_packets),
        "average_bytes_per_packet": _average(total_bytes, total_packets),
    }


def _reading_list(readings):
    if isinstance(readings, (str, bytes)) or readings is None:
        raise WindowError("readings must be a sequence of counter readings")
    try:
        return list(readings)
    except TypeError as error:
        raise WindowError("readings must be a sequence of counter readings") from error


def _validate_reading(reading, position):
    if not isinstance(reading, CounterReading):
        raise WindowError(f"reading {position} is not an configured counter reading")
    for name in (
        "received_packets",
        "transmitted_packets",
        "received_bytes",
        "transmitted_bytes",
    ):
        value = getattr(reading, name)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise WindowError(f"reading {position} has an invalid {name}")
    if isinstance(reading.monotonic_seconds, bool) or not isinstance(reading.monotonic_seconds, (int, float)):
        raise WindowError(f"reading {position} has an invalid time")
    if not math.isfinite(reading.monotonic_seconds):
        raise WindowError(f"reading {position} has an invalid time")
    return reading


def _step_rate(previous, current):
    try:
        return rates_from_readings(previous, current)
    except LinkStatsError as error:
        raise WindowError(str(error)) from error


def _average(byte_count, packet_count):
    if packet_count == 0:
        return None
    return byte_count / packet_count


def _empty_measurement(elapsed_seconds):
    return {
        "elapsed_seconds": elapsed_seconds,
        "counter_reset": True,
        "received_packets": None,
        "transmitted_packets": None,
        "total_packets": None,
        "received_bytes": None,
        "transmitted_bytes": None,
        "total_bytes": None,
        "received_packets_per_second": None,
        "transmitted_packets_per_second": None,
        "packets_per_second": None,
        "received_bytes_per_second": None,
        "transmitted_bytes_per_second": None,
        "bytes_per_second": None,
        "received_average_bytes_per_packet": None,
        "transmitted_average_bytes_per_packet": None,
        "average_bytes_per_packet": None,
    }
