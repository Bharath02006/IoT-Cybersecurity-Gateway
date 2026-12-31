"""Bounded Scapy/Npcap packet stream used only for dashboard visualization."""

from collections import OrderedDict, deque
from datetime import datetime, timezone
from hashlib import sha256
import logging
import math
from threading import Event, Lock, Thread, current_thread
import time

from gateway.network_config import (
    ADAPTER_DESCRIPTION,
    ADAPTER_INDEX,
    ADAPTER_NAME,
    LAPTOP_IP,
    LAPTOP_MAC,
)


ETHERNET2_NAME = ADAPTER_NAME
ETHERNET2_DESCRIPTION = ADAPTER_DESCRIPTION
ETHERNET2_INDEX = ADAPTER_INDEX
ETHERNET2_IP = LAPTOP_IP
ETHERNET2_MAC = LAPTOP_MAC
MAX_PACKET_EVENTS = 600
MAX_RECENT_IDENTITIES = 2048
_LOGGER = logging.getLogger(__name__)
_LOGGER.setLevel(logging.INFO)
_LOGGER.propagate = False
if not _LOGGER.handlers:
    _diagnostic_handler = logging.StreamHandler()
    _diagnostic_handler.setLevel(logging.INFO)
    _diagnostic_handler.setFormatter(logging.Formatter(
        "%(asctime)s %(levelname)s %(name)s: %(message)s"
    ))
    _LOGGER.addHandler(_diagnostic_handler)


class LivePacketCapture:
    """Own one capture thread and expose its actual packet events as a ring buffer."""

    def __init__(self, *, interface_provider=None, sniffer=None):
        self._interface_provider = interface_provider
        self._sniffer = sniffer
        self._lock = Lock()
        self._stop_event = Event()
        self._thread = None
        self._events = deque(maxlen=MAX_PACKET_EVENTS)
        self._identities = OrderedDict()
        self._next_event_id = 1
        self._status = {
            "status": "stopped",
            "reason": "Live packet capture has not been started.",
            "interface": ETHERNET2_NAME,
            "updated_at": None,
        }

    def start(self):
        _LOGGER.info(
            "LivePacketCapture.start requested; existing_worker_alive=%s",
            self._thread is not None and self._thread.is_alive(),
        )
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return self._status_copy()
            self._stop_event.clear()
            self._events.clear()
            self._identities.clear()
            self._status = {
                "status": "starting",
                "reason": None,
                "interface": ETHERNET2_NAME,
                "updated_at": None,
            }
            thread = Thread(
                target=self._capture_loop,
                daemon=True,
                name="configured-adapter-scapy-visualization",
            )
            self._thread = thread
        try:
            thread.start()
        except RuntimeError as error:
            with self._lock:
                self._status_update("unavailable", str(error))
        return self.snapshot()["status"]

    def stop(self, timeout=2.0):
        self._stop_event.set()
        with self._lock:
            thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=max(0.0, timeout))
        with self._lock:
            if thread is None or not thread.is_alive():
                if self._status["status"] not in ("unavailable", "error"):
                    self._status_update("stopped", "Live packet capture is stopped.")
            return self._status_copy()

    def snapshot(self):
        with self._lock:
            return {
                "status": self._status_copy(),
                "packet_events": list(self._events),
                "packet_event_count": self._next_event_id - 1,
            }

    def event_cursor(self):
        """Return the newest assigned event ID for the next window boundary."""
        with self._lock:
            return self._next_event_id - 1

    def snapshot_since(self, event_id):
        """Return retained events after ``event_id`` and report any ring gap.

        Event IDs are assigned by the single capture thread. A caller can use
        the returned cursor as the next window's lower boundary, so an event is
        never included in two adjacent windows.
        """
        if isinstance(event_id, bool) or not isinstance(event_id, int) or event_id < 0:
            raise ValueError("event_id must be a non-negative integer")
        with self._lock:
            latest = self._next_event_id - 1
            events = [event.copy() for event in self._events if event["event_id"] > event_id]
            oldest = self._events[0]["event_id"] if self._events else latest + 1
            first_expected = event_id + 1
            missing_count = max(0, min(latest, oldest - 1) - event_id)
            if events and events[0]["event_id"] > first_expected:
                missing_count = max(missing_count, events[0]["event_id"] - first_expected)
            status = self._status_copy()
            return {
                "events": events,
                "from_event_id": event_id,
                "to_event_id": latest,
                "first_event_id": events[0]["event_id"] if events else None,
                "last_event_id": events[-1]["event_id"] if events else None,
                "missing_event_count": missing_count,
                "event_sequence_complete": missing_count == 0,
                "capture_status": status,
                "interface": {
                    "name": status.get("interface"),
                    "description": ETHERNET2_DESCRIPTION,
                    "index": status.get("interface_index"),
                    "ip": ETHERNET2_IP,
                    "mac": ETHERNET2_MAC,
                },
            }

    def collect_window(
        self,
        event_id,
        duration_seconds=5.0,
        *,
        stop_event=None,
        monotonic=time.monotonic,
        sleep=time.sleep,
    ):
        """Collect one time-bounded view from this service's existing thread."""
        if (
            isinstance(duration_seconds, bool)
            or not isinstance(duration_seconds, (int, float))
            or not math.isfinite(duration_seconds)
            or duration_seconds <= 0
        ):
            raise ValueError("duration_seconds must be a positive finite number")
        started = monotonic()
        start_status = self.snapshot()["status"]
        interrupted = False
        if stop_event is None:
            sleep(duration_seconds)
        else:
            interrupted = stop_event.wait(duration_seconds)
        elapsed = monotonic() - started
        snapshot = self.snapshot_since(event_id)
        reason = None
        if start_status.get("status") != "available":
            reason = start_status.get("reason") or "capture service is not available at window start"
        elif interrupted:
            reason = "window was interrupted by monitoring shutdown"
        elif elapsed <= 0 or not math.isfinite(elapsed):
            reason = "window elapsed time is invalid"
        elif snapshot["capture_status"].get("status") != "available":
            reason = snapshot["capture_status"].get("reason") or "capture service failed during window"
        elif not snapshot["event_sequence_complete"]:
            reason = "Scapy event history lost one or more event IDs during the window"
        return _window_result(snapshot, started, elapsed, reason)

    def ingest_packet(self, packet):
        """Convert one Scapy packet while retaining only data actually present."""
        try:
            raw = bytes(packet)
            packet_time = float(packet.time)
            if not raw or packet_time <= 0:
                return False
            timestamp = datetime.fromtimestamp(
                packet_time, timezone.utc
            ).isoformat().replace("+00:00", "Z")
            identity = sha256(repr(packet.time).encode("ascii") + raw).digest()
            with self._lock:
                if identity in self._identities:
                    return False
                self._identities[identity] = None
                while len(self._identities) > MAX_RECENT_IDENTITIES:
                    self._identities.popitem(last=False)
                event = _packet_event(
                    packet,
                    timestamp=timestamp,
                    timestamp_epoch=packet_time,
                    packet_size=len(raw),
                    event_id=self._next_event_id,
                )
                self._next_event_id += 1
                self._events.append(event)
                self._status_update("available", None)
            return True
        except (AttributeError, TypeError, ValueError, OSError):
            return False

    def _capture_loop(self):
        interface = None
        sniff_interface = None
        total_received = 0
        total_added = 0
        try:
            _LOGGER.info(
                "Scapy capture worker started; alive=%s",
                current_thread().is_alive(),
            )
            interface = self._resolve_interface()
            sniff_interface = _npcap_interface_name(interface)
            sniff = self._get_sniffer()
            _LOGGER.info(
                "Scapy capture worker resolved adapter=%r Npcap interface argument=%r",
                getattr(interface, "name", None),
                sniff_interface,
            )
            with self._lock:
                self._status.update({
                    "status": "available",
                    "reason": None,
                    "interface": ETHERNET2_NAME,
                    "interface_index": ETHERNET2_INDEX,
                    "updated_at": _utc_now(),
                })
            while not self._stop_event.is_set():
                call_counts = {"received": 0, "added": 0}

                def observe(packet):
                    call_counts["received"] += 1
                    if self.ingest_packet(packet):
                        call_counts["added"] += 1

                _LOGGER.info(
                    "Calling Scapy sniff(iface=%r); capture worker alive=%s",
                    sniff_interface,
                    current_thread().is_alive(),
                )
                sniff(
                    iface=sniff_interface,
                    prn=observe,
                    store=False,
                    timeout=0.5,
                )
                total_received += call_counts["received"]
                total_added += call_counts["added"]
                _LOGGER.info(
                    "Scapy sniff returned; packets_received=%d observations_added=%d "
                    "totals_received=%d totals_added=%d worker_alive=%s",
                    call_counts["received"],
                    call_counts["added"],
                    total_received,
                    total_added,
                    current_thread().is_alive(),
                )
            _LOGGER.info(
                "Scapy capture worker stopped; totals_received=%d totals_added=%d",
                total_received,
                total_added,
            )
        except Exception as error:
            _LOGGER.exception(
                "Scapy capture worker failed; adapter=%r sniff_iface=%r "
                "totals_received=%d totals_added=%d",
                getattr(interface, "name", None),
                sniff_interface,
                total_received,
                total_added,
            )
            with self._lock:
                self._status_update("error", str(error))

    def _resolve_interface(self):
        provider = self._interface_provider or _scapy_interfaces
        interfaces = provider()
        for interface in interfaces:
            if (
                getattr(interface, "name", None) == ETHERNET2_NAME
                and getattr(interface, "description", None) == ETHERNET2_DESCRIPTION
                and getattr(interface, "index", None) == ETHERNET2_INDEX
                and str(getattr(interface, "ip", "")).strip() == ETHERNET2_IP
                and str(getattr(interface, "mac", "")).lower() == ETHERNET2_MAC
                and _npcap_interface_name(interface) is not None
            ):
                return interface
        raise RuntimeError(
            "Verified configured Scapy/Npcap interface was not found "
            "(expected adapter, index, IP, and MAC did not all match)."
        )

    def _get_sniffer(self):
        if self._sniffer is not None:
            return self._sniffer
        from scapy.all import sniff

        return sniff

    def _status_update(self, status, reason):
        self._status.update({
            "status": status,
            "reason": reason,
            "updated_at": _utc_now(),
        })

    def _status_copy(self):
        return dict(self._status)


def _scapy_interfaces():
    from scapy.all import conf

    return list(conf.ifaces.values())


def _npcap_interface_name(interface):
    """Return Scapy's Npcap device path, not the Windows friendly alias."""
    if isinstance(interface, str):
        name = interface
    else:
        name = getattr(interface, "network_name", None)
    if isinstance(name, str) and name.startswith("\\Device\\NPF_"):
        return name
    return None


def _window_result(snapshot, started, elapsed, reason):
    valid = reason is None
    return {
        **snapshot,
        "started_monotonic": started,
        "elapsed_seconds": elapsed,
        "measurement_status": "captured" if valid else "unevaluated",
        "measurement_reason": reason,
        "capture_completeness": "event_sequence_observed" if valid else "unknown",
        "is_lower_bound": True,
    }


def _packet_event(packet, *, timestamp, timestamp_epoch, packet_size, event_id):
    def layer(name):
        try:
            return packet.getlayer(name)
        except (AttributeError, IndexError, TypeError):
            return None

    ipv4 = layer("IP")
    ipv6 = layer("IPv6")
    network = ipv4 if ipv4 is not None else ipv6
    tcp = layer("TCP")
    udp = layer("UDP")
    arp = layer("ARP")
    icmp = layer("ICMP")
    if tcp is not None:
        protocol = "TCP"
    elif udp is not None:
        protocol = "UDP"
    elif icmp is not None:
        protocol = "ICMP"
    elif arp is not None:
        protocol = "ARP"
    elif ipv6 is not None:
        protocol = "IPv6"
    elif ipv4 is not None:
        protocol = str(getattr(ipv4, "proto", "IP"))
    else:
        protocol = "Other"
    tcp_flags = None
    if tcp is not None:
        flag_value = getattr(tcp, "flags", None)
        if flag_value is not None:
            tcp_flags = []
            for flag, name in ((0x02, "SYN"), (0x10, "ACK"), (0x04, "RST")):
                if int(flag_value) & flag:
                    tcp_flags.append(name)

    ethernet = layer("Ether")
    source_mac = str(getattr(ethernet, "src", "")).lower() or None
    destination_mac = str(getattr(ethernet, "dst", "")).lower() or None
    if source_mac == ETHERNET2_MAC and destination_mac != ETHERNET2_MAC:
        direction = "outbound"
    elif destination_mac == ETHERNET2_MAC and source_mac != ETHERNET2_MAC:
        direction = "inbound"
    else:
        direction = "unknown"

    return {
        "event_id": event_id,
        "timestamp": timestamp,
        "timestamp_epoch": timestamp_epoch,
        "source_ip": getattr(network, "src", None) if network else None,
        "destination_ip": getattr(network, "dst", None) if network else None,
        "source_mac": source_mac,
        "destination_mac": destination_mac,
        "protocol": protocol,
        "packet_size": packet_size,
        "direction": direction,
        "source_port": getattr(tcp if tcp is not None else udp, "sport", None),
        "destination_port": getattr(tcp if tcp is not None else udp, "dport", None),
        "tcp_flags": tcp_flags,
        "capture_source": "scapy_npcap_ethernet2",
    }


def _utc_now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
