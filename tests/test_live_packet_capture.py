"""Focused tests for the isolated Scapy/Npcap visualization stream."""

from datetime import datetime, timezone
from threading import Event, Lock
from types import SimpleNamespace
import time
import unittest
from unittest.mock import patch

from gateway.live_packet_capture import LivePacketCapture, MAX_PACKET_EVENTS


class FakePacket:
    def __init__(self, timestamp=1_800_000_000.25, payload=b"packet"):
        self.time = timestamp
        self.payload = payload
        self.layers = {
            "Ether": SimpleNamespace(
                src="02:00:00:00:00:01",
                dst="02:45:53:50:31:01",
            ),
            "IP": SimpleNamespace(src="192.0.2.1", dst="192.0.2.10", proto=6),
            "TCP": SimpleNamespace(sport=5000, dport=45000),
        }

    def __bytes__(self):
        return self.payload

    def getlayer(self, name):
        return self.layers.get(name)


def ethernet2_interface():
    return SimpleNamespace(
        name="Test Ethernet Adapter",
        description="Synthetic Ethernet Adapter",
        network_name=r"\Device\NPF_{00000000-0000-4000-8000-000000000001}",
        index=42,
        ip="192.0.2.1",
        mac="02:00:00:00:00:01",
    )


class LivePacketCaptureTests(unittest.TestCase):
    def test_packet_event_keeps_actual_metadata_and_direction(self):
        capture = LivePacketCapture()
        packet = FakePacket()

        self.assertTrue(capture.ingest_packet(packet))
        event = capture.snapshot()["packet_events"][0]

        self.assertEqual(event["timestamp"], datetime.fromtimestamp(
            packet.time, timezone.utc
        ).isoformat().replace("+00:00", "Z"))
        self.assertEqual(event["timestamp_epoch"], packet.time)
        self.assertEqual(event["source_ip"], "192.0.2.1")
        self.assertEqual(event["destination_ip"], "192.0.2.10")
        self.assertEqual(event["source_mac"], "02:00:00:00:00:01")
        self.assertEqual(event["destination_mac"], "02:45:53:50:31:01")
        self.assertEqual(event["protocol"], "TCP")
        self.assertEqual(event["packet_size"], len(bytes(packet)))
        self.assertEqual(event["direction"], "outbound")
        self.assertEqual(event["source_port"], 5000)
        self.assertEqual(capture.snapshot()["packet_event_count"], 1)

    def test_packet_without_ethernet_layer_keeps_mac_unavailable(self):
        capture = LivePacketCapture()
        packet = FakePacket()
        packet.layers.pop("Ether")

        self.assertTrue(capture.ingest_packet(packet))
        event = capture.snapshot()["packet_events"][0]

        self.assertIsNone(event["source_mac"])
        self.assertIsNone(event["destination_mac"])
        self.assertEqual(event["direction"], "unknown")

    def test_udp_arp_ipv6_and_portless_events_are_preserved(self):
        capture = LivePacketCapture()
        udp = FakePacket(timestamp=1_800_000_001.25)
        udp.layers["TCP"] = None
        udp.layers["UDP"] = SimpleNamespace(sport=53, dport=53000)
        arp = FakePacket(timestamp=1_800_000_002.25)
        arp.layers = {"Ether": arp.layers["Ether"], "ARP": SimpleNamespace()}
        ipv6 = FakePacket(timestamp=1_800_000_003.25)
        ipv6.layers = {
            "Ether": ipv6.layers["Ether"],
            "IPv6": SimpleNamespace(src="2001:db8::1", dst="2001:db8::2"),
        }

        for packet in (udp, arp, ipv6):
            self.assertTrue(capture.ingest_packet(packet))
        udp_event, arp_event, ipv6_event = capture.snapshot()["packet_events"]

        self.assertEqual(udp_event["protocol"], "UDP")
        self.assertEqual(udp_event["destination_port"], 53000)
        self.assertEqual(arp_event["protocol"], "ARP")
        self.assertIsNone(arp_event["source_ip"])
        self.assertIsNone(arp_event["source_port"])
        self.assertEqual(ipv6_event["protocol"], "IPv6")
        self.assertEqual(ipv6_event["source_ip"], "2001:db8::1")
        self.assertIsNone(ipv6_event["destination_port"])

    def test_capture_uses_one_managed_thread_and_deduplicates_repeat(self):
        packet = FakePacket()
        callback_ready = Event()
        thread_ids = set()
        thread_ids_lock = Lock()

        def fake_sniff(*, iface, prn, store, timeout):
            self.assertEqual(
                iface,
                r"\Device\NPF_{00000000-0000-4000-8000-000000000001}",
            )
            self.assertFalse(store)
            self.assertEqual(timeout, 0.5)
            with thread_ids_lock:
                thread_ids.add(__import__("threading").get_ident())
            prn(packet)
            callback_ready.set()
            time.sleep(0.005)

        capture = LivePacketCapture(
            interface_provider=lambda: [ethernet2_interface()],
            sniffer=fake_sniff,
        )
        capture.start()
        capture.start()
        self.assertTrue(callback_ready.wait(1))
        time.sleep(0.025)
        capture.stop()

        self.assertEqual(len(thread_ids), 1)
        self.assertEqual(len(capture.snapshot()["packet_events"]), 1)

    def test_capture_logs_interface_worker_liveness_and_observation_counts(self):
        packet = FakePacket()
        capture = None

        def fake_sniff(*, iface, prn, store, timeout):
            self.assertEqual(
                iface,
                r"\Device\NPF_{00000000-0000-4000-8000-000000000001}",
            )
            prn(packet)
            capture._stop_event.set()

        capture = LivePacketCapture(
            interface_provider=lambda: [ethernet2_interface()],
            sniffer=fake_sniff,
        )
        with self.assertLogs("gateway.live_packet_capture", level="INFO") as logs:
            capture.start()
            capture._thread.join(timeout=1)

        output = "\n".join(logs.output)
        self.assertIn("LivePacketCapture.start requested", output)
        self.assertIn("capture worker started; alive=True", output)
        self.assertIn("sniff(iface=", output)
        self.assertIn("NPF_{00000000-0000-4000-8000-000000000001}", output)
        self.assertIn("packets_received=1 observations_added=1", output)
        self.assertEqual(capture.snapshot()["packet_event_count"], 1)

    def test_capture_logs_full_sniff_exception_traceback(self):
        capture = LivePacketCapture(
            interface_provider=lambda: [ethernet2_interface()],
            sniffer=lambda **_kwargs: (_ for _ in ()).throw(
                OSError("adapter open failed")
            ),
        )
        with self.assertLogs("gateway.live_packet_capture", level="ERROR") as logs:
            capture.start()
            capture._thread.join(timeout=1)

        output = "\n".join(logs.output)
        self.assertIn("OSError: adapter open failed", output)
        self.assertIn("Traceback (most recent call last)", output)
        self.assertIn("sniff_iface=", output)
        self.assertIn("NPF_{00000000-0000-4000-8000-000000000001}", output)

    def test_only_verified_ethernet2_interface_is_accepted(self):
        interface = ethernet2_interface()
        interface.ip = "192.0.2.72"
        capture = LivePacketCapture(
            interface_provider=lambda: [interface],
            sniffer=lambda **_kwargs: self.fail("unverified interface captured"),
        )
        capture.start()
        capture._thread.join(timeout=1)

        status = capture.snapshot()["status"]
        self.assertEqual(status["status"], "error")
        self.assertIn("Verified configured Scapy/Npcap interface", status["reason"])

    def test_interface_verification_uses_configured_ip_and_mac(self):
        interface = ethernet2_interface()
        interface.ip = "10.20.30.1"
        interface.mac = "02:00:00:00:00:01"
        capture = LivePacketCapture(interface_provider=lambda: [interface])

        with (
            patch("gateway.live_packet_capture.ETHERNET2_IP", "10.20.30.1"),
            patch("gateway.live_packet_capture.ETHERNET2_MAC", "02:00:00:00:00:01"),
        ):
            self.assertIs(capture._resolve_interface(), interface)

    def test_friendly_alias_without_npcap_name_is_rejected(self):
        interface = ethernet2_interface()
        interface.network_name = None
        capture = LivePacketCapture(
            interface_provider=lambda: [interface],
            sniffer=lambda **_kwargs: self.fail("unresolved interface captured"),
        )
        capture.start()
        capture._thread.join(timeout=1)

        status = capture.snapshot()["status"]
        self.assertEqual(status["status"], "error")
        self.assertIn("Verified configured Scapy/Npcap interface", status["reason"])

    def test_duplicate_identity_is_not_counted_twice_but_new_time_is(self):
        capture = LivePacketCapture()
        first = FakePacket(timestamp=1_800_000_000.25)
        repeat = FakePacket(timestamp=1_800_000_000.25)
        later = FakePacket(timestamp=1_800_000_000.50)

        self.assertTrue(capture.ingest_packet(first))
        self.assertFalse(capture.ingest_packet(repeat))
        self.assertTrue(capture.ingest_packet(later))
        self.assertEqual(len(capture.snapshot()["packet_events"]), 2)

    def test_packet_history_is_bounded(self):
        capture = LivePacketCapture()
        for index in range(MAX_PACKET_EVENTS + 5):
            capture.ingest_packet(FakePacket(
                timestamp=1_800_000_000 + index,
                payload=f"packet-{index}".encode(),
            ))
        events = capture.snapshot()["packet_events"]

        self.assertEqual(len(events), MAX_PACKET_EVENTS)
        self.assertEqual(events[-1]["event_id"], MAX_PACKET_EVENTS + 5)

    def test_snapshot_cursor_assigns_events_to_only_one_window(self):
        capture = LivePacketCapture()
        capture.ingest_packet(FakePacket(timestamp=1_800_000_000.0))
        first_cursor = capture.event_cursor()
        capture.ingest_packet(FakePacket(timestamp=1_800_000_001.0))
        first = capture.snapshot_since(first_cursor)
        second_cursor = first["to_event_id"]
        capture.ingest_packet(FakePacket(timestamp=1_800_000_002.0))
        second = capture.snapshot_since(second_cursor)

        self.assertEqual([event["event_id"] for event in first["events"]], [2])
        self.assertEqual([event["event_id"] for event in second["events"]], [3])
        self.assertTrue(first["event_sequence_complete"])
        self.assertTrue(second["event_sequence_complete"])

    def test_snapshot_reports_ring_buffer_eviction_as_missing_ids(self):
        capture = LivePacketCapture()
        for index in range(MAX_PACKET_EVENTS + 3):
            capture.ingest_packet(FakePacket(
                timestamp=1_800_000_000 + index,
                payload=f"evict-{index}".encode(),
            ))

        snapshot = capture.snapshot_since(0)

        self.assertEqual(snapshot["missing_event_count"], 3)
        self.assertFalse(snapshot["event_sequence_complete"])
        self.assertEqual(snapshot["events"][0]["event_id"], 4)

    def test_collect_window_uses_one_cursor_and_reports_capture_status(self):
        capture = LivePacketCapture()
        capture.ingest_packet(FakePacket(timestamp=1_800_000_000.0))
        cursor = capture.event_cursor()
        clock = [0.0]

        def sleep(seconds):
            clock[0] += seconds
            capture.ingest_packet(FakePacket(timestamp=1_800_000_001.0))

        window = capture.collect_window(
            cursor,
            5,
            monotonic=lambda: clock[0],
            sleep=sleep,
        )

        self.assertEqual(window["measurement_status"], "captured")
        self.assertEqual(window["elapsed_seconds"], 5)
        self.assertEqual([event["event_id"] for event in window["events"]], [2])
        self.assertEqual(window["capture_completeness"], "event_sequence_observed")

    def test_capture_error_makes_window_unevaluated(self):
        capture = LivePacketCapture()
        capture.ingest_packet(FakePacket(timestamp=1_800_000_000.0))
        cursor = capture.event_cursor()
        capture._status_update("error", "simulated capture failure")
        clock = iter((0.0, 5.0))

        window = capture.collect_window(
            cursor,
            5,
            monotonic=lambda: next(clock),
            sleep=lambda _seconds: None,
        )

        self.assertEqual(window["measurement_status"], "unevaluated")
        self.assertIn("simulated capture failure", window["measurement_reason"])


if __name__ == "__main__":
    unittest.main()
