"""Mocked serial protocol and lifecycle tests for ESP32-2."""

import json
from queue import Empty, Queue
from threading import Barrier, Event, Lock, Thread
import time
import unittest
from unittest.mock import patch

from gateway.serial_manager import (
    BAUD_RATE,
    Esp32SerialManager,
    SerialManagerError,
)


class FakeSerial:
    def __init__(self, **kwargs):
        self.options = kwargs
        self.messages = Queue()
        self.closed = False
        self.writes = []
        self._write_state_lock = Lock()
        self._active_writes = 0
        self.max_concurrent_writes = 0
        self.write_started = Event()
        self.allow_write = Event()
        self.allow_write.set()
        self.write_error = None

    def readline(self):
        try:
            message = self.messages.get(timeout=0.02)
        except Empty:
            return b""
        if isinstance(message, Exception):
            raise message
        return message

    def write(self, payload):
        with self._write_state_lock:
            self._active_writes += 1
            self.max_concurrent_writes = max(
                self.max_concurrent_writes,
                self._active_writes,
            )
        self.write_started.set()
        try:
            if not self.allow_write.wait(timeout=1.0):
                raise TimeoutError("test serial write was not released")
            time.sleep(0.01)
            if self.write_error is not None:
                raise self.write_error
            self.writes.append(payload)
            return len(payload)
        finally:
            with self._write_state_lock:
                self._active_writes -= 1

    def send(self, payload):
        self.messages.put(json.dumps(payload).encode("utf-8") + b"\n")

    def close(self):
        self.closed = True
        self.messages.put(b"")


class SerialManagerTests(unittest.TestCase):
    def setUp(self):
        self.serial_connections = []
        self.button_callbacks = []
        self.command_ack_callbacks = []

        def serial_factory(**kwargs):
            connection = FakeSerial(**kwargs)
            self.serial_connections.append(connection)
            return connection

        self.manager = Esp32SerialManager(
            serial_factory=serial_factory,
            button_event_callback=self.button_callbacks.append,
            command_ack_callback=self.command_ack_callbacks.append,
        )

    def tearDown(self):
        self.manager.disconnect()

    def _wait_until(self, predicate, timeout=1.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return
            time.sleep(0.005)
        self.fail("serial reader did not reach the expected state")

    def test_operator_connection_uses_115200_and_tracks_heartbeat_and_buttons(self):
        self.assertEqual(self.manager.snapshot()["connection_status"], "disconnected")
        self.assertEqual(self.serial_connections, [])

        self.manager.connect("COM7")
        connection = self.serial_connections[0]
        self.assertEqual(
            connection.options,
            {"port": "COM7", "baudrate": BAUD_RATE, "timeout": 0.25},
        )
        self.assertEqual(self.manager.snapshot()["connection_status"], "connecting")

        connection.send({"v": 1, "device": "ESP32-2", "type": "hello"})
        self._wait_until(
            lambda: self.manager.snapshot()["last_heartbeat"] is not None
        )
        heartbeat = self.manager.snapshot()["last_heartbeat"]
        connection.send({"v": 1, "device": "ESP32-2", "type": "heartbeat"})
        self._wait_until(
            lambda: self.manager.snapshot()["last_message_at"] != heartbeat
        )
        heartbeat = self.manager.snapshot()["last_heartbeat"]

        connection.send(
            {
                "v": 1,
                "device": "ESP32-2",
                "type": "button_pressed",
                "button": 1,
                "seq": 8,
            }
        )
        connection.send(
            {
                "v": 1,
                "device": "ESP32-2",
                "type": "button_pressed",
                "button": 2,
                "seq": 9,
            }
        )
        self._wait_until(
            lambda: len(self.manager.snapshot()["button_events"]) == 2
        )

        status = self.manager.snapshot()
        self.assertEqual(status["connection_status"], "connected")
        self.assertEqual(status["last_heartbeat"], heartbeat)
        self.assertEqual([event["button"] for event in status["button_events"]], [1, 2])
        self.assertEqual([event["sequence"] for event in status["button_events"]], [8, 9])
        self.assertTrue(all(event["received_at"] for event in status["button_events"]))
        self.assertEqual(status["malformed_message_count"], 0)
        self.assertEqual(
            [event["button"] for event in self.button_callbacks],
            [1, 2],
        )

    def test_duplicate_and_invalid_button_events_are_not_dispatched(self):
        self.manager.connect("COM7")
        connection = self.serial_connections[0]
        event = {
            "v": 1,
            "device": "ESP32-2",
            "type": "button_pressed",
            "button": 1,
            "seq": 12,
        }
        connection.send(event)
        connection.send(event)
        connection.send(dict(event, button=2))
        connection.send(dict(event, seq=11))
        connection.send(dict(event, button=3, seq=13))
        connection.send({key: value for key, value in event.items() if key != "seq"})
        self._wait_until(
            lambda: len(self.manager.snapshot()["button_events"]) == 1
            and self.manager.snapshot()["malformed_message_count"] == 2
        )
        self.assertEqual(len(self.button_callbacks), 1)
        self.assertEqual(self.button_callbacks[0]["button"], 1)
        self.assertEqual(self.button_callbacks[0]["sequence"], 12)

    def test_hello_does_not_reset_button_replay_guard(self):
        self.manager.connect("COM7")
        connection = self.serial_connections[0]
        event = {
            "v": 1,
            "device": "ESP32-2",
            "type": "button_pressed",
            "button": 1,
            "seq": 44,
        }
        connection.send(event)
        self._wait_until(lambda: len(self.button_callbacks) == 1)
        connection.send({"v": 1, "device": "ESP32-2", "type": "hello"})
        connection.send(event)
        time.sleep(0.05)
        self.assertEqual(len(self.manager.snapshot()["button_events"]), 1)
        self.assertEqual(len(self.button_callbacks), 1)

    def test_new_serial_connection_resets_button_sequence_epoch(self):
        self.manager.connect("COM7")
        first = self.serial_connections[0]
        first.send({
            "v": 1, "device": "ESP32-2", "type": "button_pressed",
            "button": 1, "seq": 44,
        })
        self._wait_until(lambda: len(self.button_callbacks) == 1)
        self.manager.disconnect()
        self.manager.connect("COM8")
        second = self.serial_connections[1]
        second.send({
            "v": 1, "device": "ESP32-2", "type": "button_pressed",
            "button": 2, "seq": 1,
        })
        self._wait_until(lambda: len(self.button_callbacks) == 2)
        self.assertEqual(self.button_callbacks[-1]["button"], 2)

    def test_failed_reader_start_does_not_reset_existing_sequence_epoch(self):
        class FailingThread:
            def __init__(self, **_kwargs):
                pass

            def start(self):
                raise RuntimeError("thread start failed")

        self.manager._last_button_sequence = 44
        with patch("gateway.serial_manager.Thread", FailingThread):
            with self.assertRaisesRegex(SerialManagerError, "thread start failed"):
                self.manager.connect("COM7")
        self.assertEqual(self.manager._last_button_sequence, 44)

    def test_button_event_without_active_serial_connection_is_not_dispatched(self):
        accepted = self.manager.process_line(json.dumps({
            "v": 1,
            "device": "ESP32-2",
            "type": "button_pressed",
            "button": 1,
            "seq": 1,
        }))
        self.assertTrue(accepted)
        self.assertEqual(self.button_callbacks, [])

    def test_blank_lines_are_ignored_without_counting_as_malformed(self):
        for line in (b"\n", b"\r\n", b" \t\r\n", ""):
            self.assertFalse(self.manager.process_line(line))

        status = self.manager.snapshot()
        self.assertEqual(status["malformed_message_count"], 0)
        self.assertIsNone(status["last_error"])
        self.assertIsNone(status["last_malformed_message"])

    def test_send_indicators_reuses_connection_and_preserves_input_handling(self):
        self.manager.connect("COM7")
        connection = self.serial_connections[0]

        command_id = self.manager.send_indicators(
            red=True,
            yellow=False,
            green=True,
            buzzer=False,
        )

        self.assertEqual(len(self.serial_connections), 1)
        self.assertEqual(len(connection.writes), 1)
        encoded_command = connection.writes[0]
        self.assertTrue(encoded_command.endswith(b"\n"))
        self.assertEqual(encoded_command.count(b"\n"), 1)
        command = json.loads(encoded_command)
        self.assertEqual(
            set(command),
            {
                "v",
                "device",
                "type",
                "command",
                "id",
                "red",
                "yellow",
                "green",
                "buzzer",
            },
        )
        self.assertEqual(
            command,
            {
                "v": 1,
                "device": "ESP32-2",
                "type": "command",
                "command": "set_indicators",
                "id": command_id,
                "red": True,
                "yellow": False,
                "green": True,
                "buzzer": False,
            },
        )

        connection.send(
            {"v": 1, "device": "ESP32-2", "type": "heartbeat"}
        )
        self._wait_until(
            lambda: self.manager.snapshot()["last_heartbeat"] is not None
        )
        connection.send(
            {
                "v": 1,
                "device": "ESP32-2",
                "type": "button_pressed",
                "button": 1,
                "seq": 10,
            }
        )
        self._wait_until(
            lambda: len(self.manager.snapshot()["button_events"]) == 1
        )
        self.assertEqual(
            self.manager.snapshot()["button_events"][0]["sequence"],
            10,
        )

    def test_valid_command_ack_is_recorded_without_malformed_count(self):
        self.manager.connect("COM7")
        connection = self.serial_connections[0]
        command_id = self.manager.send_indicators(
            red=True,
            yellow=False,
            green=False,
            buzzer=True,
        )
        acknowledgment = {
            "v": 1,
            "device": "ESP32-2",
            "type": "command_ack",
            "command_id": command_id,
            "status": "applied",
            "red": True,
            "yellow": False,
            "green": False,
            "buzzer": True,
        }

        connection.send(acknowledgment)
        self._wait_until(
            lambda: self.manager.snapshot()["last_command_ack"] is not None
        )

        status = self.manager.snapshot()
        recorded_ack = dict(status["last_command_ack"])
        received_at = recorded_ack.pop("received_at")
        self.assertTrue(received_at)
        self.assertEqual(recorded_ack, acknowledgment)
        self.assertEqual(status["malformed_message_count"], 0)
        self.assertEqual(status["connection_status"], "connected")
        self.assertEqual(len(self.command_ack_callbacks), 1)
        callback_ack = dict(self.command_ack_callbacks[0])
        callback_ack.pop("received_at")
        self.assertEqual(callback_ack, acknowledgment)

    def test_invalid_command_acks_are_counted_as_malformed(self):
        self.manager.connect("COM7")
        connection = self.serial_connections[0]

        for expected_count, invalid_fields in (
            (1, {"status": "rejected"}),
            (2, {"red": 1}),
            (3, {"extra": "unsupported"}),
        ):
            command_id = self.manager.send_indicators(
                red=False,
                yellow=False,
                green=False,
                buzzer=False,
            )
            acknowledgment = {
                "v": 1,
                "device": "ESP32-2",
                "type": "command_ack",
                "command_id": command_id,
                "status": "applied",
                "red": False,
                "yellow": False,
                "green": False,
                "buzzer": False,
            }
            acknowledgment.update(invalid_fields)
            connection.send(acknowledgment)
            self._wait_until(
                lambda: self.manager.snapshot()["malformed_message_count"]
                == expected_count
            )

        status = self.manager.snapshot()
        self.assertIsNone(status["last_command_ack"])
        self.assertIn("malformed ESP32-2 message", status["last_error"])

    def test_command_ack_requires_a_previously_sent_command_id(self):
        self.manager.connect("COM7")
        connection = self.serial_connections[0]
        command_id = self.manager.send_indicators(
            red=True,
            yellow=False,
            green=False,
            buzzer=False,
        )
        acknowledgment = {
            "v": 1,
            "device": "ESP32-2",
            "type": "command_ack",
            "command_id": "untracked-command-id",
            "status": "applied",
            "red": True,
            "yellow": False,
            "green": False,
            "buzzer": False,
        }

        connection.send(acknowledgment)
        self._wait_until(
            lambda: self.manager.snapshot()["malformed_message_count"] == 1
        )
        self.assertIsNone(self.manager.snapshot()["last_command_ack"])

        acknowledgment["command_id"] = command_id
        connection.send(acknowledgment)
        self._wait_until(
            lambda: self.manager.snapshot()["last_command_ack"] is not None
        )

        status = self.manager.snapshot()
        self.assertEqual(status["last_command_ack"]["command_id"], command_id)
        self.assertEqual(status["malformed_message_count"], 1)

    def test_send_indicators_requires_actual_booleans(self):
        self.manager.connect("COM7")
        connection = self.serial_connections[0]

        for invalid_value in (1, "true", None):
            with self.subTest(invalid_value=invalid_value):
                with self.assertRaises(ValueError):
                    self.manager.send_indicators(
                        red=invalid_value,
                        yellow=False,
                        green=False,
                        buzzer=False,
                    )

        self.assertEqual(connection.writes, [])

    def test_send_indicators_rejects_disconnected_manager_without_opening(self):
        with self.assertRaisesRegex(SerialManagerError, "not active"):
            self.manager.send_indicators(
                red=False,
                yellow=False,
                green=False,
                buzzer=False,
            )

        self.assertEqual(self.serial_connections, [])

    def test_send_indicators_reports_write_failure(self):
        self.manager.connect("COM7")
        connection = self.serial_connections[0]
        connection.write_error = OSError("USB write failed")

        with self.assertRaisesRegex(SerialManagerError, "USB write failed"):
            self.manager.send_indicators(
                red=True,
                yellow=False,
                green=False,
                buzzer=False,
            )

        self.assertIn("serial write failed", self.manager.snapshot()["last_error"])
        self.assertEqual(len(self.serial_connections), 1)

    def test_concurrent_indicator_writes_are_serialized(self):
        self.manager.connect("COM7")
        connection = self.serial_connections[0]
        start = Barrier(3)
        errors = []

        def send(red):
            start.wait()
            try:
                self.manager.send_indicators(
                    red=red,
                    yellow=False,
                    green=False,
                    buzzer=False,
                )
            except Exception as error:
                errors.append(error)

        workers = [
            Thread(target=send, args=(True,)),
            Thread(target=send, args=(False,)),
        ]
        for worker in workers:
            worker.start()
        start.wait()
        for worker in workers:
            worker.join(timeout=1.0)

        self.assertTrue(all(not worker.is_alive() for worker in workers))
        self.assertEqual(errors, [])
        self.assertEqual(connection.max_concurrent_writes, 1)
        self.assertEqual(len(connection.writes), 2)
        command_ids = {json.loads(data)["id"] for data in connection.writes}
        self.assertEqual(len(command_ids), 2)

    def test_disconnect_waits_for_in_progress_indicator_write(self):
        self.manager.connect("COM7")
        connection = self.serial_connections[0]
        connection.allow_write.clear()
        write_errors = []

        def send():
            try:
                self.manager.send_indicators(
                    red=False,
                    yellow=True,
                    green=False,
                    buzzer=False,
                )
            except Exception as error:
                write_errors.append(error)

        writer = Thread(target=send)
        writer.start()
        self.assertTrue(connection.write_started.wait(timeout=1.0))

        disconnect_started = Event()
        disconnect_finished = Event()

        def disconnect():
            disconnect_started.set()
            self.manager.disconnect()
            disconnect_finished.set()

        disconnector = Thread(target=disconnect)
        disconnector.start()
        self.assertTrue(disconnect_started.wait(timeout=1.0))
        time.sleep(0.02)
        self.assertFalse(connection.closed)
        self.assertFalse(disconnect_finished.is_set())

        connection.allow_write.set()
        writer.join(timeout=1.0)
        disconnector.join(timeout=1.0)

        self.assertFalse(writer.is_alive())
        self.assertFalse(disconnector.is_alive())
        self.assertEqual(write_errors, [])
        self.assertTrue(connection.closed)
        self.assertEqual(len(connection.writes), 1)

    def test_malformed_json_is_captured_in_snapshot(self):
        malformed_line = "unrelated diagnostic: not JSON"

        self.assertFalse(self.manager.process_line((malformed_line + "\r\n").encode()))

        status = self.manager.snapshot()
        self.assertEqual(status["malformed_message_count"], 1)
        self.assertEqual(status["last_malformed_message"], malformed_line)

    def test_confirmed_esp32_bootloader_entry_line_is_ignored(self):
        self.assertFalse(self.manager.process_line(b"entry 0x400805b4\r\n"))

        status = self.manager.snapshot()
        self.assertEqual(status["malformed_message_count"], 0)
        self.assertIsNone(status["last_error"])
        self.assertIsNone(status["last_malformed_message"])

    def test_malformed_and_invalid_messages_do_not_stop_reader(self):
        self.manager.connect("COM7")
        connection = self.serial_connections[0]
        connection.messages.put(b"{not-json}\n")
        for invalid_message in (
            {"v": 2, "device": "ESP32-2", "type": "heartbeat"},
            {"v": 1, "device": "ESP32-1", "type": "heartbeat"},
            {"v": 1, "device": "ESP32-2", "type": "unknown"},
            {
                "v": 1,
                "device": "ESP32-2",
                "type": "button_pressed",
                "button": 3,
            },
            {
                "v": 1,
                "device": "ESP32-2",
                "type": "button_pressed",
                "button": True,
            },
        ):
            connection.send(invalid_message)
        connection.send(
            {
                "v": 1,
                "device": "ESP32-2",
                "type": "button_pressed",
                "button": 2,
                "seq": 2,
            }
        )

        self._wait_until(
            lambda: self.manager.snapshot()["malformed_message_count"] == 6
            and len(self.manager.snapshot()["button_events"]) == 1
        )
        status = self.manager.snapshot()
        self.assertEqual(status["connection_status"], "connected")
        self.assertEqual(status["button_events"][0]["button"], 2)
        self.assertIn("malformed ESP32-2 message", status["last_error"])

    def test_serial_read_failure_marks_device_disconnected(self):
        self.manager.connect("COM7")
        self.serial_connections[0].messages.put(OSError("USB removed"))

        self._wait_until(
            lambda: self.manager.snapshot()["connection_status"] == "disconnected"
            and self.manager.snapshot()["last_error"] is not None
        )
        status = self.manager.snapshot()
        self.assertIn("serial read failed: USB removed", status["last_error"])

    def test_explicit_disconnect_closes_serial_connection(self):
        self.manager.connect("COM7")
        connection = self.serial_connections[0]
        self.manager.disconnect()

        self.assertTrue(connection.closed)
        self.assertEqual(self.manager.snapshot()["connection_status"], "disconnected")

    def test_invalid_port_is_rejected_without_opening_serial(self):
        with self.assertRaisesRegex(ValueError, "non-empty serial port"):
            self.manager.connect(" ")
        self.assertEqual(self.serial_connections, [])


if __name__ == "__main__":
    unittest.main()
