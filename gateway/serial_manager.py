"""Explicitly managed JSONL serial connection for ESP32-2."""

from collections import OrderedDict, deque
from datetime import datetime, timezone
import json
from threading import Event, Lock, Thread, current_thread
from uuid import uuid4


DEVICE_ID = "ESP32-2"
PROTOCOL_VERSION = 1
BAUD_RATE = 115200
MAX_MESSAGE_BYTES = 4096
MAX_BUTTON_EVENTS = 100
MAX_PENDING_COMMAND_IDS = 100


class SerialProtocolError(ValueError):
    """A serial message does not match the ESP32-2 protocol."""


class SerialManagerError(RuntimeError):
    """The ESP32-2 serial connection could not be managed."""


class Esp32SerialManager:
    """Read validated ESP32-2 messages on a worker started by an operator."""

    def __init__(
        self,
        serial_factory=None,
        *,
        button_event_callback=None,
        command_ack_callback=None,
    ):
        self._serial_factory = serial_factory
        if button_event_callback is not None and not callable(button_event_callback):
            raise ValueError("button_event_callback must be callable")
        if command_ack_callback is not None and not callable(command_ack_callback):
            raise ValueError("command_ack_callback must be callable")
        self._button_event_callback = button_event_callback
        self._command_ack_callback = command_ack_callback
        self._lock = Lock()
        self._lifecycle_lock = Lock()
        self._write_lock = Lock()
        self._serial_connection = None
        self._stop_event = None
        self._thread = None
        self._connection_status = "disconnected"
        self._port = None
        self._last_heartbeat = None
        self._last_message_at = None
        self._last_error = None
        self._last_malformed_message = None
        self._malformed_message_count = 0
        self._pending_command_ids = OrderedDict()
        self._last_command_ack = None
        self._button_events = deque(maxlen=MAX_BUTTON_EVENTS)
        self._last_button_sequence = None

    def connect(self, port):
        """Open a serial port and start reading; never called implicitly."""
        if not isinstance(port, str) or not port.strip():
            raise ValueError("port must be a non-empty serial port name")
        port = port.strip()

        with self._lifecycle_lock:
            self._wait_for_reader_to_stop()
            with self._lock:
                self._connection_status = "connecting"
                self._port = port
                self._last_error = None

            try:
                connection = self._open_serial(port)
            except Exception as error:
                with self._lock:
                    self._connection_status = "disconnected"
                    self._last_error = str(error)
                raise SerialManagerError(
                    f"could not open ESP32-2 serial port {port}: {error}"
                ) from error

            self._start_connection(connection, port)

    def connect_transport(self, connection, label="TCP bridge"):
        """Attach an already-open JSONL transport, such as the TCP bridge."""
        if not isinstance(label, str) or not label.strip():
            raise ValueError("transport label must be a non-empty string")
        with self._lifecycle_lock:
            self._wait_for_reader_to_stop()
            with self._lock:
                self._connection_status = "connecting"
                self._port = label.strip()
                self._last_error = None
            self._start_connection(connection, label.strip())

    def _wait_for_reader_to_stop(self):
        """Reject a live session, but reap a reader already marked disconnected."""
        with self._lock:
            thread = self._thread
            status = self._connection_status
        if thread is None or not thread.is_alive():
            return
        if status != "disconnected":
            raise SerialManagerError("an ESP32-2 connection is already active")
        thread.join(timeout=1.0)
        if thread.is_alive():
            raise SerialManagerError(
                "the previous ESP32-2 reader is still shutting down"
            )

    def _start_connection(self, connection, label):
        stop_event = Event()
        thread = Thread(
            target=self._read_loop,
            args=(connection, stop_event),
            daemon=True,
            name="esp32-2-serial-reader",
        )
        with self._lock:
            # A successful new reader session establishes a fresh sequence
            # epoch; an ordinary hello within that session does not.
            previous_button_sequence = self._last_button_sequence
            self._last_button_sequence = None
            self._serial_connection = connection
            self._stop_event = stop_event
            self._thread = thread
        try:
            thread.start()
        except RuntimeError as error:
            close_error = None
            try:
                connection.close()
            except Exception as error_while_closing:
                close_error = str(error_while_closing)
            with self._lock:
                self._last_button_sequence = previous_button_sequence
                self._serial_connection = None
                self._stop_event = None
                self._thread = None
                self._connection_status = "disconnected"
                self._last_error = (
                    f"{error}; transport close failed: {close_error}"
                    if close_error
                    else str(error)
                )
            raise SerialManagerError(
                f"could not start ESP32-2 reader for {label}: {self._last_error}"
            ) from error

    def disconnect(self):
        """Stop the reader and close the explicitly opened port."""
        with self._lifecycle_lock:
            with self._lock:
                connection = self._serial_connection
                stop_event = self._stop_event
                thread = self._thread
                if stop_event is not None:
                    stop_event.set()

            close_error = None
            if connection is not None:
                try:
                    connection.close()
                except Exception as error:
                    close_error = str(error)

            if (
                thread is not None
                and thread is not current_thread()
                and thread.is_alive()
            ):
                thread.join(timeout=1.0)

            with self._lock:
                self._serial_connection = None
                self._stop_event = None
                self._thread = None
                self._connection_status = "disconnected"
                self._pending_command_ids.clear()
                if close_error:
                    self._last_error = close_error

    def send_indicators(self, red, yellow, green, buzzer):
        """Send an indicator command through the existing serial connection."""
        indicators = {
            "red": red,
            "yellow": yellow,
            "green": green,
            "buzzer": buzzer,
        }
        if any(type(value) is not bool for value in indicators.values()):
            raise ValueError("red, yellow, green, and buzzer must be booleans")

        command_id = uuid4().hex
        command = {
            "v": PROTOCOL_VERSION,
            "device": DEVICE_ID,
            "type": "command",
            "command": "set_indicators",
            "id": command_id,
            **indicators,
        }
        encoded_command = (
            json.dumps(command, separators=(",", ":")).encode("utf-8") + b"\n"
        )

        with self._lifecycle_lock:
            with self._lock:
                connection = self._serial_connection
                thread = self._thread
                if (
                    connection is None
                    or thread is None
                    or not thread.is_alive()
                ):
                    raise SerialManagerError(
                        "ESP32-2 serial connection is not active"
                    )

            with self._write_lock:
                with self._lock:
                    self._pending_command_ids[command_id] = None
                    if len(self._pending_command_ids) > MAX_PENDING_COMMAND_IDS:
                        self._pending_command_ids.popitem(last=False)
                try:
                    bytes_written = connection.write(encoded_command)
                    if bytes_written != len(encoded_command):
                        raise OSError(
                            "incomplete serial write "
                            f"({bytes_written} of {len(encoded_command)} bytes)"
                        )
                except Exception as error:
                    message = f"serial write failed: {error}"
                    with self._lock:
                        self._pending_command_ids.pop(command_id, None)
                        self._last_error = message
                    raise SerialManagerError(message) from error

        return command_id

    def snapshot(self):
        """Return a thread-safe copy of connection and button-event state."""
        with self._lock:
            return {
                "device": DEVICE_ID,
                "protocol_version": PROTOCOL_VERSION,
                "connection_status": self._connection_status,
                "port": self._port,
                "last_heartbeat": self._last_heartbeat,
                "last_message_at": self._last_message_at,
                "last_error": self._last_error,
                "last_malformed_message": self._last_malformed_message,
                "last_command_ack": self._last_command_ack,
                "malformed_message_count": self._malformed_message_count,
                "button_events": list(self._button_events),
            }

    def process_line(self, line):
        """Parse and record one JSONL message; malformed lines are contained."""
        text = None
        try:
            if isinstance(line, bytes):
                if len(line) > MAX_MESSAGE_BYTES:
                    raise SerialProtocolError("serial message exceeds size limit")
                text = line.decode("utf-8").strip()
            elif isinstance(line, str):
                if len(line.encode("utf-8")) > MAX_MESSAGE_BYTES:
                    raise SerialProtocolError("serial message exceeds size limit")
                text = line.strip()
            else:
                raise SerialProtocolError("serial message must be bytes or text")
            if not text:
                return False
            if text == "entry 0x400805b4":
                return False
            message = json.loads(text)
            if not isinstance(message, dict):
                raise SerialProtocolError("serial message must be a JSON object")
            self._validate_message(message)
        except (UnicodeDecodeError, json.JSONDecodeError, SerialProtocolError) as error:
            self._record_malformed(str(error), text)
            return False

        received_at = _utc_string()
        button_event = None
        command_ack = None
        duplicate_button_event = False
        connected_transport = False
        with self._lock:
            connected_transport = (
                self._serial_connection is not None
                and self._thread is not None
                and self._thread.is_alive()
            )
            untracked_ack = (
                message["type"] == "command_ack"
                and message["command_id"] not in self._pending_command_ids
            )
            if not untracked_ack:
                self._connection_status = "connected"
                self._last_message_at = received_at
                if message["type"] in ("hello", "heartbeat"):
                    self._last_heartbeat = received_at
                elif message["type"] == "button_pressed":
                    sequence = message["seq"]
                    duplicate_button_event = not _is_new_sequence(
                        self._last_button_sequence,
                        sequence,
                    )
                    if not duplicate_button_event:
                        self._last_button_sequence = sequence
                        button_event = {
                            "button": message["button"],
                            "received_at": received_at,
                            "sequence": sequence,
                        }
                        self._button_events.append(button_event)
                elif message["type"] == "command_ack":
                    self._pending_command_ids.pop(
                        message["command_id"],
                        None,
                    )
                    self._last_command_ack = dict(
                        message,
                        received_at=received_at,
                    )
                    command_ack = dict(self._last_command_ack)
        if untracked_ack:
            self._record_malformed(
                "command_ack command_id does not match a pending command",
                text,
            )
            return False
        if duplicate_button_event:
            return False
        if command_ack is not None and self._command_ack_callback is not None:
            try:
                self._command_ack_callback(dict(command_ack))
            except Exception as error:
                with self._lock:
                    self._last_error = f"command ack callback failed: {error}"
        if (
            button_event is not None
            and connected_transport
            and self._button_event_callback is not None
        ):
            try:
                self._button_event_callback(dict(button_event))
            except Exception as error:
                with self._lock:
                    self._last_error = f"button event callback failed: {error}"
        return True

    def _open_serial(self, port):
        if self._serial_factory is not None:
            return self._serial_factory(
                port=port,
                baudrate=BAUD_RATE,
                timeout=0.25,
            )
        import serial

        return serial.Serial(
            port=port,
            baudrate=BAUD_RATE,
            timeout=0.25,
        )

    def _read_loop(self, connection, stop_event):
        try:
            while not stop_event.is_set():
                line = connection.readline()
                if line:
                    self.process_line(line)
        except Exception as error:
            if not stop_event.is_set():
                transport_name = getattr(connection, "transport_name", "serial")
                error_label = (
                    "serial read failed"
                    if transport_name == "serial"
                    else f"{transport_name.lower()} read failed"
                )
                with self._lock:
                    self._connection_status = "disconnected"
                    self._last_error = f"{error_label}: {error}"
        finally:
            try:
                connection.close()
            except Exception:
                pass
            with self._lock:
                if self._serial_connection is connection:
                    self._serial_connection = None
                    self._connection_status = "disconnected"
                    self._pending_command_ids.clear()

    def _record_malformed(self, reason, message):
        with self._lock:
            self._malformed_message_count += 1
            self._last_error = f"malformed ESP32-2 message: {reason}"
            self._last_malformed_message = message

    @staticmethod
    def _validate_message(message):
        version = message.get("v")
        if isinstance(version, bool) or version != PROTOCOL_VERSION:
            raise SerialProtocolError("v must be protocol version 1")
        if message.get("device") != DEVICE_ID:
            raise SerialProtocolError("device must be ESP32-2")

        message_type = message.get("type")
        if message_type in ("hello", "heartbeat"):
            return
        if message_type == "command_ack":
            expected_fields = {
                "v",
                "device",
                "type",
                "command_id",
                "status",
                "red",
                "yellow",
                "green",
                "buzzer",
            }
            if set(message) != expected_fields:
                raise SerialProtocolError("command_ack fields are invalid")
            command_id = message.get("command_id")
            if (
                not isinstance(command_id, str)
                or not command_id
                or len(command_id) > 64
            ):
                raise SerialProtocolError(
                    "command_ack command_id must be a non-empty string "
                    "of at most 64 characters"
                )
            if message.get("status") != "applied":
                raise SerialProtocolError("command_ack status must be applied")
            if any(
                type(message.get(field)) is not bool
                for field in ("red", "yellow", "green", "buzzer")
            ):
                raise SerialProtocolError(
                    "command_ack indicator states must be booleans"
                )
            return
        if message_type != "button_pressed":
            raise SerialProtocolError("type must be hello, heartbeat, or button_pressed")

        button = message.get("button")
        if isinstance(button, bool) or button not in (1, 2):
            raise SerialProtocolError("button must be 1 or 2")
        sequence = message.get("seq")
        if (
            isinstance(sequence, bool)
            or not isinstance(sequence, int)
            or not 1 <= sequence <= 0xFFFFFFFF
        ):
            raise SerialProtocolError("button_pressed seq must be a uint32 sequence")


def _is_new_sequence(previous, current):
    """Compare wrapping ESP32 uint32 event sequences without accepting replays."""
    if previous is None:
        return True
    difference = (current - previous) & 0xFFFFFFFF
    return 0 < difference < 0x80000000


def _utc_string():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
