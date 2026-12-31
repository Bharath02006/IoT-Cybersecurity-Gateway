"""Standalone USB-serial to TCP bridge client for ESP32-2 (requires pyserial)."""

import argparse
import json
import socket
import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from gateway.bridge_auth import (
    MAX_BRIDGE_FRAME_BYTES,
    AuthenticatedLineCodec,
    authenticate_client_side,
)
from gateway.security_config import configured_secret


MAX_LINE_BYTES = 4096
RECONNECT_SECONDS = 2.0


def _valid_indicator_command(line):
    try:
        message = json.loads(line.decode("utf-8").strip())
    except (UnicodeDecodeError, json.JSONDecodeError):
        return False
    return (
        isinstance(message, dict)
        and set(message) == {
            "v", "device", "type", "command", "id",
            "red", "yellow", "green", "buzzer",
        }
        and type(message.get("v")) is int
        and message["v"] == 1
        and message.get("device") == "ESP32-2"
        and message.get("type") == "command"
        and message.get("command") == "set_indicators"
        and isinstance(message.get("id"), str)
        and 1 <= len(message["id"]) <= 64
        and all(type(message.get(key)) is bool for key in
                ("red", "yellow", "green", "buzzer"))
    )


def _json_message(line):
    """Decode one serial JSONL record for diagnostic logging."""
    try:
        message = json.loads(line.decode("utf-8").strip())
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    return message if isinstance(message, dict) else None


def _serial_to_socket(serial_port, state, state_lock, send_lock, stop_event):
    while not stop_event.is_set():
        try:
            line = serial_port.read_until(b"\n", MAX_LINE_BYTES + 1)
        except Exception as error:
            print(f"Serial read failed: {error}", file=sys.stderr)
            stop_event.set()
            return
        if not line:
            continue
        if len(line) > MAX_LINE_BYTES or not line.endswith(b"\n"):
            # Drop the oversized/incomplete record through its next newline.
            while line and not line.endswith(b"\n") and not stop_event.is_set():
                line = serial_port.read_until(b"\n", MAX_LINE_BYTES + 1)
            continue
        text = line.decode("utf-8", errors="replace").rstrip("\r\n")
        print(f"ESP32-2 serial RX: {text}", flush=True)
        message = _json_message(line)
        with state_lock:
            connection = state["socket"]
            codec = state["codec"]
        if connection is None or codec is None:
            if message is not None and message.get("type") == "command_ack":
                print(
                    "ESP32-2 ACK not forwarded: TCP bridge is disconnected "
                    f"(command_id={message.get('command_id')!r})",
                    file=sys.stderr,
                    flush=True,
                )
            continue
        try:
            with send_lock:
                connection.sendall(codec.encode(line))
            if message is not None and message.get("type") == "command_ack":
                print(
                    "Forwarded ESP32-2 ACK to backend "
                    f"(command_id={message.get('command_id')!r})",
                    flush=True,
                )
        except OSError:
            print("Serial line forwarding to backend failed", file=sys.stderr, flush=True)
            with state_lock:
                if state["socket"] is connection:
                    state["socket"] = None
            try:
                connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            connection.close()


def _socket_to_serial(
    connection,
    codec: AuthenticatedLineCodec,
    serial_port,
    write_lock,
):
    pending = bytearray()
    while True:
        try:
            chunk = connection.recv(4096)
        except socket.timeout:
            continue
        if not chunk:
            raise ConnectionError("backend closed the bridge connection")
        pending.extend(chunk)
        if len(pending) > MAX_BRIDGE_FRAME_BYTES and b"\n" not in pending:
            raise ValueError("backend frame exceeds the size limit")
        while b"\n" in pending:
            end = pending.index(b"\n") + 1
            frame = bytes(pending[:end])
            del pending[:end]
            line = codec.decode(frame)
            if len(line) > MAX_LINE_BYTES:
                raise ValueError("backend line exceeds 4096 bytes")
            if not _valid_indicator_command(line):
                print("Ignored invalid backend command", file=sys.stderr)
                continue
            message = _json_message(line)
            command_id = message["id"]
            print(
                "Received backend indicator command "
                f"(command_id={command_id}, red={message['red']}, "
                f"yellow={message['yellow']}, green={message['green']}, "
                f"buzzer={message['buzzer']})",
                flush=True,
            )
            with write_lock:
                bytes_written = serial_port.write(line)
                if bytes_written != len(line):
                    raise OSError(
                        f"incomplete COM4 write ({bytes_written} of {len(line)} bytes)"
                    )
                serial_port.flush()
            print(
                f"Wrote indicator command to COM4 (command_id={command_id})",
                flush=True,
            )


def run(serial_name, host, bridge_port):
    bridge_token = configured_secret("GATEWAY_BRIDGE_TOKEN")
    try:
        import serial
    except ImportError as error:
        raise RuntimeError(
            "pyserial is required on the second laptop; install it with "
            "python -m pip install pyserial"
        ) from error

    serial_port = serial.Serial(serial_name, 115200, timeout=0.25)
    state = {"socket": None, "codec": None}
    state_lock = threading.Lock()
    send_lock = threading.Lock()
    write_lock = threading.Lock()
    stop_event = threading.Event()
    serial_thread = threading.Thread(
        target=_serial_to_socket,
        args=(serial_port, state, state_lock, send_lock, stop_event),
        daemon=True,
        name="esp32-2-serial-forwarder",
    )
    serial_thread.start()
    print(f"Opened {serial_name} at 115200 baud; bridging to {host}:{bridge_port}")
    try:
        while not stop_event.is_set():
            connection = None
            try:
                connection = socket.create_connection((host, bridge_port), timeout=5)
                codec = authenticate_client_side(connection, bridge_token)
                connection.settimeout(1.0)
                with state_lock:
                    state["socket"] = connection
                    state["codec"] = codec
                print(f"Connected to backend {host}:{bridge_port}")
                _socket_to_serial(connection, codec, serial_port, write_lock)
            except (OSError, PermissionError, RuntimeError, ValueError) as error:
                if not stop_event.is_set():
                    print(f"Bridge disconnected: {error}; retrying", file=sys.stderr)
            finally:
                if connection is not None:
                    with state_lock:
                        if state["socket"] is connection:
                            state["socket"] = None
                            state["codec"] = None
                    connection.close()
            if not stop_event.is_set():
                stop_event.wait(RECONNECT_SECONDS)
    except KeyboardInterrupt:
        pass
    finally:
        stop_event.set()
        with state_lock:
            connection = state["socket"]
            state["socket"] = None
            state["codec"] = None
        if connection is not None:
            connection.close()
        serial_port.close()
        serial_thread.join(timeout=1)
        print("Bridge stopped")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial-port", default="COM4", help="USB serial port (default: COM4)")
    parser.add_argument("--host", required=True, help="main laptop backend IP or hostname")
    parser.add_argument("--bridge-port", type=int, default=5001)
    args = parser.parse_args()
    try:
        run(args.serial_port, args.host, args.bridge_port)
    except (OSError, RuntimeError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
