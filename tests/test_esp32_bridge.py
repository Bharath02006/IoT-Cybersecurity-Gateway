"""TCP bridge transport and standalone-client protocol tests."""

import json
import socket
from threading import Thread
import time
import unittest

from gateway.bridge_auth import (
    AuthenticatedLineCodec,
    authenticate_client_side,
)
from gateway.esp32_bridge import Esp32BridgeServer, SocketLineConnection
from gateway.serial_manager import Esp32SerialManager
from tools.esp32_2_bridge_client import _valid_indicator_command


BRIDGE_TEST_TOKEN = "test-bridge-token-for-authentication-only-0001"


def _receive_line(connection, timeout=1.0, codec=None):
    connection.settimeout(timeout)
    data = bytearray()
    while not data.endswith(b"\n"):
        chunk = connection.recv(1)
        if not chunk:
            raise ConnectionError("peer closed")
        data.extend(chunk)
    frame = bytes(data)
    return codec.decode(frame) if codec is not None else frame


def _codec_pair():
    client_to_server_key = b"C" * 32
    server_to_client_key = b"S" * 32
    server_codec = AuthenticatedLineCodec(
        send_key=server_to_client_key,
        receive_key=client_to_server_key,
    )
    client_codec = AuthenticatedLineCodec(
        send_key=client_to_server_key,
        receive_key=server_to_client_key,
    )
    return server_codec, client_codec


class Esp32BridgeTests(unittest.TestCase):
    def setUp(self):
        self.button_events = []
        self.manager = Esp32SerialManager(
            button_event_callback=self.button_events.append,
        )
        self.server = Esp32BridgeServer(
            self.manager,
            host="127.0.0.1",
            port=0,
            auth_token=BRIDGE_TEST_TOKEN,
        )
        self.port = self.server.start()
        self.connections = []
        self.codecs = {}

    def tearDown(self):
        self.manager.disconnect()
        for connection in self.connections:
            try:
                connection.close()
            except OSError:
                pass
        self.server.stop()

    def _connect_raw(self, attempts=30):
        last_error = None
        for _ in range(attempts):
            try:
                connection = socket.create_connection(
                    ("127.0.0.1", self.port), timeout=0.2
                )
                self.connections.append(connection)
                return connection
            except OSError as error:
                last_error = error
                time.sleep(0.02)
        raise last_error

    def _connect(self, attempts=30):
        connection = self._connect_raw(attempts)
        self.codecs[connection] = authenticate_client_side(
            connection,
            BRIDGE_TEST_TOKEN,
        )
        return connection

    def _send_line(self, connection, payload):
        connection.sendall(self.codecs[connection].encode(payload))

    def _wait_until(self, predicate, timeout=1.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return
            time.sleep(0.005)
        self.fail("bridge did not reach the expected state")

    def test_serial_json_and_indicator_command_round_trip(self):
        connection = self._connect()
        self._send_line(connection, b'{"v":1,"device":"ESP32-2","type":"hello"}\n')
        self._wait_until(lambda: self.manager.snapshot()["last_heartbeat"] is not None)

        command_id = self.manager.send_indicators(
            red=True, yellow=False, green=False, buzzer=True
        )
        command = json.loads(
            _receive_line(connection, codec=self.codecs[connection])
        )
        self.assertEqual(command["id"], command_id)
        self.assertEqual(command["command"], "set_indicators")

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
        self._send_line(connection, json.dumps(acknowledgment).encode() + b"\n")
        self._wait_until(
            lambda: self.manager.snapshot()["last_command_ack"] is not None
        )
        self.assertEqual(
            self.manager.snapshot()["last_command_ack"]["command_id"],
            command_id,
        )
        self.assertEqual(self.manager.snapshot()["malformed_message_count"], 0)

    def test_client_rejects_server_without_valid_proof(self):
        client_socket, server_socket = socket.socketpair()

        def fake_server():
            server_socket.sendall(b"AUTH_CHALLENGE " + b"11" * 32 + b"\n")
            _receive_line(server_socket)
            server_socket.sendall(b"AUTH_SERVER " + b"00" * 32 + b"\n")

        server_thread = Thread(target=fake_server)
        server_thread.start()
        try:
            with self.assertRaisesRegex(PermissionError, "server authentication failed"):
                authenticate_client_side(client_socket, BRIDGE_TEST_TOKEN)
        finally:
            client_socket.close()
            server_socket.close()
            server_thread.join(timeout=1.0)

    def test_bridge_frames_reject_tampering_and_replayed_lines(self):
        tamper_connection = self._connect()
        event = (
            b'{"v":1,"device":"ESP32-2","type":"button_pressed",'
            b'"button":1,"seq":1}\n'
        )
        tampered_frame = bytearray(self.codecs[tamper_connection].encode(event))
        tampered_frame[17] = ord("0") if tampered_frame[17] != ord("0") else ord("1")
        tamper_connection.sendall(tampered_frame)
        self._wait_until(
            lambda: self.manager.snapshot()["connection_status"] == "disconnected"
        )
        self.assertEqual(self.button_events, [])

        replay_connection = self._connect()
        replay_frame = self.codecs[replay_connection].encode(event)
        replay_connection.sendall(replay_frame + replay_frame)
        self._wait_until(
            lambda: self.manager.snapshot()["connection_status"] == "disconnected"
        )
        self.assertEqual(len(self.button_events), 1)

    def test_unauthorized_bridge_client_is_rejected_before_serial_attachment(self):
        connection = self._connect_raw()
        challenge = _receive_line(connection)
        self.assertTrue(challenge.startswith(b"AUTH_CHALLENGE "))
        connection.sendall(b"AUTH " + b"0" * 64 + b"\n")
        self.assertEqual(_receive_line(connection), b"AUTH_FAILED\n")

        self.assertEqual(
            self.manager.snapshot()["connection_status"],
            "disconnected",
        )

    def test_button_event_dispatch_and_client_reconnection(self):
        first = self._connect()
        self._send_line(
            first,
            b'{"v":1,"device":"ESP32-2","type":"button_pressed",'
            b'"button":2,"seq":7}\n',
        )
        self._wait_until(lambda: len(self.button_events) == 1)
        first.close()
        self._wait_until(
            lambda: self.manager.snapshot()["connection_status"] == "disconnected"
        )
        time.sleep(0.03)

        second = self._connect()
        self._send_line(second, b'{"v":1,"device":"ESP32-2","type":"hello"}\n')
        self._wait_until(lambda: self.manager.snapshot()["last_heartbeat"] is not None)
        self._send_line(
            second,
            b'{"v":1,"device":"ESP32-2","type":"button_pressed",'
            b'"button":1,"seq":1}\n',
        )
        self._wait_until(lambda: len(self.button_events) == 2)
        self.assertEqual([event["button"] for event in self.button_events], [2, 1])

    def test_local_serial_connection_prevents_bridge_override(self):
        class DummyConnection:
            def readline(self):
                time.sleep(0.02)
                return b""

            def close(self):
                pass

        self.manager._serial_factory = lambda **_kwargs: DummyConnection()
        self.manager.connect("COM7")
        with self.assertLogs("gateway.esp32_bridge", level="WARNING") as logs:
            connection = self._connect()
            self._send_line(
                connection,
                b'{"v":1,"device":"ESP32-2","type":"hello"}\n',
            )
            deadline = time.monotonic() + 1
            while time.monotonic() < deadline and not any(
                "connection rejected" in entry for entry in logs.output
            ):
                time.sleep(0.005)
        self.assertEqual(self.manager.snapshot()["port"], "COM7")
        self.assertTrue(any("connection rejected" in entry for entry in logs.output))
        self.assertTrue(any("already active" in entry for entry in logs.output))

    def test_standalone_client_only_accepts_supported_indicator_commands(self):
        command = {
            "v": 1,
            "device": "ESP32-2",
            "type": "command",
            "command": "set_indicators",
            "id": "command-id",
            "red": False,
            "yellow": True,
            "green": False,
            "buzzer": False,
        }
        self.assertTrue(_valid_indicator_command(json.dumps(command).encode() + b"\n"))
        self.assertFalse(
            _valid_indicator_command(json.dumps(dict(command, command="anything")).encode() + b"\n")
        )
        self.assertFalse(
            _valid_indicator_command(json.dumps(dict(command, red=1)).encode() + b"\n")
        )

    def test_idle_bridge_disconnect_marks_manager_disconnected_with_error(self):
        client_socket, server_socket = socket.socketpair()
        server_codec, _client_codec = _codec_pair()
        transport = SocketLineConnection(
            server_socket,
            server_codec,
            idle_timeout=0.05,
        )
        self.manager.connect_transport(transport)
        self.connections.append(client_socket)

        self._wait_until(
            lambda: self.manager.snapshot()["connection_status"] == "disconnected"
            and self.manager.snapshot()["last_error"] is not None,
            timeout=1.0,
        )
        status = self.manager.snapshot()
        self.assertEqual(status["port"], "TCP bridge")
        self.assertIn("tcp bridge read failed", status["last_error"])
        self.assertIn("no ESP32-2 serial data", status["last_error"])

    def test_disconnected_reader_is_reaped_before_bridge_reconnect(self):
        client_socket, server_socket = socket.socketpair()
        self.connections.append(client_socket)
        server_codec, client_codec = _codec_pair()
        self.manager.connect_transport(
            SocketLineConnection(server_socket, server_codec)
        )
        client_socket.close()
        self._wait_until(
            lambda: self.manager.snapshot()["connection_status"] == "disconnected"
        )

        second_client, second_server = socket.socketpair()
        self.connections.append(second_client)
        second_server_codec, second_client_codec = _codec_pair()
        self.manager.connect_transport(
            SocketLineConnection(second_server, second_server_codec)
        )
        second_client.sendall(
            second_client_codec.encode(b'{"v":1,"device":"ESP32-2","type":"hello"}\n')
        )
        self._wait_until(
            lambda: self.manager.snapshot()["connection_status"] == "connected"
        )
        self.assertIsNone(self.manager.snapshot()["last_error"])

    def test_concurrent_tcp_indicator_writes_remain_complete_lines(self):
        client_socket, server_socket = socket.socketpair()
        server_codec, client_codec = _codec_pair()
        transport = SocketLineConnection(server_socket, server_codec)
        self.connections.append(client_socket)
        payloads = [b"A" * 3000 + b"\n", b"B" * 3000 + b"\n"]
        writers = [Thread(target=transport.write, args=(payload,)) for payload in payloads]
        for writer in writers:
            writer.start()

        received = [
            _receive_line(client_socket, codec=client_codec)
            for _payload in payloads
        ]
        for writer in writers:
            writer.join(timeout=1)
            self.assertFalse(writer.is_alive())

        self.assertEqual(
            set(received),
            set(payloads),
        )
        transport.close()


if __name__ == "__main__":
    unittest.main()
