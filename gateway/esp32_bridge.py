"""Newline-delimited TCP transport for a remotely attached ESP32-2."""

import socket
import logging
from threading import Event, Lock, Thread
import time

from gateway.bridge_auth import (
    MAX_BRIDGE_FRAME_BYTES,
    AuthenticatedLineCodec,
    authenticate_server_side,
)
from gateway.security_config import configured_secret
from gateway.serial_manager import SerialManagerError

DEFAULT_BRIDGE_HOST = "127.0.0.1"
DEFAULT_BRIDGE_PORT = 5001
BRIDGE_IDLE_TIMEOUT_SECONDS = 15.0
_LOGGER = logging.getLogger(__name__)


class SocketLineConnection:
    """Socket adapter matching the serial manager's readline/write interface."""

    transport_name = "TCP bridge"

    def __init__(
        self,
        connection,
        codec: AuthenticatedLineCodec,
        idle_timeout=BRIDGE_IDLE_TIMEOUT_SECONDS,
    ):
        self._socket = connection
        self._codec = codec
        self._socket.settimeout(0.25)
        self._buffer = bytearray()
        self._closed = False
        self._write_lock = Lock()
        self._idle_timeout = idle_timeout
        self._last_data_at = time.monotonic()
        self._disconnect_logged = False

    def readline(self):
        while not self._closed:
            newline = self._buffer.find(b"\n")
            if newline >= 0:
                frame = bytes(self._buffer[:newline + 1])
                del self._buffer[:newline + 1]
                try:
                    return self._codec.decode(frame)
                except (PermissionError, ValueError) as error:
                    self._log_disconnect(error)
                    raise
            try:
                chunk = self._socket.recv(4096)
            except socket.timeout:
                if time.monotonic() - self._last_data_at >= self._idle_timeout:
                    error = TimeoutError(
                        "no ESP32-2 serial data received over TCP bridge for "
                        f"{self._idle_timeout:g} seconds"
                    )
                    self._log_disconnect(error)
                    raise error
                return b""
            except OSError as error:
                self._log_disconnect(error, include_traceback=True)
                raise
            if not chunk:
                error = ConnectionError("TCP bridge client closed the connection")
                self._log_disconnect(error)
                raise error
            self._last_data_at = time.monotonic()
            self._buffer.extend(chunk)
            if (
                len(self._buffer) > MAX_BRIDGE_FRAME_BYTES
                and b"\n" not in self._buffer
            ):
                error = ValueError("TCP bridge frame exceeds the size limit")
                self._log_disconnect(error)
                raise error
        return b""

    def write(self, payload):
        with self._write_lock:
            if self._closed:
                raise OSError("TCP bridge connection is closed")
            self._socket.sendall(self._codec.encode(payload))
            return len(payload)

    def close(self):
        with self._write_lock:
            if self._closed:
                return
            self._closed = True
            try:
                self._socket.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            self._socket.close()

    def _log_disconnect(self, error, *, include_traceback=False):
        if self._disconnect_logged:
            return
        self._disconnect_logged = True
        _LOGGER.warning(
            "ESP32-2 TCP bridge disconnected: %s",
            error,
            exc_info=include_traceback,
        )


class Esp32BridgeServer:
    """Accept one remote ESP32-2 transport at a time for the serial manager."""

    def __init__(
        self,
        serial_manager,
        host=DEFAULT_BRIDGE_HOST,
        port=DEFAULT_BRIDGE_PORT,
        auth_token=None,
    ):
        self._serial_manager = serial_manager
        self._host = host
        self._port = port
        self._auth_token = (
            configured_secret("GATEWAY_BRIDGE_TOKEN")
            if auth_token is None
            else auth_token
        )
        self._listener = None
        self._stop_event = Event()
        self._thread = None

    def start(self):
        if self._thread is not None and self._thread.is_alive():
            return self._port
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((self._host, self._port))
        listener.listen(1)
        listener.settimeout(0.25)
        self._listener = listener
        self._stop_event.clear()
        self._thread = Thread(
            target=self._accept_loop,
            daemon=True,
            name="esp32-2-tcp-bridge",
        )
        self._thread.start()
        return listener.getsockname()[1]

    def stop(self):
        self._stop_event.set()
        listener = self._listener
        self._listener = None
        if listener is not None:
            listener.close()
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=1.0)
        self._thread = None

    def _accept_loop(self):
        while not self._stop_event.is_set():
            listener = self._listener
            if listener is None:
                return
            try:
                client, _address = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            try:
                codec = authenticate_server_side(client, self._auth_token)
                _LOGGER.info(
                    "Authenticated ESP32-2 TCP bridge client from %s:%s",
                    *_address,
                )
                transport = SocketLineConnection(client, codec)
                self._serial_manager.connect_transport(transport, "TCP bridge")
            except (OSError, SerialManagerError, ValueError) as error:
                _LOGGER.warning(
                    "ESP32-2 TCP bridge connection rejected from %s:%s: %s",
                    *_address,
                    error,
                )
                client.close()
                continue
            _LOGGER.warning(
                "ESP32-2 TCP bridge connection attached from %s:%s",
                *_address,
            )


__all__ = [
    "BRIDGE_IDLE_TIMEOUT_SECONDS",
    "Esp32BridgeServer",
    "SocketLineConnection",
]
