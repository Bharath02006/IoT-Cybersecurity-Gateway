"""Mutual authentication and integrity framing for the ESP32-2 TCP bridge."""

import base64
import hashlib
import hmac
import secrets
from typing import NoReturn


AUTH_TIMEOUT_SECONDS = 3.0
MAX_AUTH_LINE_BYTES = 192
MAX_BRIDGE_LINE_BYTES = 4096
MAX_BRIDGE_FRAME_BYTES = MAX_BRIDGE_LINE_BYTES * 2 + 128
_HEX_DIGITS = frozenset(b"0123456789abcdefABCDEF")


def receive_auth_line(connection):
    line = bytearray()
    while len(line) <= MAX_AUTH_LINE_BYTES:
        byte = connection.recv(1)
        if not byte:
            raise ConnectionError("bridge peer closed during authentication")
        if byte == b"\n":
            return bytes(line)
        line.extend(byte)
    raise ValueError("bridge authentication line is too long")


def _mac(key, message):
    return hmac.new(key, message, hashlib.sha256).digest()


def _parse_hex(value, expected_length):
    if (
        len(value) != expected_length * 2
        or any(character not in _HEX_DIGITS for character in value)
    ):
        raise ValueError("invalid hexadecimal authentication value")
    return bytes.fromhex(value.decode("ascii"))


def _session_codec(token, server_nonce, client_nonce, *, server_side):
    token_bytes = token.encode("utf-8")
    session_key = _mac(
        token_bytes,
        b"bridge-session\x00" + server_nonce + client_nonce,
    )
    client_to_server_key = _mac(session_key, b"client-to-server")
    server_to_client_key = _mac(session_key, b"server-to-client")
    if server_side:
        return AuthenticatedLineCodec(
            send_key=server_to_client_key,
            receive_key=client_to_server_key,
        )
    return AuthenticatedLineCodec(
        send_key=client_to_server_key,
        receive_key=server_to_client_key,
    )


def _reject_authentication(connection, message) -> NoReturn:
    connection.sendall(b"AUTH_FAILED\n")
    raise PermissionError(message)


def authenticate_server_side(connection, token):
    server_nonce = secrets.token_bytes(32)
    connection.settimeout(AUTH_TIMEOUT_SECONDS)
    connection.sendall(
        b"AUTH_CHALLENGE " + server_nonce.hex().encode("ascii") + b"\n"
    )

    fields = receive_auth_line(connection).split(b" ")
    if len(fields) != 3 or fields[0] != b"AUTH_CLIENT":
        _reject_authentication(connection, "invalid bridge client authentication")
    try:
        client_nonce = _parse_hex(fields[1], 32)
        client_proof = _parse_hex(fields[2], 32)
    except (UnicodeDecodeError, ValueError):
        _reject_authentication(connection, "invalid bridge client authentication")

    token_bytes = token.encode("utf-8")
    expected_client_proof = _mac(
        token_bytes,
        b"client-auth\x00" + server_nonce + client_nonce,
    )
    if not hmac.compare_digest(client_proof, expected_client_proof):
        _reject_authentication(connection, "bridge client authentication failed")

    server_proof = _mac(
        token_bytes,
        b"server-auth\x00" + server_nonce + client_nonce + client_proof,
    )
    connection.sendall(b"AUTH_SERVER " + server_proof.hex().encode("ascii") + b"\n")
    return _session_codec(
        token,
        server_nonce,
        client_nonce,
        server_side=True,
    )


def authenticate_client_side(connection, token):
    connection.settimeout(AUTH_TIMEOUT_SECONDS)
    challenge = receive_auth_line(connection).split(b" ")
    if len(challenge) != 2 or challenge[0] != b"AUTH_CHALLENGE":
        raise PermissionError("bridge server sent an invalid authentication challenge")
    try:
        server_nonce = _parse_hex(challenge[1], 32)
    except (UnicodeDecodeError, ValueError) as error:
        raise PermissionError(
            "bridge server sent an invalid authentication challenge"
        ) from error

    client_nonce = secrets.token_bytes(32)
    token_bytes = token.encode("utf-8")
    client_proof = _mac(
        token_bytes,
        b"client-auth\x00" + server_nonce + client_nonce,
    )
    connection.sendall(
        b"AUTH_CLIENT "
        + client_nonce.hex().encode("ascii")
        + b" "
        + client_proof.hex().encode("ascii")
        + b"\n"
    )

    response = receive_auth_line(connection).split(b" ")
    if len(response) != 2 or response[0] != b"AUTH_SERVER":
        raise PermissionError("bridge server rejected authentication")
    try:
        server_proof = _parse_hex(response[1], 32)
    except (UnicodeDecodeError, ValueError) as error:
        raise PermissionError("bridge server sent an invalid proof") from error
    expected_server_proof = _mac(
        token_bytes,
        b"server-auth\x00" + server_nonce + client_nonce + client_proof,
    )
    if not hmac.compare_digest(server_proof, expected_server_proof):
        raise PermissionError("bridge server authentication failed")

    return _session_codec(
        token,
        server_nonce,
        client_nonce,
        server_side=False,
    )


class AuthenticatedLineCodec:
    """Encode JSONL as authenticated, ordered frames for one bridge session."""

    def __init__(self, *, send_key, receive_key):
        self._send_key = send_key
        self._receive_key = receive_key
        self._send_sequence = 0
        self._receive_sequence = 0

    def encode(self, payload):
        if (
            not isinstance(payload, bytes)
            or not payload.endswith(b"\n")
            or len(payload) > MAX_BRIDGE_LINE_BYTES
        ):
            raise ValueError("bridge payload must be a newline-terminated line of at most 4096 bytes")
        sequence = self._send_sequence
        if sequence >= 2**64:
            raise OverflowError("bridge send sequence exhausted")
        sequence_bytes = sequence.to_bytes(8, "big")
        tag = _mac(
            self._send_key,
            b"bridge-frame\x00" + sequence_bytes + payload,
        )
        frame = (
            f"{sequence:016x} ".encode("ascii")
            + tag.hex().encode("ascii")
            + b" "
            + base64.b64encode(payload)
            + b"\n"
        )
        self._send_sequence += 1
        return frame

    def decode(self, frame):
        if len(frame) > MAX_BRIDGE_FRAME_BYTES or not frame.endswith(b"\n"):
            raise ValueError("bridge frame is malformed or too large")
        fields = frame[:-1].split(b" ", 2)
        if len(fields) != 3:
            raise ValueError("bridge frame is malformed")
        try:
            sequence_bytes = _parse_hex(fields[0], 8)
            sequence = int.from_bytes(sequence_bytes, "big")
            tag = _parse_hex(fields[1], 32)
            payload = base64.b64decode(fields[2], validate=True)
        except (ValueError, UnicodeDecodeError) as error:
            raise ValueError("bridge frame is malformed") from error

        if sequence != self._receive_sequence:
            raise PermissionError("bridge frame sequence is invalid or replayed")
        if not payload.endswith(b"\n") or len(payload) > MAX_BRIDGE_LINE_BYTES:
            raise ValueError("bridge payload is malformed or too large")
        expected_tag = _mac(
            self._receive_key,
            b"bridge-frame\x00" + sequence_bytes + payload,
        )
        if not hmac.compare_digest(tag, expected_tag):
            raise PermissionError("bridge frame integrity check failed")

        self._receive_sequence += 1
        return payload
