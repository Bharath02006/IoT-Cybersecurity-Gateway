"""Environment-backed security settings shared by gateway processes."""

import ipaddress
import os


MINIMUM_SECRET_LENGTH = 32


def configured_secret(name):
    value = os.environ.get(name)
    if value is None or len(value) < MINIMUM_SECRET_LENGTH:
        raise RuntimeError(
            f"{name} must be set to a secret with at least "
            f"{MINIMUM_SECRET_LENGTH} characters"
        )
    if any(character in value for character in "\r\n"):
        raise RuntimeError(f"{name} must not contain line breaks")
    return value


def configured_ipv4(name, default):
    value = os.environ.get(name, default)
    try:
        return str(ipaddress.IPv4Address(value))
    except ipaddress.AddressValueError as error:
        raise RuntimeError(f"{name} must be a valid IPv4 address") from error
