"""Network identity settings for the IoT Cybersecurity Gateway.

The IP defaults use the documentation-only 192.0.2.0/24 example range.
Set the adapter identity variables and any real network overrides before
importing or starting the gateway.
"""

from dataclasses import dataclass
import ipaddress
import os
import re


_DEFAULT_ESP32_IP = "192.0.2.10"
_DEFAULT_LAPTOP_IP = "192.0.2.1"
_DEFAULT_ESP32_MAC = "02:45:53:50:31:01"
_DEFAULT_NETWORK_CIDR = "192.0.2.0/24"
_MAC_ADDRESS = re.compile(r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}")


@dataclass(frozen=True)
class NetworkConfig:
    esp32_ip: str
    laptop_ip: str
    esp32_mac: str
    laptop_mac: str
    network: ipaddress.IPv4Network
    adapter_name: str
    adapter_description: str
    adapter_index: int


def load_network_config(environ=None):
    """Load validated network settings from an environment mapping."""
    environment = os.environ if environ is None else environ
    esp32_ip = _read_ipv4(environment, "GATEWAY_ESP32_IP", _DEFAULT_ESP32_IP)
    laptop_ip = _read_ipv4(environment, "GATEWAY_LAPTOP_IP", _DEFAULT_LAPTOP_IP)
    esp32_mac = _read_mac(environment, "GATEWAY_ESP32_MAC", _DEFAULT_ESP32_MAC)
    laptop_mac = _read_mac(environment, "GATEWAY_LAPTOP_MAC", None)
    adapter_name = _read_required_value(environment, "GATEWAY_ADAPTER_NAME")
    adapter_description = _read_required_value(
        environment,
        "GATEWAY_ADAPTER_DESCRIPTION",
    )
    adapter_index = _read_positive_integer(environment, "GATEWAY_ADAPTER_INDEX")
    network = _read_network(
        environment,
        "GATEWAY_NETWORK_CIDR",
        _DEFAULT_NETWORK_CIDR,
    )
    if ipaddress.ip_address(esp32_ip) not in network:
        raise ValueError("GATEWAY_ESP32_IP must belong to GATEWAY_NETWORK_CIDR")
    if ipaddress.ip_address(laptop_ip) not in network:
        raise ValueError("GATEWAY_LAPTOP_IP must belong to GATEWAY_NETWORK_CIDR")
    return NetworkConfig(
        esp32_ip,
        laptop_ip,
        esp32_mac,
        laptop_mac,
        network,
        adapter_name,
        adapter_description,
        adapter_index,
    )


def _read_value(environ, name, default):
    value = environ.get(name, default)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    return value.strip()


def _read_ipv4(environ, name, default):
    value = _read_value(environ, name, default)
    try:
        address = ipaddress.ip_address(value)
    except ValueError as error:
        raise ValueError(f"{name} must be a valid IPv4 address") from error
    if not isinstance(address, ipaddress.IPv4Address):
        raise ValueError(f"{name} must be a valid IPv4 address")
    return str(address)


def _read_mac(environ, name, default):
    if default is None and name not in environ:
        raise ValueError(
            f"{name} is required; set it to the gateway adapter MAC address"
        )
    value = _read_value(environ, name, default)
    if _MAC_ADDRESS.fullmatch(value) is None:
        raise ValueError(f"{name} must be a valid MAC address")
    return value.replace("-", ":").lower()


def _read_required_value(environ, name):
    if name not in environ:
        raise ValueError(f"{name} is required")
    return _read_value(environ, name, None)


def _read_positive_integer(environ, name):
    value = _read_required_value(environ, name)
    try:
        number = int(value)
    except ValueError as error:
        raise ValueError(f"{name} must be a positive integer") from error
    if number < 1:
        raise ValueError(f"{name} must be a positive integer")
    return number


def _read_network(environ, name, default):
    value = _read_value(environ, name, default)
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError as error:
        raise ValueError(f"{name} must be a valid IPv4 network in CIDR notation") from error
    if not isinstance(network, ipaddress.IPv4Network):
        raise ValueError(f"{name} must be a valid IPv4 network in CIDR notation")
    return network


NETWORK_CONFIG = load_network_config()
ESP32_IP = NETWORK_CONFIG.esp32_ip
LAPTOP_IP = NETWORK_CONFIG.laptop_ip
ESP32_MAC = NETWORK_CONFIG.esp32_mac
LAPTOP_MAC = NETWORK_CONFIG.laptop_mac
NETWORK = NETWORK_CONFIG.network
ADAPTER_NAME = NETWORK_CONFIG.adapter_name
ADAPTER_DESCRIPTION = NETWORK_CONFIG.adapter_description
ADAPTER_INDEX = NETWORK_CONFIG.adapter_index
