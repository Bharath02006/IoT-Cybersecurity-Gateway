"""Configured device identities for passive packet classification."""

import ipaddress
import re
from threading import RLock
from time import time

from gateway.network_config import (
    ESP32_IP,
    ESP32_MAC,
    LAPTOP_IP,
    LAPTOP_MAC,
    NETWORK,
)


ESP32_DEVICE_ID = "ESP32-1"
LAPTOP_DEVICE_ID = "laptop-ethernet"

_MAC_ADDRESS = re.compile(r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}")


class DeviceInventory:
    """Map configured IP and MAC addresses to named devices.

    An IP address is a lookup hint, not proof of device identity. A device is
    verified only when a configured MAC mapping agrees with any known IP
    mapping; a configured MAC can identify the device when its IP is not known.
    Verification means matching this observed inventory, not permanent
    physical-device authentication.
    """

    def __init__(self, devices=()):
        self._lock = RLock()
        self._devices = {}
        self._ip_to_device = {}
        self._mac_to_device = {}
        self._esp32_candidate = None
        self._esp32_confirmed_ip = None
        self._esp32_confirmed_at = None
        self.register_device(
            ESP32_DEVICE_ID,
            name=ESP32_DEVICE_ID,
            # Keep the legacy address mapped until a replacement is confirmed.
            # It is not considered confirmed and cannot be used for demos.
            ip_addresses=(ESP32_IP,),
            mac_addresses=(ESP32_MAC,),
        )
        self.register_device(
            LAPTOP_DEVICE_ID,
            name="Laptop Ethernet",
            ip_addresses=(LAPTOP_IP,),
            mac_addresses=(LAPTOP_MAC,),
        )
        for device in devices:
            if not isinstance(device, dict):
                raise ValueError("each device definition must be an object")
            self.register_device(
                device.get("device_id"),
                name=device.get("name"),
                ip_addresses=device.get("ip_addresses", ()),
                mac_addresses=device.get("mac_addresses", ()),
            )

    @property
    def confirmed_esp32_ip(self):
        """Return the IP corroborated by complete configured telemetry windows."""
        with self._lock:
            return self._esp32_confirmed_ip

    def confirmed_esp32_ip_is_fresh(self, max_age_seconds, *, now=None):
        with self._lock:
            address = self._esp32_confirmed_ip
            observed_at = self._esp32_confirmed_at
            if address is None or observed_at is None:
                return None
            current_time = time() if now is None else now
            if current_time - observed_at > max_age_seconds:
                return None
            return address

    def observe_esp32_telemetry_window(self, ip_address, event_ids, window_id):
        """Corroborate one candidate using raw-valid telemetry from one window.

        The caller must first verify capture completeness, interface identity,
        Ethernet addresses, destination, protocol, and telemetry port.
        """
        try:
            address = _normalize_ip(ip_address)
            parsed = ipaddress.ip_address(address)
        except ValueError:
            self.reject_esp32_ip_candidate()
            return False
        if (
            not isinstance(parsed, ipaddress.IPv4Address)
            or parsed not in NETWORK
            or address in (
                str(NETWORK.network_address),
                LAPTOP_IP,
                str(NETWORK.broadcast_address),
            )
            or not isinstance(window_id, str) or not window_id
            or not isinstance(event_ids, (tuple, list, set, frozenset))
        ):
            self.reject_esp32_ip_candidate()
            return False
        valid_ids = {
            value for value in event_ids
            if isinstance(value, int) and not isinstance(value, bool) and value > 0
        }
        if not valid_ids:
            self.reject_esp32_ip_candidate()
            return False
        with self._lock:
            owner = self._ip_to_device.get(address)
            if owner is not None and owner != ESP32_DEVICE_ID:
                self._esp32_candidate = None
                return False
            if self._esp32_confirmed_ip == address:
                self._esp32_confirmed_at = time()
                self._esp32_candidate = None
                return True
            candidate = self._esp32_candidate
            if candidate is None or candidate["ip"] != address:
                candidate = {"ip": address, "windows": set(), "events": set()}
                self._esp32_candidate = candidate
            if window_id in candidate["windows"]:
                return False
            candidate["windows"].add(window_id)
            candidate["events"].update(valid_ids)
            if len(candidate["windows"]) < 2 or len(candidate["events"]) < 2:
                return False
            device = self._devices[ESP32_DEVICE_ID]
            for old_address in tuple(device["ip_addresses"]):
                if self._ip_to_device.get(old_address) == ESP32_DEVICE_ID:
                    del self._ip_to_device[old_address]
            device["ip_addresses"] = {address}
            self._ip_to_device[address] = ESP32_DEVICE_ID
            self._esp32_confirmed_ip = address
            self._esp32_confirmed_at = time()
            self._esp32_candidate = None
            return True

    def reject_esp32_ip_candidate(self):
        """Discard pending corroboration after conflicting raw telemetry evidence."""
        with self._lock:
            self._esp32_candidate = None

    @property
    def devices(self):
        """Return a copy of the configured inventory."""
        return [
            {
                "device_id": device_id,
                "name": device["name"],
                "ip_addresses": sorted(device["ip_addresses"]),
                "mac_addresses": sorted(device["mac_addresses"]),
            }
            for device_id, device in sorted(self._devices.items())
        ]

    def register_device(
        self,
        device_id,
        *,
        name=None,
        ip_addresses=(),
        mac_addresses=(),
    ):
        """Register a device and any explicitly verified address mappings."""
        if not isinstance(device_id, str) or not device_id.strip():
            raise ValueError("device_id must be a non-empty string")
        device_id = device_id.strip()
        existing = self._devices.get(device_id)
        if name is None:
            name = device_id if existing is None else existing["name"]
        if not isinstance(name, str) or not name.strip():
            raise ValueError("device name must be a non-empty string")

        normalized_ips = {
            _normalize_ip(address)
            for address in _address_values(ip_addresses, "ip_addresses")
        }
        normalized_macs = {
            _normalize_mac(address)
            for address in _address_values(mac_addresses, "mac_addresses")
        }
        for normalized in normalized_ips:
            owner = self._ip_to_device.get(normalized)
            if owner is not None and owner != device_id:
                raise ValueError(f"IP address {normalized} is already assigned to {owner}")
        for normalized in normalized_macs:
            owner = self._mac_to_device.get(normalized)
            if owner is not None and owner != device_id:
                raise ValueError(
                    f"MAC address {normalized} is already assigned to {owner}"
                )

        if existing is None:
            existing = {
                "name": name.strip(),
                "ip_addresses": set(),
                "mac_addresses": set(),
            }
            self._devices[device_id] = existing
        else:
            existing["name"] = name.strip()

        for normalized in normalized_ips:
            self._ip_to_device[normalized] = device_id
            existing["ip_addresses"].add(normalized)
        for normalized in normalized_macs:
            self._mac_to_device[normalized] = device_id
            existing["mac_addresses"].add(normalized)
        return device_id

    def register_mac(self, device_id, mac_address):
        """Add an explicitly verified MAC-to-device mapping."""
        if device_id not in self._devices:
            raise ValueError(f"device {device_id!r} is not registered")
        normalized = _normalize_mac(mac_address)
        owner = self._mac_to_device.get(normalized)
        if owner is not None and owner != device_id:
            raise ValueError(
                f"MAC address {normalized} is already assigned to {owner}"
            )
        self._mac_to_device[normalized] = device_id
        self._devices[device_id]["mac_addresses"].add(normalized)
        return normalized

    def identify_endpoint(self, ip_address=None, mac_address=None):
        """Return a verified or explicitly unverified endpoint identity."""
        with self._lock:
            return self._identify_endpoint_unlocked(ip_address, mac_address)

    def _identify_endpoint_unlocked(self, ip_address=None, mac_address=None):
        normalized_ip = None
        normalized_mac = None
        ip_error = None
        mac_error = None
        if ip_address is not None and str(ip_address).strip():
            try:
                normalized_ip = _normalize_ip(ip_address)
            except ValueError:
                ip_error = "IP address is missing or malformed"
        if mac_address is not None and str(mac_address).strip():
            try:
                normalized_mac = _normalize_mac(mac_address)
            except ValueError:
                mac_error = "MAC address is malformed"

        ip_device = self._ip_to_device.get(normalized_ip)
        mac_device = self._mac_to_device.get(normalized_mac)
        candidates = sorted({device for device in (ip_device, mac_device) if device})

        if ip_error or mac_error:
            return self._identity_result(
                None,
                "unverified",
                ip_error or mac_error,
                normalized_ip,
                normalized_mac,
                candidates,
            )
        if ip_device and mac_device and ip_device != mac_device:
            return self._identity_result(
                None,
                "unverified",
                "configured IP and MAC mappings refer to different devices",
                normalized_ip,
                normalized_mac,
                candidates,
            )
        if mac_device:
            return self._identity_result(
                mac_device,
                "verified",
                "matches an explicitly configured MAC mapping; not permanent physical authentication",
                normalized_ip,
                normalized_mac,
                candidates,
            )
        if ip_device:
            reason = (
                "IP matches a configured device, but the supplied MAC is not "
                "present in the configured inventory"
                if normalized_mac
                else "IP matches a configured device, but no verified MAC "
                "mapping confirms physical identity"
            )
        elif normalized_mac:
            reason = "MAC address is not present in the configured inventory"
        else:
            reason = "no configured MAC mapping verifies this endpoint"
        return self._identity_result(
            ip_device,
            "unverified",
            reason,
            normalized_ip,
            normalized_mac,
            candidates,
        )

    def identify_packet(self, packet):
        """Identify packet endpoints without treating an IP address as proof."""
        if not isinstance(packet, dict):
            packet = {}
        return {
            "source": self.identify_endpoint(
                packet.get("source_ip"),
                packet.get("source_mac"),
            ),
            "destination": self.identify_endpoint(
                packet.get("destination_ip"),
                packet.get("destination_mac"),
            ),
        }

    def observed_devices(self, packets):
        """Return unique configured identities verified in captured packet endpoints."""
        observed = {}
        for packet in packets:
            identities = self.identify_packet(packet)
            for identity in identities.values():
                if identity.get("status") != "verified":
                    continue
                device_id = identity.get("device_id")
                if device_id not in self._devices:
                    continue
                entry = observed.setdefault(device_id, {
                    "device_id": device_id,
                    "name": self._devices[device_id]["name"],
                    "ip_addresses": set(),
                    "mac_addresses": set(),
                })
                if identity.get("ip_address"):
                    entry["ip_addresses"].add(identity["ip_address"])
                if identity.get("mac_address"):
                    entry["mac_addresses"].add(identity["mac_address"])
        return [
            {
                **entry,
                "ip_addresses": sorted(entry["ip_addresses"]),
                "mac_addresses": sorted(entry["mac_addresses"]),
            }
            for _, entry in sorted(observed.items())
        ]

    def has_device(self, device_id):
        return device_id in self._devices

    def _identity_result(
        self,
        device_id,
        status,
        reason,
        ip_address,
        mac_address,
        candidates,
    ):
        name = None if device_id is None else self._devices[device_id]["name"]
        return _identity_result(
            device_id,
            name,
            status,
            reason,
            ip_address,
            mac_address,
            candidates,
        )


def _address_values(values, field_name):
    if isinstance(values, str):
        return (values,)
    try:
        return tuple(values)
    except TypeError as error:
        raise ValueError(f"{field_name} must be a string or iterable of strings") from error


def _normalize_ip(value):
    if not isinstance(value, str) or not value.strip():
        raise ValueError("IP address must be a non-empty string")
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError as error:
        raise ValueError(f"invalid IP address: {value!r}") from error


def _normalize_mac(value):
    if not isinstance(value, str):
        raise ValueError("MAC address must be a string")
    candidate = value.strip()
    if _MAC_ADDRESS.fullmatch(candidate) is None:
        raise ValueError(f"invalid MAC address: {value!r}")
    return candidate.replace("-", ":").lower()


def _identity_result(
    device_id,
    name,
    status,
    reason,
    ip_address,
    mac_address,
    candidates,
):
    return {
        "device_id": device_id,
        "name": name,
        "status": status,
        "reason": reason,
        "ip_address": ip_address,
        "mac_address": mac_address,
        "candidate_device_ids": candidates,
    }
