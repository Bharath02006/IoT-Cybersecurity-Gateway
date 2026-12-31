"""Passive classification of observed traffic against configured policies."""

import ipaddress

from gateway.device_inventory import (
    DeviceInventory,
    ESP32_DEVICE_ID,
    LAPTOP_DEVICE_ID,
    LAPTOP_IP,
)


EXPECTED = "EXPECTED"
KNOWN_BACKGROUND = "KNOWN_BACKGROUND"
UNKNOWN = "UNKNOWN"
IDENTITY_UNVERIFIED = "IDENTITY_UNVERIFIED"

DEFAULT_EXPECTED_RULES = (
    {
        "rule_id": "esp32-to-laptop-receiver",
        "source_device": ESP32_DEVICE_ID,
        "destination_device": LAPTOP_DEVICE_ID,
        "destination_ip": LAPTOP_IP,
        "transport": "TCP",
        "destination_port": 5000,
        "direction": "Rx",
    },
    {
        "rule_id": "laptop-to-esp32-receiver-response",
        "source_device": LAPTOP_DEVICE_ID,
        "destination_device": ESP32_DEVICE_ID,
        "source_ip": LAPTOP_IP,
        "source_port": 5000,
        "transport": "TCP",
        "direction": "Tx",
    },
)

DEFAULT_BACKGROUND_RULES = (
    {
        "rule_id": "laptop-mdns-ipv4",
        "source_device": LAPTOP_DEVICE_ID,
        "destination_ip": "224.0.0.251",
        "transport": "UDP",
        "destination_port": 5353,
        "direction": "Tx",
    },
    {
        "rule_id": "laptop-mdns-ipv6",
        "source_device": LAPTOP_DEVICE_ID,
        "destination_ip": "ff02::fb",
        "transport": "UDP",
        "destination_port": 5353,
        "direction": "Tx",
    },
)

_RULE_FIELDS = {
    "rule_id",
    "source_device",
    "destination_device",
    "source_ip",
    "destination_ip",
    "source_port",
    "destination_port",
    "transport",
    "protocol",
    "direction",
}


class TrafficPolicy:
    """Classify packets without treating unknown traffic as an attack."""

    def __init__(
        self,
        inventory=None,
        *,
        expected_rules=None,
        background_rules=None,
    ):
        self.inventory = inventory if inventory is not None else DeviceInventory()
        if not isinstance(self.inventory, DeviceInventory):
            raise ValueError("inventory must be a DeviceInventory")
        self.expected_rules = _normalize_rules(
            DEFAULT_EXPECTED_RULES if expected_rules is None else expected_rules,
            "expected",
            self.inventory,
        )
        self.background_rules = _normalize_rules(
            DEFAULT_BACKGROUND_RULES if background_rules is None else background_rules,
            "background",
            self.inventory,
        )

    def classify_packet(self, packet):
        """Return a structured policy result; never imply an attack finding."""
        identities = self.inventory.identify_packet(packet)
        parsed, error = _parse_packet(packet)
        if error is not None:
            return _classification_result(
                IDENTITY_UNVERIFIED,
                identities,
                None,
                f"Packet fields are insufficient or malformed: {error}.",
            )

        source_identity = identities["source"]
        destination_identity = identities["destination"]
        for rule in self.expected_rules:
            if rule.get("rule_id") == "esp32-to-laptop-receiver":
                confirmed_ip = self.inventory.confirmed_esp32_ip
                if confirmed_ip is None or parsed["source_ip"] != confirmed_ip:
                    continue
            if rule.get("rule_id") == "laptop-to-esp32-receiver-response":
                confirmed_ip = self.inventory.confirmed_esp32_ip
                if confirmed_ip is None or parsed["destination_ip"] != confirmed_ip:
                    continue
            if _rule_matches(
                rule,
                parsed,
                source_identity,
                destination_identity,
                require_verified_source=True,
            ):
                return _classification_result(
                    EXPECTED,
                    identities,
                    rule["rule_id"],
                    "Packet matches a configured expected communication flow.",
                )

        for rule in self.background_rules:
            if _rule_matches(
                rule,
                parsed,
                source_identity,
                destination_identity,
                require_verified_source=False,
            ):
                return _classification_result(
                    KNOWN_BACKGROUND,
                    identities,
                    rule["rule_id"],
                    "Packet matches an explicitly configured background flow.",
                )

        if (
            source_identity["status"] != "verified"
            or destination_identity["status"] != "verified"
        ):
            return _classification_result(
                IDENTITY_UNVERIFIED,
                identities,
                None,
                "One or both packet endpoint identities cannot be verified.",
            )

        return _classification_result(
            UNKNOWN,
            identities,
            None,
            "Packet does not match a configured policy; unknown traffic is not an attack classification.",
        )


def _normalize_rules(rules, rule_type, inventory):
    try:
        iterator = iter(rules)
    except TypeError as error:
        raise ValueError(f"{rule_type}_rules must be iterable") from error

    normalized_rules = []
    for index, rule in enumerate(iterator, start=1):
        if not isinstance(rule, dict):
            raise ValueError(f"{rule_type} rule {index} must be an object")
        unknown_fields = set(rule) - _RULE_FIELDS
        if unknown_fields:
            raise ValueError(
                f"{rule_type} rule {index} has unsupported fields: "
                + ", ".join(sorted(unknown_fields))
            )
        normalized = dict(rule)
        rule_id = normalized.get("rule_id", f"{rule_type}-{index}")
        if not isinstance(rule_id, str) or not rule_id.strip():
            raise ValueError(f"{rule_type} rule {index} needs a non-empty rule_id")
        normalized["rule_id"] = rule_id.strip()

        for field in ("source_device", "destination_device"):
            if field in normalized:
                device_id = normalized[field]
                if not isinstance(device_id, str) or not inventory.has_device(device_id):
                    raise ValueError(
                        f"{rule_type} rule {index} references an unknown {field}"
                    )

        for field in ("source_ip", "destination_ip"):
            if field in normalized:
                normalized[field] = _normalize_ip(normalized[field], field, rule_type, index)

        for field in ("source_port", "destination_port"):
            if field in normalized:
                normalized[field] = _normalize_port(
                    normalized[field],
                    field,
                    rule_type,
                    index,
                )

        transport = normalized.get("transport")
        protocol = normalized.get("protocol")
        if transport is not None and protocol is not None:
            if not isinstance(transport, str) or not isinstance(protocol, str):
                raise ValueError(f"{rule_type} rule {index} has an invalid protocol")
            if transport.upper() != protocol.upper():
                raise ValueError(f"{rule_type} rule {index} has conflicting protocols")
        transport = protocol if transport is None else transport
        if transport is not None:
            if not isinstance(transport, str) or transport.upper() not in ("TCP", "UDP"):
                raise ValueError(f"{rule_type} rule {index} protocol must be TCP or UDP")
            normalized["transport"] = transport.upper()
        normalized.pop("protocol", None)

        if "direction" in normalized:
            direction = normalized["direction"]
            if not isinstance(direction, str) or direction.upper() not in ("RX", "TX"):
                raise ValueError(f"{rule_type} rule {index} direction must be Rx or Tx")
            normalized["direction"] = direction.capitalize()

        if len(normalized) == 1:
            raise ValueError(f"{rule_type} rule {index} has no match conditions")
        normalized_rules.append(normalized)
    return tuple(normalized_rules)


def _parse_packet(packet):
    if not isinstance(packet, dict):
        return None, "packet must be an object"

    parsed = {}
    for field in ("source_ip", "destination_ip"):
        try:
            parsed[field] = _normalize_ip(packet.get(field), field, "packet", None)
        except ValueError as error:
            return None, str(error)

    transport = packet.get("transport")
    protocol = packet.get("protocol")
    if transport is not None and protocol is not None:
        if not isinstance(transport, str) or not isinstance(protocol, str):
            return None, "transport/protocol must be TCP or UDP"
        if transport.upper() != protocol.upper():
            return None, "transport and protocol conflict"
    transport = protocol if transport is None else transport
    if not isinstance(transport, str) or transport.upper() not in ("TCP", "UDP"):
        return None, "transport/protocol must be TCP or UDP"
    parsed["transport"] = transport.upper()

    for field in ("source_port", "destination_port"):
        try:
            parsed[field] = _normalize_port(packet.get(field), field, "packet", None)
        except ValueError as error:
            return None, str(error)

    direction = packet.get("direction")
    if direction is not None:
        if not isinstance(direction, str) or direction.upper() not in ("RX", "TX"):
            return None, "direction must be Rx or Tx when supplied"
        parsed["direction"] = direction.capitalize()
    else:
        parsed["direction"] = None
    return parsed, None


def _rule_matches(
    rule,
    packet,
    source_identity,
    destination_identity,
    *,
    require_verified_source,
):
    if require_verified_source and source_identity["status"] != "verified":
        return False
    identities = {
        "source_device": source_identity,
        "destination_device": destination_identity,
    }
    for field, identity in identities.items():
        if field in rule and (
            identity["status"] != "verified"
            or identity["device_id"] != rule[field]
        ):
            return False
    for field in (
        "source_ip",
        "destination_ip",
        "source_port",
        "destination_port",
        "transport",
    ):
        if field in rule and packet[field] != rule[field]:
            return False
    if (
        "direction" in rule
        and packet["direction"] is not None
        and packet["direction"] != rule["direction"]
    ):
        return False
    return True


def _normalize_ip(value, field, rule_type, index):
    context = f"{rule_type} {field}" if index is None else f"{rule_type} rule {index} {field}"
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{context} must be a valid IP address")
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError as error:
        raise ValueError(f"{context} must be a valid IP address") from error


def _normalize_port(value, field, rule_type, index):
    context = f"{rule_type} {field}" if index is None else f"{rule_type} rule {index} {field}"
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not 1 <= value <= 65535
    ):
        raise ValueError(f"{context} must be an integer from 1 to 65535")
    return value


def _classification_result(classification, identities, rule_id, explanation):
    return {
        "classification": classification,
        "source_identity": identities["source"],
        "destination_identity": identities["destination"],
        "matched_rule": rule_id,
        "explanation": explanation,
    }
