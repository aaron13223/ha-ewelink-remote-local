"""Constants for the eWeLink BLE Remote (local) integration. See docs/architecture.md."""

from __future__ import annotations

from typing import Final

DOMAIN: Final = "ewelink_remote_local"

# Every eWeLink BLE remote advertises from this fixed address.
R5_ADDRESS: Final = "66:55:44:33:22:11"
# raw[5:9] = FF FF EE 1B, parsed by HA as the 32-bit service UUID 0x1BEEFFFF.
SERVICE_UUID: Final = "1beeffff-0000-1000-8000-00805f9b34fb"

MANUFACTURER: Final = "SONOFF"
DEFAULT_MODEL: Final = "R5"

CONF_REMOTE_ID: Final = "remote_id"  # 8 lowercase hex chars, e.g. "70369702"
CONF_MODEL: Final = "model"  # e.g. "R5"

# async_dispatcher_send(hass, SIGNAL_PACKET.format(remote_id=...), packet: R5Packet)
SIGNAL_PACKET: Final = "ewelink_remote_local_{remote_id}"

BUTTON_COUNT: Final = 6
# button number (1..6) -> translation_key
BUTTON_KEYS: Final = {
    1: "top_left",
    2: "top_center",
    3: "top_right",
    4: "bottom_left",
    5: "bottom_center",
    6: "bottom_right",
}

EVENT_SINGLE: Final = "single_press"
EVENT_DOUBLE: Final = "double_press"
EVENT_LONG: Final = "long_press"
# packet action (0..2) -> event_type
ACTION_EVENT_TYPES: Final = {0: EVENT_SINGLE, 1: EVENT_DOUBLE, 2: EVENT_LONG}
EVENT_TYPES: Final = [EVENT_SINGLE, EVENT_DOUBLE, EVENT_LONG]

PAIRING_TIMEOUT: Final = 60  # seconds

ISSUE_RAW_UNAVAILABLE: Final = "raw_advertisement_unavailable"
