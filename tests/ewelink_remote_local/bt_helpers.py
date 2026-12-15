"""Minimal Bluetooth test helpers for the ewelink_remote_local test suite.

Vendored and adapted from Home Assistant Core's
``tests/components/bluetooth/__init__.py`` at tag 2026.10.4
(https://raw.githubusercontent.com/home-assistant/core/2026.10.4/tests/components/bluetooth/__init__.py).

Copyright Home Assistant contributors.
Licensed under the Apache License, Version 2.0 (the "License"); you may not use
this file except in compliance with the License. You may obtain a copy of the
License at https://www.apache.org/licenses/LICENSE-2.0.

Modifications for this project:
- Keep ``raw`` bytes when injecting (Core's upstream helper constructs fresh
  service info without forwarding ``raw``/``source``/``time`` in some paths).
- Add ``make_service_info()`` which builds a ``BluetoothServiceInfoBleak`` for
  the fixed eWeLink R5 address with ``raw`` set and GAP advertisement fields
  derived from the raw bytes via ``bluetooth_data_tools``.
"""

from __future__ import annotations

from collections.abc import Generator
from contextlib import contextmanager, suppress
import time as _time
from typing import Any
from unittest.mock import patch

from bleak.backends.scanner import AdvertisementData, BLEDevice
from bluetooth_data_tools import parse_advertisement_data_bytes
from homeassistant.components.bluetooth import (
    SOURCE_LOCAL,
    BluetoothServiceInfo,
    BluetoothServiceInfoBleak,
    async_get_advertisement_callback,
)
from homeassistant.core import HomeAssistant

from custom_components.ewelink_remote_local.const import R5_ADDRESS, SERVICE_UUID

__all__ = (
    "ADVERTISEMENT_DATA_DEFAULTS",
    "BLE_DEVICE_DEFAULTS",
    "R5_ADDRESS",
    "SERVICE_UUID",
    "generate_advertisement_data",
    "generate_ble_device",
    "inject_advertisement",
    "inject_advertisement_with_source",
    "inject_advertisement_with_time_and_source",
    "inject_advertisement_with_time_and_source_connectable",
    "inject_bluetooth_service_info",
    "inject_bluetooth_service_info_with_source",
    "inject_bluetooth_service_info_with_time_and_source",
    "make_service_info",
    "patch_bluetooth_time",
)

ADVERTISEMENT_DATA_DEFAULTS = {
    "local_name": None,
    "manufacturer_data": {},
    "service_data": {},
    "service_uuids": [],
    "rssi": -127,
    "platform_data": (),
    "tx_power": None,
}

BLE_DEVICE_DEFAULTS = {
    "name": None,
    "details": None,
}


@contextmanager
def patch_bluetooth_time(mock_time: float) -> Generator[None]:
    """Patch the bluetooth monotonic clock used for advertisement timestamps."""
    with (
        patch(
            "homeassistant.components.bluetooth.MONOTONIC_TIME", return_value=mock_time
        ),
        patch("habluetooth.base_scanner.monotonic_time_coarse", return_value=mock_time),
        patch("habluetooth.manager.monotonic_time_coarse", return_value=mock_time),
        patch("habluetooth.scanner.monotonic_time_coarse", return_value=mock_time),
    ):
        yield


def generate_advertisement_data(**kwargs: Any) -> AdvertisementData:
    """Generate advertisement data with defaults."""
    new = kwargs.copy()
    for key, value in ADVERTISEMENT_DATA_DEFAULTS.items():
        new.setdefault(key, value)
    return AdvertisementData(**new)


def generate_ble_device(
    address: str | None = None,
    name: str | None = None,
    details: Any | None = None,
    **kwargs: Any,
) -> BLEDevice:
    """Generate a BLEDevice with defaults."""
    new = kwargs.copy()
    if address is not None:
        new["address"] = address
    if name is not None:
        new["name"] = name
    if details is not None:
        new["details"] = details
    for key, value in BLE_DEVICE_DEFAULTS.items():
        new.setdefault(key, value)
    return BLEDevice(**new)


def _advertisement_fields(
    raw: bytes | None,
) -> tuple[str | None, list[str], dict[int, bytes], dict[str, bytes], int | None]:
    """Derive GAP advertisement fields from raw bytes.

    Falls back to the fixed eWeLink service UUID when the raw payload is
    unavailable or unparseable.
    """
    if raw is not None:
        with suppress(Exception):  # malformed raw falls back to defaults below
            local_name, service_uuids, manufacturer_data, service_data, tx_power = (
                parse_advertisement_data_bytes(raw)
            )
            uuids = list(service_uuids)
            if SERVICE_UUID not in uuids:
                uuids.insert(0, SERVICE_UUID)
            return (
                local_name,
                uuids,
                dict(manufacturer_data),
                dict(service_data),
                tx_power,
            )
    return None, [SERVICE_UUID], {}, {}, None


def make_service_info(
    raw: bytes | None,
    *,
    source: str = "hci0",
    time: float | None = None,
    rssi: int = -60,
    name: str | None = None,
    connectable: bool = False,
) -> BluetoothServiceInfoBleak:
    """Build a BluetoothServiceInfoBleak for the fixed R5 address with ``raw`` set.

    The advertisement fields are derived from ``raw`` (GAP service UUID list,
    manufacturer/service data, local name) when possible. ``time`` defaults to
    ``time.monotonic()``, matching HA's pairing freshness comparison.
    """
    local_name, service_uuids, manufacturer_data, service_data, tx_power = (
        _advertisement_fields(raw)
    )
    if name is not None:
        local_name = name
    adv_name = local_name or R5_ADDRESS
    advertisement = generate_advertisement_data(
        local_name=local_name,
        manufacturer_data=manufacturer_data,
        service_data=service_data,
        service_uuids=service_uuids,
        rssi=rssi,
        tx_power=tx_power,
    )
    device = generate_ble_device(address=R5_ADDRESS, name=local_name, details={})
    return BluetoothServiceInfoBleak(
        name=adv_name,
        address=R5_ADDRESS,
        rssi=rssi,
        manufacturer_data=manufacturer_data,
        service_data=service_data,
        service_uuids=service_uuids,
        source=source,
        device=device,
        advertisement=advertisement,
        connectable=connectable,
        time=_time.monotonic() if time is None else time,
        tx_power=tx_power,
        raw=raw,
    )


def _service_info_bleak(
    info: BluetoothServiceInfo | BluetoothServiceInfoBleak,
    *,
    source: str,
    time: float,
    connectable: bool,
    raw: bytes | None,
    has_raw: bool,
) -> BluetoothServiceInfoBleak:
    """Convert/copy service info into a BluetoothServiceInfoBleak."""
    manufacturer_data = info.manufacturer_data
    service_data = info.service_data
    service_uuids = info.service_uuids
    adv_name = info.name or info.address
    local_name = None if info.name in ("", info.address) else info.name
    advertisement = generate_advertisement_data(
        local_name=local_name,
        manufacturer_data=manufacturer_data,
        service_data=service_data,
        service_uuids=service_uuids,
        rssi=info.rssi,
    )
    device = generate_ble_device(address=info.address, name=local_name, details={})
    use_raw = raw if has_raw else getattr(info, "raw", None)
    return BluetoothServiceInfoBleak(
        name=adv_name,
        address=info.address,
        rssi=info.rssi,
        manufacturer_data=manufacturer_data,
        service_data=service_data,
        service_uuids=service_uuids,
        source=source,
        device=device,
        advertisement=advertisement,
        connectable=connectable,
        time=time,
        tx_power=info.tx_power if isinstance(info, BluetoothServiceInfoBleak) else None,
        raw=use_raw,
    )


def inject_bluetooth_service_info(
    hass: HomeAssistant,
    info: BluetoothServiceInfo | BluetoothServiceInfoBleak,
) -> None:
    """Inject a BluetoothServiceInfo into the manager.

    Unlike upstream Core's helper, a ``BluetoothServiceInfoBleak`` is passed
    through unchanged so its ``raw``, ``source`` and ``time`` are preserved.
    Plain ``BluetoothServiceInfo`` is injected as ``SOURCE_LOCAL`` at the
    current monotonic time, like upstream.
    """
    if isinstance(info, BluetoothServiceInfoBleak):
        async_get_advertisement_callback(hass)(info)
        return
    bleak_info = _service_info_bleak(
        info,
        source=SOURCE_LOCAL,
        time=_time.monotonic(),
        connectable=True,
        raw=None,
        has_raw=False,
    )
    async_get_advertisement_callback(hass)(bleak_info)


def inject_bluetooth_service_info_with_source(
    hass: HomeAssistant,
    info: BluetoothServiceInfo | BluetoothServiceInfoBleak,
    source: str,
) -> None:
    """Inject service info from an explicit BLE source at the current time."""
    inject_bluetooth_service_info_with_time_and_source(
        hass, info, _time.monotonic(), source
    )


def inject_bluetooth_service_info_with_time_and_source(
    hass: HomeAssistant,
    info: BluetoothServiceInfo | BluetoothServiceInfoBleak,
    time: float,
    source: str,
) -> None:
    """Inject service info from an explicit source at an explicit monotonic time."""
    connectable = (
        info.connectable if isinstance(info, BluetoothServiceInfoBleak) else True
    )
    bleak_info = _service_info_bleak(
        info,
        source=source,
        time=time,
        connectable=connectable,
        raw=None,
        has_raw=False,
    )
    async_get_advertisement_callback(hass)(bleak_info)


def inject_advertisement(
    hass: HomeAssistant, device: BLEDevice, adv: AdvertisementData
) -> None:
    """Inject an advertisement into the manager."""
    inject_advertisement_with_source(hass, device, adv, SOURCE_LOCAL)


def inject_advertisement_with_source(
    hass: HomeAssistant, device: BLEDevice, adv: AdvertisementData, source: str
) -> None:
    """Inject an advertisement into the manager from a specific source."""
    inject_advertisement_with_time_and_source(
        hass, device, adv, _time.monotonic(), source
    )


def inject_advertisement_with_time_and_source(
    hass: HomeAssistant,
    device: BLEDevice,
    adv: AdvertisementData,
    time: float,
    source: str,
) -> None:
    """Inject an advertisement from a source at a time."""
    inject_advertisement_with_time_and_source_connectable(
        hass, device, adv, time, source, True
    )


def inject_advertisement_with_time_and_source_connectable(
    hass: HomeAssistant,
    device: BLEDevice,
    adv: AdvertisementData,
    time: float,
    source: str,
    connectable: bool,
    raw: bytes | None = None,
) -> None:
    """Inject an advertisement at a time from a source with connectable status."""
    info = BluetoothServiceInfoBleak(
        name=adv.local_name or device.name or device.address,
        address=device.address,
        rssi=adv.rssi,
        manufacturer_data=adv.manufacturer_data,
        service_data=adv.service_data,
        service_uuids=adv.service_uuids,
        source=source,
        device=device,
        advertisement=adv,
        connectable=connectable,
        time=time,
        tx_power=adv.tx_power,
        raw=raw,
    )
    async_get_advertisement_callback(hass)(info)
