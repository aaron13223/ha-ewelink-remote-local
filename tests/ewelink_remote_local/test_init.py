"""Tests for integration setup, unload and reload lifecycle."""
from __future__ import annotations

import logging

from homeassistant.components.bluetooth import (
    BluetoothCallbackReplay,
    BluetoothScanningMode,
)
from homeassistant.config_entries import ConfigEntryState
from homeassistant.const import EVENT_HOMEASSISTANT_STOP
from homeassistant.helpers import device_registry as dr, entity_registry as er

from custom_components.ewelink_remote_local import listener as listener_module
from custom_components.ewelink_remote_local.const import (
    BUTTON_COUNT,
    BUTTON_KEYS,
    CONF_REMOTE_ID,
    DOMAIN,
    MANUFACTURER,
    R5_ADDRESS,
)
from custom_components.ewelink_remote_local.listener import R5Listener

REMOTE_A = "70369702"
REMOTE_B = "11223344"


def _event_entries(entity_registry: er.EntityRegistry, entry_id: str) -> list[er.RegistryEntry]:
    """Return all event-registry entries belonging to a config entry."""
    return [
        registry_entry
        for registry_entry in er.async_entries_for_config_entry(
            entity_registry, entry_id
        )
        if registry_entry.domain == "event"
    ]


async def test_no_entries_creates_no_listener(hass, bluetooth_enabled) -> None:
    """With no config entries no listener is created."""
    assert DOMAIN not in hass.data
    assert hass.config_entries.async_entries(DOMAIN) == []
    await hass.async_block_till_done()
    assert DOMAIN not in hass.data


async def test_setup_single_entry_creates_listener_and_entities(
    hass, bluetooth_enabled, mock_config_entry, entity_registry, device_registry
) -> None:
    """Setting up one entry starts the listener and creates 6 event entities."""
    entry = mock_config_entry()
    entry.add_to_hass(hass)

    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()

    assert entry.state is ConfigEntryState.LOADED

    listener = hass.data[DOMAIN]
    assert isinstance(listener, R5Listener)
    assert listener.started

    event_entries = _event_entries(entity_registry, entry.entry_id)
    assert len(event_entries) == BUTTON_COUNT

    by_unique_id = {reg.unique_id: reg for reg in event_entries}
    expected_unique_ids = {
        f"{REMOTE_A}_button_{n}" for n in range(1, BUTTON_COUNT + 1)
    }
    assert set(by_unique_id) == expected_unique_ids

    for button in range(1, BUTTON_COUNT + 1):
        reg = by_unique_id[f"{REMOTE_A}_button_{button}"]
        assert reg.translation_key == BUTTON_KEYS[button]
        assert reg.platform == DOMAIN

    device_ids = {reg.device_id for reg in event_entries}
    assert len(device_ids) == 1
    device_id = next(iter(device_ids))
    assert device_id is not None
    device = device_registry.async_get(device_id)
    assert device is not None
    assert device.identifiers == {(DOMAIN, REMOTE_A)}
    assert device.manufacturer == MANUFACTURER
    assert device.model == "R5"
    assert device.name == entry.title


async def test_unload_entry_stops_last_listener(
    hass, bluetooth_enabled, mock_config_entry
) -> None:
    """Unloading the only entry stops the listener and clears hass.data."""
    entry = mock_config_entry()
    entry.add_to_hass(hass)

    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    listener = hass.data[DOMAIN]
    assert listener.started

    assert await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done()

    assert entry.state is ConfigEntryState.NOT_LOADED
    assert not listener.started
    assert DOMAIN not in hass.data


async def test_two_entries_share_one_listener_until_last_unload(
    hass, bluetooth_enabled, mock_config_entry, entity_registry, monkeypatch
) -> None:
    """Two entries share one listener, registered once, stopped after last unload."""
    calls: list[tuple[tuple, dict]] = []
    original_register = listener_module.async_register_callback

    def _recording_register(*args, **kwargs):
        calls.append((args, kwargs))
        return original_register(*args, **kwargs)

    monkeypatch.setattr(
        listener_module, "async_register_callback", _recording_register
    )

    entry_a = mock_config_entry(remote_id=REMOTE_A)
    entry_b = mock_config_entry(remote_id=REMOTE_B)
    entry_a.add_to_hass(hass)
    entry_b.add_to_hass(hass)

    # Setting up the component sets up both of its config entries.
    assert await hass.config_entries.async_setup(entry_a.entry_id)
    await hass.async_block_till_done()
    assert entry_a.state is ConfigEntryState.LOADED
    assert entry_b.state is ConfigEntryState.LOADED
    listener = hass.data[DOMAIN]

    assert len(calls) == 1

    args, kwargs = calls[0]
    assert args[0] is hass
    matcher = args[2]
    assert matcher["address"] == R5_ADDRESS
    assert matcher["connectable"] is False
    assert args[3] is BluetoothScanningMode.PASSIVE
    assert kwargs["replay"] is BluetoothCallbackReplay.DISABLED

    assert len(_event_entries(entity_registry, entry_a.entry_id)) == BUTTON_COUNT
    assert len(_event_entries(entity_registry, entry_b.entry_id)) == BUTTON_COUNT

    assert await hass.config_entries.async_unload(entry_a.entry_id)
    await hass.async_block_till_done()
    assert listener.started
    assert hass.data[DOMAIN] is listener

    assert await hass.config_entries.async_unload(entry_b.entry_id)
    await hass.async_block_till_done()
    assert not listener.started
    assert DOMAIN not in hass.data


async def test_shutdown_unload_does_not_log_unknown_job_listener(
    hass, bluetooth_enabled, mock_config_entry, caplog
) -> None:
    """Unloading the entry during HA stop dispatch must not double-unsubscribe."""
    caplog.set_level(logging.ERROR)
    entry = mock_config_entry()
    entry.add_to_hass(hass)

    async def _unload_on_stop(_event) -> None:
        await hass.config_entries.async_unload(entry.entry_id)

    # Register before the integration so it runs before the listener's own
    # EVENT_HOMEASSISTANT_STOP job in the same bus dispatch snapshot.
    unsub = hass.bus.async_listen(EVENT_HOMEASSISTANT_STOP, _unload_on_stop)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()

    await hass.async_stop()
    await hass.async_block_till_done()
    unsub()

    assert "Unable to remove unknown job listener" not in caplog.text


async def test_reload_entry_creates_fresh_listener(
    hass, bluetooth_enabled, mock_config_entry, entity_registry
) -> None:
    """Reloading an entry stops the old listener and starts a new one."""
    entry = mock_config_entry()
    entry.add_to_hass(hass)

    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    old_listener = hass.data[DOMAIN]

    assert await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()

    assert entry.state is ConfigEntryState.LOADED
    assert not old_listener.started
    new_listener = hass.data[DOMAIN]
    assert isinstance(new_listener, R5Listener)
    assert new_listener is not old_listener
    assert new_listener.started
    assert len(_event_entries(entity_registry, entry.entry_id)) == BUTTON_COUNT
