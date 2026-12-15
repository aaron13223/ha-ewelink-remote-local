"""Tests for event entities, packet dispatch and replay suppression."""
from __future__ import annotations

import logging

from homeassistant.components.bluetooth import (
    async_last_service_info,
)
from homeassistant.components.event import EventDeviceClass
from homeassistant.const import EVENT_STATE_CHANGED
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers.issue_registry import (
    IssueSeverity,
    async_get as async_get_issue_registry,
)

from custom_components.ewelink_remote_local.const import (
    BUTTON_COUNT,
    CONF_REMOTE_ID,
    DOMAIN,
    EVENT_DOUBLE,
    EVENT_LONG,
    EVENT_SINGLE,
    EVENT_TYPES,
    ISSUE_RAW_UNAVAILABLE,
    R5_ADDRESS,
)
from tests.ewelink_remote_local.bt_helpers import (
    inject_bluetooth_service_info,
    make_service_info,
)
from tests.ewelink_remote_local.packets import make_r5_raw

REMOTE_A = "70369702"
REMOTE_B = "11223344"


def _entity_ids(hass: HomeAssistant, remote_id: str) -> dict[int, str]:
    """Map button number to event entity_id for a remote."""
    entity_registry = er.async_get(hass)
    result: dict[int, str] = {}
    for button in range(1, BUTTON_COUNT + 1):
        entity_id = entity_registry.async_get_entity_id(
            "event", DOMAIN, f"{remote_id}_button_{button}"
        )
        assert entity_id is not None, f"missing entity for button {button}"
        result[button] = entity_id
    return result


async def _inject_raw(hass: HomeAssistant, raw: bytes | None) -> None:
    """Inject one advertisement for the R5 address and wait for handling."""
    inject_bluetooth_service_info(hass, make_service_info(raw))
    await hass.async_block_till_done()


async def test_entity_attributes_and_device_info(
    hass, bluetooth_enabled, mock_config_entry
) -> None:
    """Six event entities exist with BUTTON device class and expected event types."""
    entry = mock_config_entry()
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()

    entity_ids = _entity_ids(hass, REMOTE_A)
    for entity_id in entity_ids.values():
        state = hass.states.get(entity_id)
        assert state is not None
        assert state.state == "unknown"
        assert state.attributes["device_class"] == EventDeviceClass.BUTTON
        assert state.attributes["event_types"] == EVENT_TYPES
        assert state.attributes.get("event_type") is None


async def test_press_fires_matching_button_entity(
    hass, bluetooth_enabled, mock_config_entry
) -> None:
    """A single press on button 3 fires only button 3's entity."""
    entry = mock_config_entry()
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()

    entity_ids = _entity_ids(hass, REMOTE_A)
    raw = make_r5_raw(remote_id=REMOTE_A, button=3, action=0, count=1)
    await _inject_raw(hass, raw)

    state = hass.states.get(entity_ids[3])
    assert state is not None
    assert state.state != "unknown"
    assert state.attributes["event_type"] == EVENT_SINGLE
    assert state.attributes["count"] == 1

    for button in (1, 2, 4, 5, 6):
        other_state = hass.states.get(entity_ids[button])
        assert other_state is not None
        assert other_state.state == "unknown"
        assert other_state.attributes.get("event_type") is None

    diagnostics = hass.data[DOMAIN].diagnostics()
    assert diagnostics["counters"]["received"] == 1
    assert diagnostics["counters"]["dispatched"] == 1


async def test_double_and_long_actions_map_to_event_types(
    hass, bluetooth_enabled, mock_config_entry, capture_event_states
) -> None:
    """Action values 1 and 2 map to double_press and long_press."""
    entry = mock_config_entry()
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()

    entity_ids = _entity_ids(hass, REMOTE_A)
    fired = capture_event_states(entity_ids[1])

    await _inject_raw(
        hass, make_r5_raw(remote_id=REMOTE_A, button=1, action=1, count=2)
    )
    await _inject_raw(
        hass, make_r5_raw(remote_id=REMOTE_A, button=1, action=2, count=3)
    )

    assert [(event_type, attrs["count"]) for event_type, attrs in fired] == [
        (EVENT_DOUBLE, 2),
        (EVENT_LONG, 3),
    ]
    state = hass.states.get(entity_ids[1])
    assert state is not None
    assert state.attributes["event_type"] == EVENT_LONG
    assert state.attributes["count"] == 3


async def test_other_remote_entity_does_not_fire(
    hass, bluetooth_enabled, mock_config_entry
) -> None:
    """A press from remote A never fires remote B's entities."""
    entry_a = mock_config_entry(remote_id=REMOTE_A)
    entry_b = mock_config_entry(remote_id=REMOTE_B)
    entry_a.add_to_hass(hass)
    entry_b.add_to_hass(hass)
    # Setting up the component sets up both of its config entries.
    assert await hass.config_entries.async_setup(entry_a.entry_id)
    await hass.async_block_till_done()

    ids_a = _entity_ids(hass, REMOTE_A)
    ids_b = _entity_ids(hass, REMOTE_B)

    await _inject_raw(
        hass, make_r5_raw(remote_id=REMOTE_A, button=1, action=0, count=5)
    )

    state_a = hass.states.get(ids_a[1])
    assert state_a is not None
    assert state_a.attributes["event_type"] == EVENT_SINGLE
    assert state_a.attributes["count"] == 5

    for entity_id in ids_b.values():
        state_b = hass.states.get(entity_id)
        assert state_b is not None
        assert state_b.state == "unknown"
        assert state_b.attributes.get("event_type") is None


async def test_cached_history_packet_fires_no_event_on_setup_or_reload(
    hass, bluetooth_enabled, mock_config_entry
) -> None:
    """Hard rule 1: replay is DISABLED, so cached BLE history fires nothing."""
    cached_raw = make_r5_raw(
        remote_id=REMOTE_A, button=1, action=0, count=7
    )
    # Inject the packet so it is present in the Bluetooth manager history
    # before the config entry is ever set up.
    inject_bluetooth_service_info(hass, make_service_info(cached_raw))
    await hass.async_block_till_done()

    cached = async_last_service_info(hass, R5_ADDRESS, connectable=False)
    assert cached is not None
    assert cached.raw == cached_raw

    fired: list[tuple[str, str, dict]] = []

    @callback
    def _on_state_changed(event) -> None:
        new_state = event.data.get("new_state")
        if new_state is None or new_state.domain != "event":
            return
        event_type = new_state.attributes.get("event_type")
        if event_type is not None:
            fired.append((event.data["entity_id"], event_type, dict(new_state.attributes)))

    unsub = hass.bus.async_listen(EVENT_STATE_CHANGED, _on_state_changed)
    try:
        entry = mock_config_entry()
        entry.add_to_hass(hass)
        assert await hass.config_entries.async_setup(entry.entry_id)
        await hass.async_block_till_done()

        listener = hass.data[DOMAIN]
        assert listener.diagnostics()["counters"]["received"] == 0
        assert fired == []
        for entity_id in _entity_ids(hass, REMOTE_A).values():
            state = hass.states.get(entity_id)
            assert state is not None
            assert state.state == "unknown"
            assert state.attributes.get("event_type") is None

        # History still holds the cached packet right before reload.
        assert async_last_service_info(hass, R5_ADDRESS, connectable=False) is not None

        assert await hass.config_entries.async_reload(entry.entry_id)
        await hass.async_block_till_done()

        new_listener = hass.data[DOMAIN]
        assert new_listener is not listener
        assert new_listener.diagnostics()["counters"]["received"] == 0
        assert fired == []
        for entity_id in _entity_ids(hass, REMOTE_A).values():
            state = hass.states.get(entity_id)
            assert state is not None
            assert state.state == "unknown"
            assert state.attributes.get("event_type") is None
    finally:
        unsub()


async def test_raw_none_creates_repair_issue_and_logs_once(
    hass, bluetooth_enabled, mock_config_entry, caplog
) -> None:
    """A raw-less advertisement creates the WARNING repair issue and logs once."""
    entry = mock_config_entry()
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()

    listener = hass.data[DOMAIN]
    caplog.clear()
    caplog.set_level(
        logging.WARNING, logger="custom_components.ewelink_remote_local.listener"
    )

    inject_bluetooth_service_info(hass, make_service_info(None))
    await hass.async_block_till_done()

    assert listener.diagnostics()["counters"]["raw_none"] == 1

    issue_registry = async_get_issue_registry(hass)
    issue = issue_registry.async_get_issue(DOMAIN, ISSUE_RAW_UNAVAILABLE)
    assert issue is not None
    assert issue.is_fixable is False
    assert issue.severity is IssueSeverity.WARNING
    assert issue.translation_key == ISSUE_RAW_UNAVAILABLE
    assert issue.domain == DOMAIN

    raw_warnings = [
        record
        for record in caplog.records
        if record.name == "custom_components.ewelink_remote_local.listener"
        and "no raw payload" in record.getMessage()
    ]
    assert len(raw_warnings) == 1

    # A second raw-less advertisement counts but does not log again.
    inject_bluetooth_service_info(hass, make_service_info(None, name="R5-again"))
    await hass.async_block_till_done()

    assert listener.diagnostics()["counters"]["raw_none"] == 2
    raw_warnings = [
        record
        for record in caplog.records
        if record.name == "custom_components.ewelink_remote_local.listener"
        and "no raw payload" in record.getMessage()
    ]
    assert len(raw_warnings) == 1
    issues = [
        entry_issue
        for (issue_domain, issue_id), entry_issue in issue_registry.issues.items()
        if issue_domain == DOMAIN and issue_id == ISSUE_RAW_UNAVAILABLE
    ]
    assert len(issues) == 1
