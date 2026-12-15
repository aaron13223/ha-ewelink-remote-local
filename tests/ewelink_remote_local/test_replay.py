"""End-to-end replay tests: raw R5 advertisements in, native event entities out."""
from __future__ import annotations

import pytest
from homeassistant.components.bluetooth import async_clear_advertisement_history
from homeassistant.config_entries import SOURCE_INTEGRATION_DISCOVERY
from homeassistant.core import HomeAssistant
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers import issue_registry as ir
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.ewelink_remote_local.const import (
    DOMAIN,
    EVENT_DOUBLE,
    EVENT_LONG,
    EVENT_SINGLE,
    ISSUE_RAW_UNAVAILABLE,
    R5_ADDRESS,
)

from .bt_helpers import inject_bluetooth_service_info, make_service_info
from .packets import make_r5_raw

REMOTE_ID = "70369702"


@pytest.fixture
def setup_remote(hass: HomeAssistant, bluetooth_enabled, mock_config_entry):
    """Set up the integration for one remote entry and return the entry."""

    async def _setup(remote_id: str = REMOTE_ID) -> MockConfigEntry:
        entry = mock_config_entry(remote_id=remote_id)
        entry.add_to_hass(hass)
        assert await hass.config_entries.async_setup(entry.entry_id)
        await hass.async_block_till_done()
        return entry

    return _setup


def _event_entity_id(hass: HomeAssistant, remote_id: str, button: int) -> str:
    """Resolve the event entity id from the entity registry."""
    entity_id = er.async_get(hass).async_get_entity_id(
        "event", DOMAIN, f"{remote_id}_button_{button}"
    )
    assert entity_id is not None, f"event entity for button {button} not registered"
    return entity_id


async def _inject(hass: HomeAssistant, raw: bytes | None, source: str = "hci0") -> None:
    """Inject one advertisement and let all callbacks/tasks settle."""
    inject_bluetooth_service_info(hass, make_service_info(raw, source=source))
    await hass.async_block_till_done()


@pytest.mark.asyncio
async def test_duplicate_burst_yields_one_event(
    hass: HomeAssistant, setup_remote, capture_event_states
) -> None:
    """An 18-copy duplicate burst from alternating BLE sources fires one event."""
    await setup_remote()
    entity_id = _event_entity_id(hass, REMOTE_ID, 1)
    fired = capture_event_states(entity_id)

    raw = make_r5_raw(
        remote_id=REMOTE_ID, button=1, action=0, count=7, seq="000101"
    )
    for i in range(18):
        # Clear HA's per-address advertisement history so every copy reaches the
        # integration callback; the integration's deduper must drop the 17 repeats.
        async_clear_advertisement_history(hass, R5_ADDRESS)
        await _inject(hass, raw, source="hci0" if i % 2 == 0 else "hci1")

    assert len(fired) == 1, fired
    assert fired[0][0] == EVENT_SINGLE
    assert fired[0][1].get("count") == 7


@pytest.mark.asyncio
async def test_same_press_from_two_sources_yields_one_event(
    hass: HomeAssistant, setup_remote, capture_event_states
) -> None:
    """The same press seen on hci0 and hci1 fires one event, not two."""
    await setup_remote()
    entity_id = _event_entity_id(hass, REMOTE_ID, 2)
    fired = capture_event_states(entity_id)

    raw = make_r5_raw(
        remote_id=REMOTE_ID, button=2, action=1, count=9, seq="000202"
    )
    for source in ("hci0", "hci1"):
        async_clear_advertisement_history(hass, R5_ADDRESS)
        await _inject(hass, raw, source=source)

    assert len(fired) == 1, fired
    assert fired[0][0] == EVENT_DOUBLE
    assert fired[0][1].get("count") == 9


@pytest.mark.asyncio
async def test_rapid_presses_fire_in_order(
    hass: HomeAssistant, setup_remote, capture_event_states
) -> None:
    """Three consecutive presses with counts n, n+1, n+2 fire three events."""
    await setup_remote()
    entity_id = _event_entity_id(hass, REMOTE_ID, 3)
    fired = capture_event_states(entity_id)

    for count in (10, 11, 12):
        raw = make_r5_raw(
            remote_id=REMOTE_ID, button=3, action=0, count=count, seq="000303"
        )
        await _inject(hass, raw)

    assert [event_type for event_type, _ in fired] == [
        EVENT_SINGLE,
        EVENT_SINGLE,
        EVENT_SINGLE,
    ]
    assert [attrs.get("count") for _, attrs in fired] == [10, 11, 12]


@pytest.mark.asyncio
async def test_counter_wrap_255_to_0(
    hass: HomeAssistant, setup_remote, capture_event_states
) -> None:
    """The 8-bit counter wrapping 255 -> 0 still fires both events."""
    await setup_remote()
    entity_id = _event_entity_id(hass, REMOTE_ID, 4)
    fired = capture_event_states(entity_id)

    for count in (255, 0):
        raw = make_r5_raw(
            remote_id=REMOTE_ID, button=4, action=0, count=count, seq="000404"
        )
        await _inject(hass, raw)

    assert [attrs.get("count") for _, attrs in fired] == [255, 0]
    assert [event_type for event_type, _ in fired] == [EVENT_SINGLE, EVENT_SINGLE]


@pytest.mark.asyncio
async def test_counter_reset(
    hass: HomeAssistant, setup_remote, capture_event_states
) -> None:
    """A counter reset (high count to a lower count) fires a new event."""
    await setup_remote()
    entity_id = _event_entity_id(hass, REMOTE_ID, 5)
    fired = capture_event_states(entity_id)

    for count in (20, 5):
        raw = make_r5_raw(
            remote_id=REMOTE_ID, button=5, action=2, count=count, seq="000505"
        )
        await _inject(hass, raw)

    assert [attrs.get("count") for _, attrs in fired] == [20, 5]
    assert [event_type for event_type, _ in fired] == [EVENT_LONG, EVENT_LONG]


@pytest.mark.asyncio
async def test_unknown_remote_starts_discovery_flow(
    hass: HomeAssistant, setup_remote, capture_event_states
) -> None:
    """An unknown remote id starts an integration discovery flow and fires no event."""
    entry = await setup_remote()
    entity_id = _event_entity_id(hass, REMOTE_ID, 1)
    fired = capture_event_states(entity_id)

    unknown_raw = make_r5_raw(
        remote_id="a1b2c3d4", button=1, action=0, count=1, seq="000606"
    )
    await _inject(hass, unknown_raw)
    await hass.async_block_till_done()

    assert fired == []

    flows = hass.config_entries.flow.async_progress()
    discovery_flows = [
        flow
        for flow in flows
        if flow.get("handler") == DOMAIN
        and flow.get("context", {}).get("source") == SOURCE_INTEGRATION_DISCOVERY
    ]
    assert len(discovery_flows) == 1, flows
    assert discovery_flows[0]["step_id"] == "confirm"

    entries = hass.config_entries.async_entries(DOMAIN)
    assert [e.entry_id for e in entries] == [entry.entry_id]


@pytest.mark.asyncio
async def test_raw_none_creates_repair_issue(
    hass: HomeAssistant, setup_remote, capture_event_states
) -> None:
    """raw=None logs/creates the repair issue and does not fire an event."""
    await setup_remote()
    entity_id = _event_entity_id(hass, REMOTE_ID, 1)
    fired = capture_event_states(entity_id)

    inject_bluetooth_service_info(hass, make_service_info(None, source="hci0"))
    await hass.async_block_till_done()

    issue = ir.async_get(hass).async_get_issue(DOMAIN, ISSUE_RAW_UNAVAILABLE)
    assert issue is not None
    assert issue.translation_key == ISSUE_RAW_UNAVAILABLE
    assert fired == []
