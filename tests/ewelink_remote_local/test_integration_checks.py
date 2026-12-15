"""Cross-cutting integration checks for setup, entities, strings, and shutdown.

Covers repair issues, translated entity IDs and names, clean shutdown
subscription cleanup, string/translation parity, and manifest ordering.
"""

from __future__ import annotations

import json
from pathlib import Path

from homeassistant.helpers import entity_registry as er
from homeassistant.helpers.issue_registry import async_get as async_get_issue_registry

from custom_components.ewelink_remote_local.const import (
    BUTTON_KEYS,
    DOMAIN,
    EVENT_TYPES,
    ISSUE_RAW_UNAVAILABLE,
)
from tests.ewelink_remote_local.bt_helpers import (
    inject_bluetooth_service_info,
    make_service_info,
)
from tests.ewelink_remote_local.packets import make_r5_raw

PKG = Path(__file__).parents[2] / "custom_components" / DOMAIN


async def test_repair_issue_cleared_when_raw_returns(
    hass, bluetooth_enabled, mock_config_entry
) -> None:
    entry = mock_config_entry()
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    issues = async_get_issue_registry(hass)

    inject_bluetooth_service_info(hass, make_service_info(None))
    await hass.async_block_till_done()
    assert issues.async_get_issue(DOMAIN, ISSUE_RAW_UNAVAILABLE) is not None

    inject_bluetooth_service_info(hass, make_service_info(make_r5_raw(count=9)))
    await hass.async_block_till_done()
    assert issues.async_get_issue(DOMAIN, ISSUE_RAW_UNAVAILABLE) is None


async def test_translated_entity_ids_and_names(
    hass, bluetooth_enabled, mock_config_entry
) -> None:
    entry = mock_config_entry()
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    ent_reg = er.async_get(hass)
    for n, key in BUTTON_KEYS.items():
        entity_id = ent_reg.async_get_entity_id("event", DOMAIN, f"70369702_button_{n}")
        assert entity_id == f"event.r5_70369702_{key}"
        state = hass.states.get(entity_id)
        assert state.attributes["event_types"] == EVENT_TYPES
        assert state.attributes["device_class"] == "button"


async def test_hass_stop_unsubscribes_cleanly(
    hass, bluetooth_enabled, mock_config_entry, caplog
) -> None:
    from homeassistant.const import EVENT_HOMEASSISTANT_STOP

    entry = mock_config_entry()
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    hass.bus.async_fire(EVENT_HOMEASSISTANT_STOP)
    await hass.async_block_till_done()
    assert not hass.data[DOMAIN].started
    assert "Unable to remove unknown job listener" not in caplog.text


def test_strings_cover_contract_keys() -> None:
    strings = json.loads((PKG / "strings.json").read_text())
    assert strings == json.loads((PKG / "translations" / "en.json").read_text())
    for key in BUTTON_KEYS.values():
        ev = strings["entity"]["event"][key]
        assert ev["name"]
        assert set(ev["state_attributes"]["event_type"]["state"]) == set(EVENT_TYPES)
    assert ISSUE_RAW_UNAVAILABLE in strings["issues"]
    for reason in (
        "already_configured",
        "already_in_progress",
        "not_supported",
        "no_press",
        "reconfigure_successful",
    ):
        assert reason in strings["config"]["abort"]


def test_manifest_hassfest_order() -> None:
    manifest = json.loads((PKG / "manifest.json").read_text())
    keys = list(manifest)
    assert keys[:2] == ["domain", "name"] and keys[2:] == sorted(keys[2:])
    assert manifest["dependencies"] == ["bluetooth"]
