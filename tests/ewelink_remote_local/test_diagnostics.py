"""Tests for config entry diagnostics."""
from __future__ import annotations

from homeassistant.components.diagnostics import REDACTED

from custom_components.ewelink_remote_local.const import (
    CONF_MODEL,
    CONF_REMOTE_ID,
    DOMAIN,
)
from custom_components.ewelink_remote_local.diagnostics import (
    async_get_config_entry_diagnostics,
)
from tests.ewelink_remote_local.bt_helpers import (
    inject_bluetooth_service_info,
    make_service_info,
)
from tests.ewelink_remote_local.packets import make_r5_raw

REMOTE_ID = "70369702"
COUNTER_KEYS = {
    "received",
    "rejected",
    "duplicates",
    "dispatched",
    "unknown",
    "raw_none",
    "hci_only",
}


async def test_diagnostics_shape_and_counters(
    hass, bluetooth_enabled, mock_config_entry
) -> None:
    """Diagnostics include entry data and listener counters, packets and dedupe."""
    entry = mock_config_entry()
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()

    diagnostics = await async_get_config_entry_diagnostics(hass, entry)
    assert set(diagnostics) == {"entry", "listener"}

    entry_diag = diagnostics["entry"]
    assert entry_diag["title"] == entry.title
    assert entry_diag["unique_id"] == REMOTE_ID
    assert entry_diag["data"] == {
        CONF_REMOTE_ID: REMOTE_ID,
        CONF_MODEL: "R5",
    }
    assert entry_diag["options"] == {}

    listener_diag = diagnostics["listener"]
    assert set(listener_diag["counters"]) == COUNTER_KEYS
    assert all(value == 0 for value in listener_diag["counters"].values())
    assert listener_diag["last_packets"] == []
    assert listener_diag["dedupe"] == {}
    assert listener_diag["started"] is True
    assert listener_diag["registered_entries"] == [REMOTE_ID]

    raw = make_r5_raw(
        remote_id=REMOTE_ID, button=2, action=1, count=9
    )
    inject_bluetooth_service_info(hass, make_service_info(raw))
    await hass.async_block_till_done()

    diagnostics = await async_get_config_entry_diagnostics(hass, entry)
    counters = diagnostics["listener"]["counters"]
    assert counters == {
        "received": 1,
        "rejected": 0,
        "duplicates": 0,
        "dispatched": 1,
        "unknown": 0,
        "raw_none": 0,
        "hci_only": 0,
    }

    packets = diagnostics["listener"]["last_packets"]
    assert len(packets) == 1
    assert packets[0] == {
        "model_type": 6,
        "model": "R5",
        "version": 1,
        "count": 9,
        "remote_id": REMOTE_ID,
        "cmd": 0,
        "button": 2,
        "action": 1,
        "seq": "000000",
        "rand": 0x5A,
    }
    assert diagnostics["listener"]["dedupe"] == {
        REMOTE_ID: [0, 2, 1, 9],
    }


async def test_diagnostics_redacts_sensitive_entry_data(
    hass, bluetooth_enabled, mock_config_entry
) -> None:
    """Sensitive-looking keys in entry data are redacted."""
    entry = mock_config_entry(
        data={
            CONF_REMOTE_ID: REMOTE_ID,
            CONF_MODEL: "R5",
            "token": "s3cret",
            "password": "hunter2",
        }
    )
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()

    diagnostics = await async_get_config_entry_diagnostics(hass, entry)
    data = diagnostics["entry"]["data"]
    assert data["token"] == REDACTED
    assert data["password"] == REDACTED
    assert data[CONF_REMOTE_ID] == REMOTE_ID
    assert data[CONF_MODEL] == "R5"
    assert diagnostics["listener"] is not None


async def test_diagnostics_when_no_listener_loaded(hass) -> None:
    """Diagnostics are still returned if the listener is absent."""
    from pytest_homeassistant_custom_component.common import MockConfigEntry

    entry = MockConfigEntry(
        domain=DOMAIN,
        unique_id=REMOTE_ID,
        title="R5 70369702",
        data={CONF_REMOTE_ID: REMOTE_ID, CONF_MODEL: "R5"},
    )
    entry.add_to_hass(hass)
    diagnostics = await async_get_config_entry_diagnostics(hass, entry)
    assert diagnostics["listener"] is None
    assert diagnostics["entry"]["data"][CONF_REMOTE_ID] == REMOTE_ID
