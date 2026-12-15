"""Tests for the ewelink_remote_local config flow."""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
import time
from typing import Any
from unittest.mock import AsyncMock, patch

from bleak.backends.device import BLEDevice
from homeassistant.components.bluetooth import (
    BluetoothScanningMode,
    BluetoothServiceInfoBleak,
)
from homeassistant.config_entries import (
    SOURCE_BLUETOOTH,
    SOURCE_IGNORE,
    SOURCE_INTEGRATION_DISCOVERY,
    SOURCE_RECONFIGURE,
    SOURCE_USER,
)
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
import pytest

from custom_components.ewelink_remote_local import config_flow as flow_module
from custom_components.ewelink_remote_local.const import (
    CONF_MODEL,
    CONF_REMOTE_ID,
    DOMAIN,
    PAIRING_TIMEOUT,
    R5_ADDRESS,
)
from tests.ewelink_remote_local.packets import make_r5_raw

REMOTE_ID = "70369702"
OTHER_REMOTE_ID = "11112222"


@pytest.fixture(autouse=True)
def _patch_setup_entry() -> Iterator[None]:
    """Avoid setting up the runtime integration when a flow creates an entry."""
    with patch(
        "custom_components.ewelink_remote_local.async_setup_entry",
        AsyncMock(return_value=True),
    ):
        yield


def _make_service_info(
    raw: bytes | None, *, time_value: float | None = None
) -> BluetoothServiceInfoBleak:
    """Build a BluetoothServiceInfoBleak carrying raw advertisement bytes."""
    return BluetoothServiceInfoBleak(
        name="R5",
        address=R5_ADDRESS,
        rssi=-60,
        manufacturer_data={},
        service_data={},
        service_uuids=[],
        source="local",
        device=BLEDevice(R5_ADDRESS, "R5", {}),
        advertisement=None,
        connectable=False,
        time=time.monotonic() if time_value is None else time_value,
        tx_power=None,
        raw=raw,
    )


async def _start_discovery(
    hass: HomeAssistant, source: str, remote_id: str = REMOTE_ID
) -> dict[str, Any]:
    """Start a discovery flow from either discovery source."""
    raw = make_r5_raw(remote_id=remote_id)
    if source == SOURCE_BLUETOOTH:
        data: Any = _make_service_info(raw)
    else:
        data = {CONF_REMOTE_ID: remote_id, CONF_MODEL: "R5"}
    return await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": source}, data=data
    )


def _patch_process_advertisements(
    monkeypatch: pytest.MonkeyPatch,
    infos: list[tuple[bytes | None, float | None]],
    *,
    calls: list[tuple[Any, Any, float]] | None = None,
    predicate_results: list[tuple[str | None, bool]] | None = None,
) -> None:
    """Replace async_process_advertisements with a deterministic fake.

    Each entry in ``infos`` is ``(raw, time)``. ``time=None`` means "fresh":
    the service info's timestamp is set to time.monotonic() when fed to the
    real predicate, mimicking an advertisement received after the step start.
    If no info is accepted, the fake waits for the real timeout to expire.
    """

    async def _fake_process_advertisements(
        hass: HomeAssistant,
        predicate: Any,
        matcher: Any,
        mode: Any,
        timeout: float,  # noqa: ASYNC109 - mirrors bluetooth.async_process_advertisements signature
    ) -> BluetoothServiceInfoBleak:
        if calls is not None:
            calls.append((matcher, mode, timeout))
        for raw, at in infos:
            info = _make_service_info(
                raw, time_value=time.monotonic() if at is None else at
            )
            accepted = predicate(info)
            if predicate_results is not None:
                packet = flow_module.decode(raw)
                predicate_results.append(
                    (
                        packet.remote_id if packet is not None else None,
                        accepted,
                    )
                )
            if accepted:
                return info
        async with asyncio.timeout(timeout):
            await asyncio.sleep(3600)
        raise AssertionError("asyncio.timeout should have raised TimeoutError")

    monkeypatch.setattr(
        flow_module, "async_process_advertisements", _fake_process_advertisements
    )


async def _wait_for_flow(hass: HomeAssistant) -> None:
    """Wait for a progress task's done callback to configure the flow."""
    await hass.async_block_till_done()
    # Done callbacks are scheduled with call_soon; let them enqueue their
    # configure tasks, then wait for those tasks too.
    await asyncio.sleep(0)
    await hass.async_block_till_done()


async def test_bluetooth_discovery_confirm_creates_entry(hass: HomeAssistant) -> None:
    """Bluetooth discovery decodes raw bytes and confirm creates the entry."""
    raw = make_r5_raw(remote_id=REMOTE_ID)
    result = await hass.config_entries.flow.async_init(
        DOMAIN,
        context={"source": SOURCE_BLUETOOTH},
        data=_make_service_info(raw),
    )
    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "confirm"

    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {"name": "Living room remote"}
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["title"] == "Living room remote"

    entries = hass.config_entries.async_entries(DOMAIN)
    assert len(entries) == 1
    entry = entries[0]
    assert entry.unique_id == REMOTE_ID
    assert entry.data == {CONF_REMOTE_ID: REMOTE_ID, CONF_MODEL: "R5"}
    assert entry.title == "Living room remote"


@pytest.mark.parametrize(
    "raw",
    [
        None,
        b"\x00" * 31,
        make_r5_raw(remote_id=REMOTE_ID, model_type=146),
        b"\x02\x01\x02",
    ],
)
async def test_bluetooth_undecodable_aborts_not_supported(
    hass: HomeAssistant, raw: bytes | None
) -> None:
    """Undecodable or missing raw advertisement bytes abort not_supported."""
    result = await hass.config_entries.flow.async_init(
        DOMAIN,
        context={"source": SOURCE_BLUETOOTH},
        data=_make_service_info(raw),
    )
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "not_supported"


async def test_integration_discovery_creates_entry_with_default_name(
    hass: HomeAssistant,
) -> None:
    """Listener discovery goes to confirm; empty name uses the default."""
    result = await hass.config_entries.flow.async_init(
        DOMAIN,
        context={"source": SOURCE_INTEGRATION_DISCOVERY},
        data={CONF_REMOTE_ID: REMOTE_ID, CONF_MODEL: "R5"},
    )
    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "confirm"

    result = await hass.config_entries.flow.async_configure(result["flow_id"], {})
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["title"] == f"R5 {REMOTE_ID}"

    entries = hass.config_entries.async_entries(DOMAIN)
    assert len(entries) == 1
    entry = entries[0]
    assert entry.unique_id == REMOTE_ID
    assert entry.data == {CONF_REMOTE_ID: REMOTE_ID, CONF_MODEL: "R5"}
    assert entry.title == f"R5 {REMOTE_ID}"


async def test_integration_discovery_invalid_data_aborts(hass: HomeAssistant) -> None:
    """Malformed listener discovery data is rejected."""
    result = await hass.config_entries.flow.async_init(
        DOMAIN,
        context={"source": SOURCE_INTEGRATION_DISCOVERY},
        data={CONF_REMOTE_ID: "not-a-remote", CONF_MODEL: "R5"},
    )
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "not_supported"


@pytest.mark.parametrize("source", [SOURCE_BLUETOOTH, SOURCE_INTEGRATION_DISCOVERY])
async def test_duplicate_remote_aborts_already_configured(
    hass: HomeAssistant, mock_config_entry: Any, source: str
) -> None:
    """A configured remote cannot be added again by discovery."""
    mock_config_entry(REMOTE_ID).add_to_hass(hass)

    result = await _start_discovery(hass, source)

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "already_configured"


@pytest.mark.parametrize("source", [SOURCE_BLUETOOTH, SOURCE_INTEGRATION_DISCOVERY])
async def test_ignored_remote_discovery_aborts(
    hass: HomeAssistant, mock_config_entry: Any, source: str
) -> None:
    """Discovery of an ignored remote aborts."""
    mock_config_entry(
        REMOTE_ID, source=SOURCE_IGNORE, data={}, title="Ignored R5"
    ).add_to_hass(hass)

    result = await _start_discovery(hass, source)

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "already_configured"


async def test_second_flow_for_same_remote_aborts_already_in_progress(
    hass: HomeAssistant,
) -> None:
    """A remote already in an active flow aborts a second flow."""
    first = await _start_discovery(hass, SOURCE_INTEGRATION_DISCOVERY)
    assert first["type"] is FlowResultType.FORM

    second = await _start_discovery(hass, SOURCE_BLUETOOTH)

    assert second["type"] is FlowResultType.ABORT
    assert second["reason"] == "already_in_progress"


async def test_user_flow_pairs_a_fresh_press(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The user flow waits for a fresh press, then asks for a name."""
    calls: list[tuple[Any, Any, float]] = []
    _patch_process_advertisements(
        monkeypatch,
        [(make_r5_raw(remote_id=REMOTE_ID, button=2), None)],
        calls=calls,
    )

    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )
    assert result["type"] is FlowResultType.SHOW_PROGRESS
    assert result["step_id"] == "user"
    assert result["progress_action"] == "press_button"

    await _wait_for_flow(hass)

    assert len(calls) == 1
    matcher, mode, timeout = calls[0]
    assert matcher["address"] == R5_ADDRESS
    assert matcher["connectable"] is False
    assert mode is BluetoothScanningMode.PASSIVE
    assert timeout == PAIRING_TIMEOUT

    result = await hass.config_entries.flow.async_configure(result["flow_id"])
    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "pair_name"

    result = await hass.config_entries.flow.async_configure(result["flow_id"], {})
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["title"] == f"R5 {REMOTE_ID}"

    entries = hass.config_entries.async_entries(DOMAIN)
    assert len(entries) == 1
    assert entries[0].unique_id == REMOTE_ID
    assert entries[0].data == {CONF_REMOTE_ID: REMOTE_ID, CONF_MODEL: "R5"}


async def test_user_flow_pairs_with_custom_name(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The pair_name step accepts a user chosen name."""
    _patch_process_advertisements(
        monkeypatch, [(make_r5_raw(remote_id=REMOTE_ID), None)]
    )

    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )
    await _wait_for_flow(hass)

    result = await hass.config_entries.flow.async_configure(result["flow_id"])
    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "pair_name"

    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {"name": "Hallway remote"}
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["title"] == "Hallway remote"
    entries = hass.config_entries.async_entries(DOMAIN)
    assert len(entries) == 1
    assert entries[0].title == "Hallway remote"


async def test_user_flow_timeout_aborts_no_press(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If no press arrives before the timeout, the flow aborts no_press."""
    monkeypatch.setattr(flow_module, "PAIRING_TIMEOUT", 0.05)
    _patch_process_advertisements(monkeypatch, [])

    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )
    assert result["type"] is FlowResultType.SHOW_PROGRESS

    await _wait_for_flow(hass)
    result = await hass.config_entries.flow.async_configure(result["flow_id"])

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "no_press"
    assert hass.config_entries.flow.async_progress_by_handler(DOMAIN) == []
    assert hass.config_entries.async_entries(DOMAIN) == []


async def test_user_flow_stale_replayed_packet_does_not_pair(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A replayed advertisement stamped before the step start must time out."""
    monkeypatch.setattr(flow_module, "PAIRING_TIMEOUT", 0.05)
    stale_time = time.monotonic() - 30.0
    predicate_results: list[tuple[str | None, bool]] = []
    _patch_process_advertisements(
        monkeypatch,
        [(make_r5_raw(remote_id=REMOTE_ID), stale_time)],
        predicate_results=predicate_results,
    )
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )
    assert result["type"] is FlowResultType.SHOW_PROGRESS

    await _wait_for_flow(hass)
    result = await hass.config_entries.flow.async_configure(result["flow_id"])

    assert predicate_results == [(REMOTE_ID, False)]
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "no_press"
    assert hass.config_entries.flow.async_progress_by_handler(DOMAIN) == []
    assert hass.config_entries.async_entries(DOMAIN) == []


async def test_user_flow_predicate_rejects_stale_accepts_fresh(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The real predicate rejects a stale packet and accepts a fresh one."""
    stale_time = time.monotonic() - 30.0
    predicate_results: list[tuple[str | None, bool]] = []
    _patch_process_advertisements(
        monkeypatch,
        [
            (make_r5_raw(remote_id=OTHER_REMOTE_ID), stale_time),
            (make_r5_raw(remote_id=REMOTE_ID), None),
        ],
        predicate_results=predicate_results,
    )

    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )
    await _wait_for_flow(hass)

    assert predicate_results == [
        (OTHER_REMOTE_ID, False),
        (REMOTE_ID, True),
    ]
    result = await hass.config_entries.flow.async_configure(result["flow_id"])
    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "pair_name"

    result = await hass.config_entries.flow.async_configure(result["flow_id"], {})
    assert result["type"] is FlowResultType.CREATE_ENTRY
    entry = hass.config_entries.async_entries(DOMAIN)[0]
    assert entry.unique_id == REMOTE_ID


async def test_user_flow_skips_already_configured_remote(
    hass: HomeAssistant, mock_config_entry: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A press from an already configured remote is ignored during pairing."""
    mock_config_entry(OTHER_REMOTE_ID).add_to_hass(hass)
    predicate_results: list[tuple[str | None, bool]] = []
    _patch_process_advertisements(
        monkeypatch,
        [
            (make_r5_raw(remote_id=OTHER_REMOTE_ID, button=1), None),
            (make_r5_raw(remote_id=REMOTE_ID, button=3), None),
        ],
        predicate_results=predicate_results,
    )

    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )
    await _wait_for_flow(hass)

    assert predicate_results == [
        (OTHER_REMOTE_ID, False),
        (REMOTE_ID, True),
    ]
    result = await hass.config_entries.flow.async_configure(result["flow_id"])
    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "pair_name"

    result = await hass.config_entries.flow.async_configure(result["flow_id"], {})
    assert result["type"] is FlowResultType.CREATE_ENTRY
    entry = result["result"]
    assert entry.unique_id == REMOTE_ID
    # The existing entry was not replaced.
    entries = hass.config_entries.async_entries(DOMAIN)
    assert {e.unique_id for e in entries} == {OTHER_REMOTE_ID, REMOTE_ID}


async def test_user_flow_ignored_remote_can_be_paired(
    hass: HomeAssistant, mock_config_entry: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An ignored remote is still pair-able through the manual user flow."""
    mock_config_entry(
        REMOTE_ID, source=SOURCE_IGNORE, data={}, title="Ignored R5"
    ).add_to_hass(hass)
    predicate_results: list[tuple[str | None, bool]] = []
    _patch_process_advertisements(
        monkeypatch,
        [(make_r5_raw(remote_id=REMOTE_ID), None)],
        predicate_results=predicate_results,
    )

    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )
    await _wait_for_flow(hass)

    assert predicate_results == [(REMOTE_ID, True)]
    result = await hass.config_entries.flow.async_configure(result["flow_id"])
    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "pair_name"

    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {"name": "Re-paired remote"}
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["title"] == "Re-paired remote"

    entries = hass.config_entries.async_entries(DOMAIN)
    assert len(entries) == 1
    assert entries[0].unique_id == REMOTE_ID
    assert entries[0].source == SOURCE_USER
    assert entries[0].title == "Re-paired remote"


async def test_reconfigure_renames(hass: HomeAssistant, mock_config_entry: Any) -> None:
    """Reconfigure updates the entry title and keeps unique_id and data."""
    entry = mock_config_entry(REMOTE_ID, title="R5 old name")
    entry.add_to_hass(hass)

    with patch(
        "homeassistant.config_entries.ConfigEntries.async_schedule_reload"
    ) as mock_schedule_reload:
        result = await hass.config_entries.flow.async_init(
            DOMAIN,
            context={"source": SOURCE_RECONFIGURE, "entry_id": entry.entry_id},
        )
        assert result["type"] is FlowResultType.FORM
        assert result["step_id"] == "reconfigure"

        result = await hass.config_entries.flow.async_configure(
            result["flow_id"], {"name": "Kitchen remote"}
        )

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "reconfigure_successful"
    assert entry.title == "Kitchen remote"
    assert entry.unique_id == REMOTE_ID
    assert entry.data == {CONF_REMOTE_ID: REMOTE_ID, CONF_MODEL: "R5"}
    mock_schedule_reload.assert_called_once_with(entry.entry_id)
