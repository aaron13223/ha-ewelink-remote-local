"""Shared fixtures for ewelink_remote_local tests."""
from __future__ import annotations

from collections.abc import Generator
from typing import Any

import pytest
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.ewelink_remote_local.const import (
    CONF_MODEL,
    CONF_REMOTE_ID,
    DOMAIN,
)

DEFAULT_REMOTE_ID = "70369702"


@pytest.fixture
def mock_config_entry():
    """Return a factory building MockConfigEntry objects for the integration.

    The entry is not added to hass; call ``entry.add_to_hass(hass)``.
    """

    def _factory(
        remote_id: str = DEFAULT_REMOTE_ID,
        *,
        title: str | None = None,
        model: str = "R5",
        data: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> MockConfigEntry:
        if data is None:
            data = {CONF_REMOTE_ID: remote_id, CONF_MODEL: model}
        if title is None:
            title = f"{model} {remote_id}"
        return MockConfigEntry(
            domain=DOMAIN,
            unique_id=remote_id,
            title=title,
            data=data,
            **kwargs,
        )

    return _factory


@pytest.fixture
def bluetooth_enabled(
    enable_bluetooth: None,
    mock_bleak_scanner_start,
    mock_bluetooth_adapters: None,
) -> None:
    """Ensure the Bluetooth integration is set up with mocked scanner/adapters.

    ``enable_bluetooth`` (from pytest_homeassistant_custom_component) sets up the
    bluetooth config entry; the scanner and adapter fixtures keep it offline.
    """
    return None


@pytest.fixture
def capture_event_states(hass):
    """Return a helper capturing event-entity triggers via state_changed.

    Usage: ``fired = capture_event_states(entity_id)`` returns a list that is
    appended with ``(event_type, attributes)`` for each real trigger, ignoring
    initial/unknown/unavailable states.
    """
    from homeassistant.const import EVENT_STATE_CHANGED
    from homeassistant.core import callback

    listeners: list = []

    def _capture(entity_id: str) -> list[tuple[str, dict[str, Any]]]:
        fired: list[tuple[str, dict[str, Any]]] = []

        @callback
        def _on_state_changed(event) -> None:
            if event.data.get("entity_id") != entity_id:
                return
            new_state = event.data.get("new_state")
            if new_state is None or new_state.state in ("unknown", "unavailable"):
                return
            event_type = new_state.attributes.get("event_type")
            if event_type is None:
                return
            fired.append((event_type, dict(new_state.attributes)))

        listeners.append(hass.bus.async_listen(EVENT_STATE_CHANGED, _on_state_changed))
        return fired

    yield _capture

    for unsub in listeners:
        unsub()
