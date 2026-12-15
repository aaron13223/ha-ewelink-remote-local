"""Event entities for eWeLink BLE remotes."""

from __future__ import annotations

from homeassistant.components.event import EventDeviceClass, EventEntity
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers.dispatcher import async_dispatcher_connect
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback

from .const import (
    ACTION_EVENT_TYPES,
    BUTTON_COUNT,
    BUTTON_KEYS,
    CONF_MODEL,
    CONF_REMOTE_ID,
    DEFAULT_MODEL,
    DOMAIN,
    EVENT_TYPES,
    MANUFACTURER,
    SIGNAL_PACKET,
)
from .decode import R5Packet


class R5ButtonEvent(EventEntity):
    """An event entity for one button of an R5 remote."""

    _attr_should_poll = False
    _attr_has_entity_name = True
    _attr_device_class = EventDeviceClass.BUTTON
    _attr_event_types = EVENT_TYPES

    def __init__(
        self,
        entry: ConfigEntry,
        remote_id: str,
        model: str,
        button: int,
    ) -> None:
        """Initialize the button event entity.

        Args:
            entry: Config entry that owns the remote.
            remote_id: Remote ID as 8 lowercase hex characters.
            model: Model name reported by advertisements.
            button: Button number, 1 (top left) to 6 (bottom right).
        """
        self._remote_id = remote_id
        self._button = button
        self._attr_unique_id = f"{remote_id}_button_{button}"
        self._attr_translation_key = BUTTON_KEYS[button]
        self._attr_device_info = dr.DeviceInfo(
            identifiers={(DOMAIN, remote_id)},
            manufacturer=MANUFACTURER,
            model=model,
            name=entry.title,
        )

    async def async_added_to_hass(self) -> None:
        """Subscribe to decoded packets for this remote."""
        await super().async_added_to_hass()
        self.async_on_remove(
            async_dispatcher_connect(
                self.hass,
                SIGNAL_PACKET.format(remote_id=self._remote_id),
                self._async_handle_packet,
            )
        )

    @callback
    def _async_handle_packet(self, packet: R5Packet) -> None:
        """Fire this entity if the packet belongs to this button."""
        if packet.button != self._button:
            return
        self._trigger_event(
            ACTION_EVENT_TYPES[packet.action],
            {"count": packet.count},
        )
        self.async_write_ha_state()


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
) -> None:
    """Set up the six button event entities for a remote entry."""
    remote_id: str = entry.data[CONF_REMOTE_ID]
    model: str = entry.data.get(CONF_MODEL, DEFAULT_MODEL)
    async_add_entities(
        R5ButtonEvent(entry, remote_id, model, button)
        for button in range(1, BUTTON_COUNT + 1)
    )
