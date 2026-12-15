"""The eWeLink BLE Remote (local) integration."""

from __future__ import annotations

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import Platform
from homeassistant.core import HomeAssistant

from .const import CONF_REMOTE_ID, DOMAIN
from .listener import R5Listener

PLATFORMS: list[Platform] = [Platform.EVENT]


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Set up an eWeLink BLE remote from a config entry."""
    remote_id: str = entry.data[CONF_REMOTE_ID]

    listener: R5Listener | None = hass.data.get(DOMAIN)
    if listener is None:
        listener = R5Listener(hass)
        hass.data[DOMAIN] = listener

    listener.register_entry(remote_id)
    await listener.async_start()

    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    return True


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Unload an eWeLink BLE remote config entry."""
    remote_id: str = entry.data[CONF_REMOTE_ID]

    unload_ok = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)

    listener: R5Listener | None = hass.data.get(DOMAIN)
    if listener is not None:
        listener.unregister_entry(remote_id)
        if not listener.has_entries:
            await listener.async_stop()
            if hass.data.get(DOMAIN) is listener:
                hass.data.pop(DOMAIN, None)

    return unload_ok
