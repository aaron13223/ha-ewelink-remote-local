"""Config flow for the eWeLink BLE Remote (local) integration."""

from __future__ import annotations

import asyncio
import logging
import string
import time
from typing import Any, override

from homeassistant.components.bluetooth import (
    BluetoothCallbackMatcher,
    BluetoothScanningMode,
    BluetoothServiceInfoBleak,
    async_process_advertisements,
)
from homeassistant.config_entries import ConfigFlow, ConfigFlowResult
from homeassistant.const import CONF_NAME
import probatio

from .const import (
    CONF_MODEL,
    CONF_REMOTE_ID,
    DEFAULT_MODEL,
    DOMAIN,
    PAIRING_TIMEOUT,
    R5_ADDRESS,
)
from .decode import R5Packet, decode

_LOGGER = logging.getLogger(__name__)


def _is_valid_remote_id(value: str) -> bool:
    """Return True if value is an 8 character hexadecimal remote ID."""
    return len(value) == 8 and all(char in string.hexdigits for char in value)


class EWeLinkRemoteLocalConfigFlow(ConfigFlow, domain=DOMAIN):
    """Handle a config flow for an eWeLink BLE remote."""

    VERSION = 1

    def __init__(self) -> None:
        """Initialize the config flow."""
        self._remote_id: str | None = None
        self._model: str | None = None
        self._step_start: float = 0.0
        self._pair_task: asyncio.Task[BluetoothServiceInfoBleak] | None = None
        self._pair_timeout = False

    @property
    def _default_name(self) -> str:
        """Return the default entry name."""
        return f"{DEFAULT_MODEL} {self._remote_id}"

    def _description_placeholders(self) -> dict[str, str]:
        """Return placeholders for form and progress descriptions."""
        return {
            "name": self._default_name,
            "remote_id": self._remote_id or "",
            "model": self._model or DEFAULT_MODEL,
        }

    def _name_schema(self, default: str) -> probatio.Schema:
        """Return a naming form schema.

        Args:
            default: Prefilled value for the name field.

        Returns:
            Schema with a single required name field.
        """
        return probatio.Schema({probatio.Required(CONF_NAME, default=default): str})

    def _async_create_entry_from_name(self, name: str | None) -> ConfigFlowResult:
        """Create the config entry with a user chosen name.

        Args:
            name: User supplied name; falls back to the default name when empty.

        Returns:
            The created config entry result.
        """
        assert self._remote_id is not None
        title = (name or "").strip() or self._default_name
        return self.async_create_entry(
            title=title,
            data={
                CONF_REMOTE_ID: self._remote_id,
                CONF_MODEL: self._model or DEFAULT_MODEL,
            },
        )

    @override
    async def async_step_bluetooth(
        self, discovery_info: BluetoothServiceInfoBleak
    ) -> ConfigFlowResult:
        """Handle a remote discovered via the Bluetooth manifest matcher."""
        packet = decode(getattr(discovery_info, "raw", None))
        if packet is None:
            return self.async_abort(reason="not_supported")

        await self.async_set_unique_id(packet.remote_id)
        self._abort_if_unique_id_configured()

        self._remote_id = packet.remote_id
        self._model = packet.model
        self.context["title_placeholders"] = {"name": self._default_name}
        return await self.async_step_confirm()

    async def async_step_integration_discovery(
        self, discovery_info: dict[str, Any]
    ) -> ConfigFlowResult:
        """Handle a remote discovered by the runtime listener."""
        data = discovery_info if isinstance(discovery_info, dict) else {}
        remote_id = str(data.get(CONF_REMOTE_ID, "")).strip().lower()
        if not _is_valid_remote_id(remote_id):
            return self.async_abort(reason="not_supported")

        model = data.get(CONF_MODEL)
        if not isinstance(model, str) or not model:
            model = DEFAULT_MODEL

        await self.async_set_unique_id(remote_id)
        self._abort_if_unique_id_configured()

        self._remote_id = remote_id
        self._model = model
        self.context["title_placeholders"] = {"name": self._default_name}
        return await self.async_step_confirm()

    async def async_step_confirm(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Confirm the discovered remote and choose a name."""
        assert self._remote_id is not None
        if user_input is not None:
            return self._async_create_entry_from_name(user_input.get(CONF_NAME))

        return self.async_show_form(
            step_id="confirm",
            data_schema=self._name_schema(self._default_name),
            description_placeholders=self._description_placeholders(),
        )

    def _configured_remote_ids(self) -> set[str]:
        """Return remote IDs of configured (non-ignored) entries."""
        return {
            entry.unique_id
            for entry in self.hass.config_entries.async_entries(
                DOMAIN, include_ignore=False
            )
            if entry.unique_id
        }

    def _is_fresh_unknown_press(self, service_info: BluetoothServiceInfoBleak) -> bool:
        """Return True for a fresh, decodable press from an unconfigured remote."""
        # Reject advertisements replayed from Bluetooth history. They carry the
        # monotonic timestamp of when they were first received; only packets
        # received at or after the start of this step are accepted.
        if service_info.time < self._step_start:
            return False

        packet: R5Packet | None = decode(getattr(service_info, "raw", None))
        if packet is None:
            return False

        return packet.remote_id not in self._configured_remote_ids()

    async def _async_wait_for_press(self) -> BluetoothServiceInfoBleak:
        """Wait until a fresh button press from an unconfigured remote arrives."""
        return await async_process_advertisements(
            self.hass,
            self._is_fresh_unknown_press,
            BluetoothCallbackMatcher(address=R5_ADDRESS, connectable=False),
            BluetoothScanningMode.PASSIVE,
            PAIRING_TIMEOUT,
        )

    @override
    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Pair a remote by asking the user to press any button."""
        # A progress step may only transition to another progress result, so
        # timeouts bounce through this step once more to abort cleanly.
        if self._pair_timeout:
            self._pair_timeout = False
            return self.async_abort(reason="no_press")

        if self._pair_task is None:
            self._step_start = time.monotonic()
            self._pair_task = self.hass.async_create_task(
                self._async_wait_for_press(),
                "ewelink_remote_local_config_flow_pairing",
                eager_start=False,
            )

        if not self._pair_task.done():
            return self.async_show_progress(
                step_id="user",
                progress_action="press_button",
                progress_task=self._pair_task,
            )

        task = self._pair_task
        self._pair_task = None
        try:
            service_info = task.result()
        except (TimeoutError, asyncio.CancelledError):
            self._pair_timeout = True
            return self.async_show_progress_done(next_step_id="user")

        packet = decode(getattr(service_info, "raw", None))
        if packet is None:
            self._pair_timeout = True
            return self.async_show_progress_done(next_step_id="user")

        self._remote_id = packet.remote_id
        self._model = packet.model
        self.context["title_placeholders"] = {"name": self._default_name}
        return self.async_show_progress_done(next_step_id="pair_name")

    async def async_step_pair_name(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Choose a name for the paired remote."""
        assert self._remote_id is not None

        await self.async_set_unique_id(self._remote_id, raise_on_progress=False)
        self._abort_if_unique_id_configured()

        if user_input is not None:
            return self._async_create_entry_from_name(user_input.get(CONF_NAME))

        return self.async_show_form(
            step_id="pair_name",
            data_schema=self._name_schema(self._default_name),
            description_placeholders=self._description_placeholders(),
        )

    async def async_step_reconfigure(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Rename an existing remote."""
        entry = self._get_reconfigure_entry()
        if user_input is not None:
            title = (user_input.get(CONF_NAME) or "").strip() or entry.title
            return self.async_update_reload_and_abort(
                entry,
                title=title,
                reload_even_if_entry_is_unchanged=False,
            )

        return self.async_show_form(
            step_id="reconfigure",
            data_schema=self._name_schema(entry.title),
            description_placeholders={
                "name": entry.title,
                "remote_id": entry.data.get(CONF_REMOTE_ID, ""),
                "model": entry.data.get(CONF_MODEL, DEFAULT_MODEL),
            },
        )
