"""Shared Bluetooth listener and packet dispatch for eWeLink BLE remotes."""

from __future__ import annotations

from collections import deque
from collections.abc import Callable
from dataclasses import asdict
import logging
from typing import Any

from homeassistant.components.bluetooth import (
    BluetoothCallbackMatcher,
    BluetoothCallbackReplay,
    BluetoothChange,
    BluetoothScanningMode,
    BluetoothServiceInfoBleak,
    async_register_callback,
)
from homeassistant.config_entries import SOURCE_INTEGRATION_DISCOVERY
from homeassistant.const import EVENT_HOMEASSISTANT_STOP
from homeassistant.core import Event, HomeAssistant, callback
from homeassistant.helpers import issue_registry as ir
from homeassistant.helpers.dispatcher import async_dispatcher_send

from .const import (
    CONF_MODEL,
    CONF_REMOTE_ID,
    DOMAIN,
    ISSUE_RAW_UNAVAILABLE,
    R5_ADDRESS,
    SIGNAL_PACKET,
)
from .decode import Deduper, R5Packet, decode
from .hci_monitor import AdvReport, HciMonitor

_LOGGER = logging.getLogger(__name__)

MAX_DIAGNOSTIC_PACKETS = 20
# Bounded so a callback that never arrives cannot grow the pending set forever.
_MAX_HCI_FIRST_KEYS = 32


class R5Listener:
    """One shared BLE callback listener per Home Assistant instance."""

    def __init__(self, hass: HomeAssistant) -> None:
        """Initialize the listener.

        Args:
            hass: Home Assistant instance owning the Bluetooth callback.
        """
        self.hass = hass
        self._entries: set[str] = set()
        self._discovered: set[str] = set()
        self._unknown_logged: set[str] = set()
        self._unsub_callbacks: list[Callable[[], None]] = []
        self._unsub_stop: Callable[[], None] | None = None
        self._started = False
        self._raw_none_logged = False
        self._deduper = Deduper()
        self._hci = HciMonitor(hass, self._handle_hci_report)
        # HCI-first presses not (yet) delivered by the bluetooth callback.
        self._hci_first_keys: dict[str, deque[tuple[int, int, int, int]]] = {}
        self._last_packets: deque[R5Packet] = deque(maxlen=MAX_DIAGNOSTIC_PACKETS)
        self._counters: dict[str, int] = {
            "received": 0,
            "rejected": 0,
            "duplicates": 0,
            "dispatched": 0,
            "unknown": 0,
            "raw_none": 0,
            "hci_only": 0,
        }

    @property
    def started(self) -> bool:
        """Return whether the listener is currently registered."""
        return self._started

    async def async_start(self) -> None:
        """Register the Bluetooth callback and start the HCI monitor (idempotent)."""
        if self._started:
            return
        self._started = True
        self._unsub_callbacks.append(
            async_register_callback(
                self.hass,
                self._handle_service_info,
                BluetoothCallbackMatcher(
                    address=R5_ADDRESS,
                    connectable=False,
                ),
                BluetoothScanningMode.PASSIVE,
                replay=BluetoothCallbackReplay.DISABLED,
            )
        )
        # Use async_listen rather than async_listen_once: a one-time listener
        # whose job is already in an EVENT_HOMEASSISTANT_STOP dispatch snapshot
        # still calls its own remove() when invoked, which logs
        # "Unable to remove unknown job listener" if this listener was already
        # stopped (e.g. by an unloading config entry) during the same dispatch.
        self._unsub_stop = self.hass.bus.async_listen(
            EVENT_HOMEASSISTANT_STOP, self._handle_hass_stop
        )
        await self._hci.async_start()

    async def async_stop(self) -> None:
        """Unregister the Bluetooth callback and stop the HCI monitor."""
        self._stop()

    def _stop(self) -> None:
        """Synchronously remove all registrations."""
        if not self._started:
            return
        self._started = False
        self._hci.stop()
        while self._unsub_callbacks:
            self._unsub_callbacks.pop()()
        if self._unsub_stop is not None:
            self._unsub_stop()
            self._unsub_stop = None

    @callback
    def _handle_hass_stop(self, _event: Event) -> None:
        """Stop listening when Home Assistant is shutting down."""
        # _stop() is idempotent and removes the stop listener at most once.
        self._stop()

    def register_entry(self, remote_id: str) -> None:
        """Register a loaded config entry's remote id."""
        self._entries.add(remote_id)

    def unregister_entry(self, remote_id: str) -> None:
        """Unregister a config entry's remote id."""
        self._entries.discard(remote_id)

    @property
    def has_entries(self) -> bool:
        """Return whether any config entries are registered."""
        return bool(self._entries)

    @callback
    def _handle_service_info(
        self,
        service_info: BluetoothServiceInfoBleak,
        change: BluetoothChange,
    ) -> None:
        """Handle an advertisement from the fixed remote address."""
        self._counters["received"] += 1

        raw = service_info.raw
        if raw is None:
            self._counters["raw_none"] += 1
            if not self._raw_none_logged:
                self._raw_none_logged = True
                _LOGGER.warning(
                    "Bluetooth advertisement from %s has no raw payload; "
                    "eWeLink remote presses cannot be decoded",
                    service_info.address,
                )
                ir.async_create_issue(
                    self.hass,
                    DOMAIN,
                    ISSUE_RAW_UNAVAILABLE,
                    is_fixable=False,
                    severity=ir.IssueSeverity.WARNING,
                    translation_key=ISSUE_RAW_UNAVAILABLE,
                )
            return

        if self._raw_none_logged:
            # Raw bytes are back (e.g. HCI path restored): clear the repair issue.
            self._raw_none_logged = False
            _LOGGER.info("Raw Bluetooth advertisements available again")
            ir.async_delete_issue(self.hass, DOMAIN, ISSUE_RAW_UNAVAILABLE)

        self._process_raw(raw, source="callback")

    @callback
    def _handle_hci_report(self, report: AdvReport) -> None:
        """Handle one advertisement parsed from the HCI monitor socket."""
        self._process_raw(report.raw, source="hci")

    @callback
    def _process_raw(self, raw: bytes, *, source: str) -> None:
        """Decode, dedupe and dispatch one raw advertisement from any source."""
        packet = decode(raw)
        if packet is None:
            self._counters["rejected"] += 1
            return

        self._last_packets.append(packet)
        key = (packet.cmd, packet.button, packet.action, packet.count)
        remote_id = packet.remote_id

        if source == "callback":
            # A callback copy of a press already seen via HCI clears its
            # pending HCI-only marker.
            seen_keys = self._hci_first_keys.get(remote_id)
            if seen_keys is not None:
                try:
                    seen_keys.remove(key)
                except ValueError:
                    pass
                else:
                    self._counters["hci_only"] -= 1
                    if not seen_keys:
                        del self._hci_first_keys[remote_id]

        if not self._deduper.is_new(packet):
            self._counters["duplicates"] += 1
            return

        if remote_id in self._entries:
            if source == "hci":
                self._hci_first_keys.setdefault(
                    remote_id, deque(maxlen=_MAX_HCI_FIRST_KEYS)
                ).append(key)
                self._counters["hci_only"] += 1
            self._counters["dispatched"] += 1
            async_dispatcher_send(
                self.hass,
                SIGNAL_PACKET.format(remote_id=remote_id),
                packet,
            )
            return

        self._counters["unknown"] += 1
        if remote_id in self._discovered:
            return
        self._discovered.add(remote_id)
        if remote_id not in self._unknown_logged:
            self._unknown_logged.add(remote_id)
            _LOGGER.info(
                "New eWeLink BLE remote %s (%s) seen; starting discovery flow",
                remote_id,
                packet.model,
            )
        self.hass.async_create_task(self._async_start_discovery(packet))

    async def _async_start_discovery(self, packet: R5Packet) -> None:
        """Start an integration_discovery flow for an unconfigured remote."""
        try:
            await self.hass.config_entries.flow.async_init(
                DOMAIN,
                context={"source": SOURCE_INTEGRATION_DISCOVERY},
                data={
                    CONF_REMOTE_ID: packet.remote_id,
                    CONF_MODEL: packet.model,
                },
            )
        except Exception:
            _LOGGER.exception(
                "Failed to start discovery flow for remote %s", packet.remote_id
            )

    def diagnostics(self) -> dict[str, Any]:
        """Return diagnostics for the runtime listener.

        Returns:
            Counters, recent packets, dedupe state, registered entries and HCI
            monitor status.
        """
        return {
            "counters": dict(self._counters),
            "last_packets": [asdict(packet) for packet in self._last_packets],
            "dedupe": {
                remote_id: list(seen)
                for remote_id, seen in self._deduper.snapshot().items()
            },
            "registered_entries": sorted(self._entries),
            "started": self._started,
            "hci": self._hci.diagnostics(),
        }
