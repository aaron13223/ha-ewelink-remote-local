# eWeLink BLE Remote (local) for Home Assistant

A Home Assistant custom integration for **SONOFF SwitchMan R5** (and other eWeLink BLE) remotes that works
**fully locally**: no eWeLink cloud, no Sonoff hub, no add-on and no MQTT.

The R5 is a battery-powered 6-button remote that only speaks BLE advertisements. This integration listens
for those advertisements with Home Assistant's own Bluetooth stack, decodes them and exposes each button as a
native [`event`](https://www.home-assistant.io/integrations/event/) entity.

- 6 event entities per remote: `top_left`, `top_center`, `top_right`, `bottom_left`, `bottom_center`, `bottom_right`
- Event types: `single_press`, `double_press`, `long_press` (decided by the remote itself)
- Pairing through the normal config flow ("press any button"), plus automatic Bluetooth discovery
- Multiple remotes supported (one config entry each)
- Measured ~0.3–2 ms from radio to event, with no lost presses in testing
- Optional low-level HCI monitor input on Linux that catches advertisements the regular Bluetooth callback
  might coalesce; falls back to callback-only automatically if unavailable
- Diagnostics download with packet counters and recent presses

> Replaces the *eWeLink-Remote Gateway* add-on, which needs MQTT and loses the first press after the remote
> has been idle. See [docs/protocol.md](docs/protocol.md) for background.

## Requirements

- Home Assistant 2026.10 or newer
- A working [Bluetooth](https://www.home-assistant.io/integrations/bluetooth/) adapter or ESPHome Bluetooth proxy
  within range of the remote. **Passive** scanning is enough.

## Installation

### HACS (custom repository)

1. HACS → ⋮ → **Custom repositories** → add `https://github.com/aaron13223/ha-ewelink-remote-local`, category
   **Integration**.
2. Install **eWeLink BLE Remote (local)** and restart Home Assistant.

### Manual

Copy `custom_components/ewelink_remote_local/` into `<config>/custom_components/` and restart Home Assistant.

## Setup

- **Discovered:** press a button on the remote. Home Assistant shows a *Discovered* card; confirm and name it.
- **Manual:** Settings → Devices & services → **Add integration** → *eWeLink BLE Remote (local)*, then press
  any button on the remote within 60 seconds.

Each remote has its own ID baked into its packets, so several remotes can be added independently. Rename a
remote later via **Reconfigure**.

## Using it in automations

Trigger on the button's event entity and filter on the event type:

```yaml
triggers:
  - trigger: event.received
    target:
      entity_id: event.r5_living_room_top_left
    options:
      event_type:
        - single_press
actions:
  - action: light.toggle
    target:
      entity_id: light.living_room
```

More in [`examples/automations/`](examples/automations/). The event also carries the remote's press `count`
as an attribute.

`tools/lint_automations.py` checks your automation YAML for invalid event types (e.g. the add-on's old
`Single Click`), which Home Assistant would otherwise accept silently:

```bash
python tools/lint_automations.py /path/to/automations.yaml
```

## Troubleshooting

- **No discovery:** make sure the Bluetooth integration is set up and an adapter/proxy is in range. All eWeLink
  BLE remotes advertise from the fixed address `66:55:44:33:22:11`.
- **Repair issue "HCI monitor unavailable":** the optional low-level input could not open a monitor socket
  (non-Linux, or no root / `CAP_NET_ADMIN`). The integration keeps working on the regular
  Bluetooth callback.
- **Diagnostics:** device page → ⋮ → *Download diagnostics* shows received / duplicate / rejected counters and
  the last 20 presses.
- `tools/hci_mon.py` (stdlib-only, run on the HA host) captures raw advertisements to JSON Lines for debugging;
  `tools/hci_analyze.py` summarizes a capture. See [docs/development.md](docs/development.md).

## Documentation

- [docs/architecture.md](docs/architecture.md) – how the integration is put together
- [docs/protocol.md](docs/protocol.md) – the R5 advertisement format and how it was reverse-engineered
- [docs/development.md](docs/development.md) – running tests and the debugging tools
- [CONTRIBUTING.md](CONTRIBUTING.md) – code style, commits, versioning and releases
- [CHANGELOG.md](CHANGELOG.md) – release history

## Disclaimer

Not affiliated with SONOFF / ITEAD or eWeLink. Protocol details were derived for interoperability from the
remote's over-the-air packets and the public add-on image.

## License

[MIT](LICENSE)
