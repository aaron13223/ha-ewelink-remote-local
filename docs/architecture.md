# Architecture

```
remote ──BLE adv──▶ Bluetooth adapter / proxy
                     ├─▶ HA Bluetooth (passive callback, address 66:55:44:33:22:11) ─┐
                     └─▶ HCI monitor socket (optional, local Linux adapters only) ───┤
                                                                                     ▼
                                     R5Listener: decode → Deduper → dispatch by remote ID
                                                                                     ▼
                                     6 EventEntity per config entry → event.received triggers
```

## Modules (`custom_components/ewelink_remote_local/`)

| File | Role |
|---|---|
| `const.py` | domain, fixed address, button keys, event types |
| `decode.py` | `decode(raw) -> R5Packet \| None` (never raises) and `Deduper`. No Home Assistant imports. |
| `listener.py` | `R5Listener`: one per `hass`, shared by all entries. Registers the Bluetooth callback, owns the HCI monitor, dedupes and dispatches packets with `async_dispatcher_send`; starts a discovery flow for unknown remote IDs. |
| `hci_monitor.py` | read-only `HCI_CHANNEL_MONITOR` reader with a classic BPF kernel filter for LE adv reports from the remote address. Non-blocking (`loop.add_reader`). On failure it logs once, raises repair issue `hci_monitor_unavailable`, and the listener continues callback-only. |
| `config_flow.py` | `bluetooth` discovery, `integration_discovery`, `user` ("press any button", 60 s), `reconfigure` (rename) |
| `event.py` | 6 `EventEntity` per remote, device class `button` |
| `diagnostics.py` | listener counters (`received`, `rejected`, `duplicates`, `dispatched`, `unknown`, `raw_none`, `hci_only`), last 20 packets, dedupe state, HCI block |

## Rules the tests enforce

1. The runtime Bluetooth callback uses `replay=DISABLED`: a cached advertisement must never fire an event on
   setup or reload.
2. Pairing ignores any advertisement older than the moment the pairing step started.
3. `decode` never raises.
4. Dedupe drops the repeated copies of one press, across all input sources.

## Config entries

- One entry per remote; `unique_id` is the remote ID (8 lowercase hex chars), never the BLE address (all remotes
  share it).
- `entry.data = {"remote_id": ..., "model": "R5"}`; the entry title is the device name.
- Entity unique IDs: `<remote_id>_button_<n>`.

## Why two inputs

Home Assistant's Bluetooth stack may coalesce or delay repeated identical advertisements from the same address.
The HCI monitor sees every report the local controller delivers, with kernel timestamps. Both feed the same
`Deduper`, so each press fires exactly once regardless of which input saw it first (`hci_only` counts presses
first seen via HCI). In testing, 38/38 presses reached Home Assistant 0.3–2.2 ms after the radio received them.
