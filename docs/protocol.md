# eWeLink BLE remote protocol (SONOFF R5)

The R5 has no Zigbee or Wi-Fi radio and cannot be flashed. It only broadcasts BLE advertisements when a button
is pressed. It is not paired at the Bluetooth level; each remote has a 4-byte ID inside its packets.

## Advertisement

Every eWeLink BLE remote advertises **non-connectable** from the fixed address `66:55:44:33:22:11`. A press is
sent as roughly 10–18 copies of one 31-byte legacy advertisement:

```
raw[0:13]  = 02 01 02 1B 05 FF FF EE 1B C8 78 F6 4A   header (flags, AD type, company FF FF, fixed tag)
raw[13:29] = 16-byte obfuscated payload
raw[29:31] = unused
```

Home Assistant parses `raw[5:9]` (`FF FF EE 1B`) as the 32-bit service UUID `0x1BEEFFFF`, which the manifest's
Bluetooth matcher uses for discovery.

## Payload (obfuscation, not encryption)

```
x    = raw[13:29] XOR 41 92 53 2A FC AB CE 26 0D 1E 99 78 00 22 99 DE
rand = x[15]                      # random byte per packet
y    = x[0:7] + (x[7:15] XOR rand)

y[0]     type      6 = R5
y[1]     version
y[2]     count     press counter (steps by 2 on a double press)
y[3:7]   remote ID (8 hex chars), stable per remote
y[8]     cmd
y[9]+1   button    1 Top left, 2 Top center, 3 Top right, 4 Bottom left, 5 Bottom center, 6 Bottom right
y[10]    action    0 single, 1 double, 2 long
y[11:14] seq
```

Single, double and long press are decided **by the remote** and encoded in the packet, so no timing logic is
needed on the receiver side. Fast repeated single presses are reported by the remote as a double press.

A packet is accepted only if `raw[3] == 0x1B`, `raw[5:7] == FF FF`, `raw[7:13] == EE 1B C8 78 F6 4A`, the type is
known, `1 <= button <= 6` and `0 <= action <= 2`.

## Deduplication

All copies of one press carry the same `(cmd, button, action, count)`. A receiver keeps the last tuple per remote
ID and drops repeats. This also collapses copies that arrive through more than one input path or adapter.

## Reference implementations

- [`custom_components/ewelink_remote_local/decode.py`](../custom_components/ewelink_remote_local/decode.py) – used by the integration
- [`tools/r5decode.py`](../tools/r5decode.py) – standalone CLI: `python tools/r5decode.py "02 01 02 1B 05 FF FF ..."`

## How this was derived

The format was ported from the decoder in the *eWeLink-Remote Gateway* add-on 0.3.1
(`ghcr.io/ihost-open-source-project/hassio-ihost-ewelink-remote-amd64`), read from the image layers without
executing it, and verified against packets the add-on decoded plus raw HCI captures.

That add-on runs two processes: a C program that reads BlueZ device properties over D-Bus and republishes them
to MQTT, and a Node.js server that decodes, dedupes and publishes MQTT discovery entities. Two of its problems
motivated this integration:

1. **Lost first press after idle.** BlueZ re-creates the device object after ~1 minute of silence and the
   D-Bus path drops that packet, even though HCI captures show the radio received every copy.
2. **Malformed packets.** BlueZ merges service UUIDs across packets, so ~10% of rebuilt adverts start with the
   previous packet's tail and fail to decode.

Reading raw advertisements from Home Assistant's Bluetooth stack (and optionally the HCI monitor socket)
avoids both.
