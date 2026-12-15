#!/usr/bin/env python3
"""SONOFF eWeLink-Remote (R5 / S-Mate) BLE packet decoder.

Clean-room reimplementation of utils.decode() + Device.parseDeviceBroadcast() from the
eWeLink-Remote Gateway add-on 0.3.1 (/app/server/src/common/utils.js, model/device.js).
Verified against packets decoded by the add-on (see docs/protocol.md).

usage: r5decode.py "02 01 02 1B 05 FF FF EE 1B C8 78 F6 4A 47 90 ..."
"""

import sys
from typing import Any

ENCODE_TABLE = bytes.fromhex("4192532AFCABCE260D1E99780022 99DE".replace(" ", ""))
COMP_ID = b"\xff\xff"  # raw[5:7]
FIXED = bytes.fromhex(
    "EE1BC878F64A"
)  # raw[7:13] (the JS compares it reversed: 4af678c81bee)
MODELS = {
    6: "R5"
}  # constant.js DEVICE_INFORMATION_DEFINITION.MODEL_MAP (R5 seen; S-MATE also listed there)
ACTIONS = {0: "Single Click", 1: "Double Click", 2: "Long Click"}
BUTTONS = {
    1: "Top Left",
    2: "Top Center",
    3: "Top Right",
    4: "Bottom Left",
    5: "Bottom Center",
    6: "Bottom Right",
}


def decode(raw: bytes) -> dict[str, Any] | None:
    """Decode raw BLE advertising data into eWeLink-Remote packet fields.

    Args:
        raw: Raw advertising payload bytes.

    Returns:
        Decoded fields, or None if this isn't an eWeLink-Remote packet.
    """
    if len(raw) < 29 or raw[3] != 0x1B or raw[5:7] != COMP_ID or raw[7:13] != FIXED:
        return None
    x = bytes(
        a ^ b for a, b in zip(raw[13:29], ENCODE_TABLE, strict=True)
    )  # 16-byte payload XOR fixed table
    rand = x[15]
    y = x[:7] + bytes(
        b ^ rand for b in x[7:15]
    )  # bytes 7..14 XOR per-packet random byte
    return {
        "type": y[0],  # 6 = R5. Anything else -> add-on logs "received invalid model"
        "version": y[1],
        "count": y[
            2
        ],  # press counter, +1 per press. Same for all ~18 copies of one press.
        "addr": y[
            3:7
        ].hex(),  # remote ID, e.g. 70369702 -> HA identifier cube-ha-ewelink-remote-addon-70369702
        "cmd": y[8],
        "button": y[9] + 1,  # 1..6 ("outlet" in the add-on)
        "action": y[
            10
        ],  # keyAction: 0 single, 1 double, 2 long (the remote decides, no timing logic needed)
        "seq": y[11:14].hex(),
        "rand": rand,
    }


def describe(d: dict[str, Any]) -> str:
    """Format a decoded packet as a single human-readable line.

    Args:
        d: Decoded packet fields as returned by ``decode``.

    Returns:
        One-line description of the packet.
    """
    model = MODELS.get(d["type"], f"INVALID type={d['type']}")
    action = ACTIONS.get(d["action"], d["action"])
    return (
        f"{model} addr={d['addr']} "
        f"button={d['button']} ({BUTTONS.get(d['button'], '?')}) "
        f"{action} count={d['count']}"
    )


if __name__ == "__main__":
    d = decode(bytes.fromhex(" ".join(sys.argv[1:]).replace(" ", "")))
    print(describe(d) if d else "not an eWeLink-Remote packet")
