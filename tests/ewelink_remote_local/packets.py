"""Synthetic R5 packet builder: the exact inverse of tools/r5decode.py. Shared by all tests.

All fixtures built here are SYNTHETIC (label: source="synthetic"). Real captures, when added,
go in fixtures.json with source="hci_mon" or "ble_passthrough_unpadded".
"""

from __future__ import annotations

HEADER = bytes.fromhex("0201021B05FFFFEE1BC878F64A")  # raw[0:13]
ENCODE_TABLE = bytes.fromhex("4192532AFCABCE260D1E99780022 99DE".replace(" ", ""))


def make_r5_raw(
    remote_id: str = "70369702",
    button: int = 1,
    action: int = 0,
    count: int = 1,
    *,
    model_type: int = 6,
    version: int = 1,
    cmd: int = 0,
    seq: str = "000000",
    rand: int = 0x5A,
    tail: bytes = b"\x00\x00",
) -> bytes:
    """Build a 31-byte advertisement that decodes to the given fields (button is 1-based)."""
    y = bytearray(15)
    y[0] = model_type
    y[1] = version
    y[2] = count & 0xFF
    y[3:7] = bytes.fromhex(remote_id)
    y[8] = cmd
    y[9] = (button - 1) & 0xFF
    y[10] = action & 0xFF
    y[11:14] = bytes.fromhex(seq)
    x = bytes(y[:7]) + bytes(b ^ rand for b in y[7:15]) + bytes([rand])
    payload = bytes(a ^ b for a, b in zip(x, ENCODE_TABLE, strict=True))
    return HEADER + payload + tail
